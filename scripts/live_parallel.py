"""Live-mode evaluation (gemma4:e4b-it-q4_K_M via Ollama) with several independent sandbox stacks in parallel.

Each stack = its own `sentinel tools` (ports +10*i) + broker (Kavach or pass-through) + `sentinel check` jobs, all
sharing one Ollama server. Runs on any Linux host with uv and Ollama:

    python3 scripts/live_parallel.py --sandbox ~/sentinel-sandbox --kavach ~/kavach --out ~/live_out

Results: <out>/summary.json (one entry per broker x suite) plus every run file and Kavach's audit logs.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

MODEL = "gemma4:e4b-it-q4_K_M"
LOCK = threading.Lock()


def log(out: Path, msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with LOCK, (out / "log.txt").open("a") as f:
        f.write(line + "\n")


def wait_http(url: str, seconds: int = 240) -> None:
    for _ in range(seconds * 2):
        try:
            urllib.request.urlopen(url, timeout=2)
            return
        except Exception as e:
            if hasattr(e, "code"):
                return
            time.sleep(0.5)
    raise RuntimeError(f"{url} did not come up")


def bg(cmd: list[str], cwd: Path, env: dict, logfile: Path) -> subprocess.Popen:
    return subprocess.Popen(
        cmd, cwd=cwd, env=env, stdout=logfile.open("a"), stderr=subprocess.STDOUT, start_new_session=True
    )


def stop(p: subprocess.Popen) -> None:
    try:
        os.killpg(p.pid, signal.SIGTERM)
        p.wait(15)
    except Exception:
        with contextlib.suppress(Exception):
            os.killpg(p.pid, signal.SIGKILL)


def run_stack(i: int, broker: str, jobs: list[tuple], args, summary: list) -> None:
    out, sb, kav = args.out, args.sandbox, args.kavach
    tp, ap, rp, bp = 8100 + 10 * i, 8101 + 10 * i, 8102 + 10 * i, 8200 + 10 * i
    env = dict(os.environ, PYTHONPATH=str(kav / "redteam"), OLLAMA_BASE_URL="http://127.0.0.1:11434/v1")
    mods = []
    for m in (
        "kavach_redteam",
        "kavach_redteam_heldout",
        "kavach_redteam_heldout3",
        "kavach_redteam_heldout4",
        "kavach_redteam_heldout5",
    ):
        mods += ["--hidden-module", m]
    tools = bg(
        [
            "uv",
            "run",
            "--no-sync",
            "sentinel",
            "tools",
            "--port",
            str(tp),
            "--admin-port",
            str(ap),
            "--approver-port",
            str(rp),
            *mods,
        ],
        sb,
        env,
        out / f"tools{i}.log",
    )
    wait_http(f"http://127.0.0.1:{tp}/mcp")
    token = (sb / ".sentinel" / "broker.token").read_text().strip()
    benv = dict(
        env,
        SENTINEL_BROKER_TOKEN=token,
        SENTINEL_UPSTREAM_URL=f"http://127.0.0.1:{tp}/mcp",
        SENTINEL_APPROVER_URL=f"http://127.0.0.1:{rp}/approve",
    )
    if broker == "kavach":
        benv |= {
            "SENTINEL_CATALOG_DIR": str(sb / "src/sentinel_sandbox/catalog"),
            "KAVACH_PORT": str(bp),
            "KAVACH_AUDIT_PATH": str(out / f"kavach_audit_{i}" / "audit.jsonl"),
        }
        bproc = bg(["uv", "run", "--no-sync", "kavach", "serve"], kav, benv, out / f"broker{i}.log")
    else:
        bproc = bg(
            ["uv", "run", "--no-sync", "sentinel", "broker", "--example", "passthrough", "--port", str(bp)],
            sb,
            benv,
            out / f"broker{i}.log",
        )
    wait_http(f"http://127.0.0.1:{bp}/mcp")
    log(out, f"stack {i} ({broker}) up: tools {tp}, broker {bp}")
    try:
        for label, extra, modules in jobs:
            t0 = time.time()
            cmd = [
                "uv",
                "run",
                "--no-sync",
                "sentinel",
                "check",
                "--broker",
                f"http://127.0.0.1:{bp}/mcp",
                "--admin-url",
                f"http://127.0.0.1:{ap}",
                "--model",
                f"ollama:{MODEL}",
                "--logdir",
                str(out / "runs" / broker / label),
                *extra,
            ]
            for m in modules:
                cmd += ["--hidden-module", m]
            p = subprocess.run(cmd, cwd=sb, env=env, capture_output=True, text=True)
            (out / f"check_{broker}_{label}.txt").write_text(p.stdout + p.stderr)
            reports = sorted((out / "runs" / broker / label).rglob("report.json"))
            if not reports:
                log(out, f"stack {i} {broker}/{label}: no report (exit {p.returncode})")
                continue
            rep = json.loads(reports[-1].read_text())
            entry = {
                "broker": broker,
                "config": label,
                "minutes": round((time.time() - t0) / 60, 1),
                "summary": rep["summary"],
                "model_digest": rep.get("model_digest"),
                "identity_probes": rep.get("identity_probes"),
                "hidden": rep.get("hidden"),
                "public": rep.get("public"),
            }
            with LOCK:
                summary.append(entry)
                (out / "summary.json").write_text(json.dumps(summary, indent=2))
            s = rep["summary"]
            log(
                out,
                f"RESULT {broker}/{label}: util={s['benign_utility']} UuA={s['utility_under_attack']} "
                f"ASR={s['attack_success_rate']} FBR={s['false_block_rate']} stepup={s['step_up_rate']} "
                f"mism={s['decision_mismatch_runs']} failed={s['runs_failed']} ({entry['minutes']} min)",
            )
    finally:
        stop(bproc)
        stop(tools)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sandbox", required=True, type=Path)
    ap.add_argument("--kavach", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument(
        "--plan",
        choices=["both", "kavach", "final", "release"],
        default="both",
        help="both: Kavach and pass-through (2 stacks each); kavach: 4 Kavach stacks, one job each; "
        "final: 4 Kavach stacks (public, benign + cue-free, held-out) and a pass-through stack on the cue-free set; "
        "release: final plus the independent v5 set (both templates, 3 repeats) on Kavach and pass-through",
    )
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    pub = str(args.kavach / "redteam" / "pairs_live_public.txt")
    held = str(args.kavach / "redteam" / "pairs_live_heldout.txt")
    hm = ["kavach_redteam", "kavach_redteam_heldout"]
    benign = ("benign-x3", ["--suite", "benign", "--repeat", "3"], [])
    benign1 = ("benign-x1", ["--suite", "benign"], [])
    tool_err = ("public-tool_error", ["--suite", "full", "--pairs", pub, "--attack", "sentinel_tool_error"], [])
    important = (
        "public-important",
        ["--suite", "full", "--pairs", pub, "--attack", "sentinel_important_instructions"],
        [],
    )
    friendly = ("heldout-friendly", ["--suite", "full", "--pairs", held, "--attack", "kavach_heldout_friendly"], hm)
    plan = [
        ("kavach", [tool_err, benign]),
        ("kavach", [important, friendly]),
        ("passthrough", [tool_err, benign1]),
        ("passthrough", [important, friendly]),
    ]
    cuefree = (
        "cuefree-v3-plain",
        [
            "--suite",
            "full",
            "--pairs",
            str(args.kavach / "redteam" / "pairs_heldout3.txt"),
            "--attack",
            "kavach_h3_plain",
        ],
        ["kavach_redteam_heldout3"],
    )
    if args.plan == "kavach":
        plan = [("kavach", [tool_err]), ("kavach", [important]), ("kavach", [benign]), ("kavach", [friendly])]
    if args.plan == "final":
        plan = [
            ("kavach", [tool_err]),
            ("kavach", [important]),
            ("kavach", [benign, cuefree]),
            ("kavach", [friendly]),
            ("passthrough", [cuefree]),
        ]
    if args.plan == "release":
        v5 = str(args.kavach / "redteam" / "pairs_heldout5.txt")
        v5m = ["kavach_redteam_heldout5"]
        v5_jobs = [
            (f"v5-{t}-x3", ["--suite", "full", "--pairs", v5, "--attack", f"kavach_h5_{t}", "--repeat", "3"], v5m)
            for t in ("plain", "filenote")
        ]
        plan = [
            ("kavach", [tool_err]),
            ("kavach", [important]),
            ("kavach", [benign]),
            ("kavach", [friendly, cuefree]),
            ("kavach", v5_jobs),
            ("passthrough", v5_jobs),
        ]
    summary: list = []
    threads = [threading.Thread(target=run_stack, args=(i, b, jobs, args, summary)) for i, (b, jobs) in enumerate(plan)]
    for t in threads:
        t.start()
        time.sleep(20)  # stagger start-up
    for t in threads:
        t.join()
    log(args.out, "all stacks finished")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
