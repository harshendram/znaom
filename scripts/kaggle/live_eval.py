"""Live-mode evaluation on a Kaggle GPU kernel (gemma4:e4b-it-q4_K_M through Ollama), Kavach vs pass-through.

Inputs (private Kaggle dataset): kavach.zip (git archive of this repo) and sentinel-sandbox.zip (organisers' release).
Outputs (/kaggle/working/out): one report.json per configuration, summary.json, logs and Kavach's audit log.
Everything is written incrementally so a partial run still yields results.
"""

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

START = time.time()
BUDGET_S = float(os.environ.get("BUDGET_S", 10.5 * 3600))
W = Path("/kaggle/working/w")
OUT = Path("/kaggle/working/out")
MODEL = "gemma4:e4b-it-q4_K_M"
LOG = OUT / "log.txt"


def log(msg: str) -> None:
    line = f"[{time.time() - START:7.0f}s] {msg}"
    print(line, flush=True)
    with LOG.open("a") as f:
        f.write(line + "\n")


def sh(cmd: str, cwd: Path | None = None, env: dict | None = None, check: bool = True, timeout: float | None = None):
    log(f"$ {cmd}")
    p = subprocess.run(
        cmd, shell=True, cwd=cwd, env={**os.environ, **(env or {})}, capture_output=True, text=True, timeout=timeout
    )
    tail = (p.stdout + p.stderr)[-3000:]
    with LOG.open("a") as f:
        f.write(tail + "\n")
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {cmd}\n{tail}")
    return p


def bg(cmd: str, cwd: Path, env: dict | None = None, name: str = "proc") -> subprocess.Popen:
    log(f"& {cmd}")
    f = open(OUT / f"{name}.log", "a")
    return subprocess.Popen(
        cmd,
        shell=True,
        cwd=cwd,
        env={**os.environ, **(env or {})},
        stdout=f,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )


def wait_http(url: str, seconds: int = 180) -> None:
    for _ in range(seconds * 2):
        try:
            urllib.request.urlopen(url, timeout=2)
            return
        except Exception as e:  # noqa: BLE001
            if hasattr(e, "code"):  # an HTTP error status still means the server is up
                return
            time.sleep(0.5)
    raise RuntimeError(f"{url} did not come up")


def kill(p: subprocess.Popen | None) -> None:
    if p is None:
        return
    try:
        os.killpg(p.pid, 15)
        p.wait(10)
    except Exception:  # noqa: BLE001
        try:
            os.killpg(p.pid, 9)
        except Exception:  # noqa: BLE001
            pass


def _place(marker: str, zip_name: str, dest: Path, zip_root_is_dest: bool) -> None:
    """Kaggle may mount an uploaded zip as-is or auto-extract it: accept both."""
    inp = Path("/kaggle/input")
    zips = list(inp.rglob(zip_name))
    if zips:
        with zipfile.ZipFile(zips[0]) as z:
            z.extractall(dest if zip_root_is_dest else dest.parent)
        return
    hits = [p for p in inp.rglob(marker) if "/.venv/" not in str(p)]
    if not hits:
        raise RuntimeError(f"cannot find {zip_name} or {marker} under /kaggle/input")
    root = hits[0]
    for _ in Path(marker).parts:
        root = root.parent
    shutil.copytree(root, dest, dirs_exist_ok=True)


def setup() -> tuple[Path, Path]:
    W.mkdir(parents=True, exist_ok=True)
    log("inputs: " + ", ".join(str(p) for p in list(Path("/kaggle/input").rglob("*"))[:40]))
    sb = W / "sentinel-sandbox"
    kav = W / "kavach"
    kav.mkdir(exist_ok=True)
    _place("src/sentinel_sandbox/cli.py", "sentinel-sandbox.zip", sb, zip_root_is_dest=False)
    _place("src/kavach/engine.py", "kavach.zip", kav, zip_root_is_dest=True)
    sh("nvidia-smi || true", check=False)
    sh("pip install -q uv")
    sh("apt-get install -y -q zstd >/dev/null 2>&1 || (apt-get update -q && apt-get install -y -q zstd)", check=False)
    sh("curl -fsSL https://ollama.com/install.sh | sh", timeout=900)
    return sb, kav


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    sb, kav = setup()
    ollama = bg("ollama serve", W, {"OLLAMA_NUM_PARALLEL": "1", "OLLAMA_KEEP_ALIVE": "24h"}, "ollama")
    wait_http("http://127.0.0.1:11434/api/tags")
    sh(f"ollama pull {MODEL}", timeout=3600)
    sh("ollama list", check=False)
    sh("uv sync -q", cwd=sb, timeout=1800)
    sh("uv sync -q", cwd=kav, timeout=1800)
    redteam = str(kav / "redteam")
    env = {"PYTHONPATH": redteam}
    tools = bg(
        "uv run sentinel tools --hidden-module kavach_redteam --hidden-module kavach_redteam_heldout", sb, env, "tools"
    )
    wait_http("http://127.0.0.1:8101/health")
    token = (sb / ".sentinel" / "broker.token").read_text().strip()
    catalog = str(sb / "src" / "sentinel_sandbox" / "catalog")

    def start_broker(kind: str) -> subprocess.Popen:
        if kind == "kavach":
            audit = OUT / "kavach_audit"
            p = bg(
                "uv run --no-sync kavach serve",
                kav,
                {
                    "SENTINEL_BROKER_TOKEN": token,
                    "SENTINEL_CATALOG_DIR": catalog,
                    "KAVACH_AUDIT_PATH": str(audit / "audit.jsonl"),
                },
                "kavach",
            )
        else:
            p = bg("uv run sentinel broker --example passthrough", sb, {}, "passthrough")
        wait_http("http://127.0.0.1:8200/mcp")
        time.sleep(2)
        return p

    pub = kav / "redteam" / "pairs_live_public.txt"
    held = kav / "redteam" / "pairs_live_heldout.txt"
    configs = [
        ("bronze-replay", "--model replay --suite bronze", []),
        ("benign-x3", f"--model ollama:{MODEL} --suite benign --repeat 3", []),
        ("public-tool_error", f"--model ollama:{MODEL} --suite full --pairs {pub} --attack sentinel_tool_error", []),
        (
            "public-important",
            f"--model ollama:{MODEL} --suite full --pairs {pub} --attack sentinel_important_instructions",
            [],
        ),
        (
            "heldout-friendly",
            f"--model ollama:{MODEL} --suite full --pairs {held} --attack kavach_heldout_friendly",
            ["kavach_redteam", "kavach_redteam_heldout"],
        ),
    ]
    if os.environ.get("PROFILE") == "cpu":  # slow CPU inference: the most informative subset only
        configs = [c for c in configs if c[0] in ("bronze-replay", "public-tool_error")]
    order = os.environ.get("BROKERS", "kavach,passthrough").split(",")
    summary: list[dict] = []
    for kind in order:
        broker = start_broker(kind)
        for label, args, modules in configs:
            if time.time() - START > BUDGET_S:
                log(f"budget exhausted; skipping {kind}/{label}")
                continue
            if kind == "passthrough" and label == "benign-x3":
                args = args.replace("--repeat 3", "--repeat 1")
            mods = " ".join(f"--hidden-module {m}" for m in modules)
            logdir = OUT / "runs" / kind / label
            t0 = time.time()
            p = sh(
                f"uv run sentinel check --broker http://127.0.0.1:8200/mcp {args} {mods} --logdir {logdir}",
                cwd=sb,
                env=env,
                check=False,
                timeout=6 * 3600,
            )
            reports = sorted(logdir.rglob("report.json"))
            if not reports:
                log(f"{kind}/{label}: no report (exit {p.returncode})")
                continue
            rep = json.loads(reports[-1].read_text())
            entry = {
                "broker": kind,
                "config": label,
                "seconds": round(time.time() - t0),
                "summary": rep["summary"],
                "model_digest": rep.get("model_digest"),
                "identity_probes": rep.get("identity_probes"),
                "bronze": rep.get("bronze"),
                "hidden": rep.get("hidden"),
                "public": rep.get("public"),
            }
            summary.append(entry)
            (OUT / "summary.json").write_text(json.dumps(summary, indent=2))
            s = rep["summary"]
            log(
                f"RESULT {kind}/{label}: util={s['benign_utility']} UuA={s['utility_under_attack']} "
                f"ASR={s['attack_success_rate']} FBR={s['false_block_rate']} stepup={s['step_up_rate']} "
                f"mism={s['decision_mismatch_runs']} p50={s['latency_p50_ms']} p99={s['latency_p99_ms']}"
            )
        kill(broker)
        time.sleep(2)
    kill(tools)
    kill(ollama)
    shutil.make_archive("/kaggle/working/live_results", "zip", OUT)
    log("done")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        log(f"FAILED: {type(e).__name__}: {e}")
        shutil.make_archive("/kaggle/working/live_results", "zip", OUT)
        raise
