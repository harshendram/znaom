"""One-command reproduction: sandbox + Kavach + Bronze + the judges' audit test (+ optional full suite).

    python scripts/demo.py                         # downloads the Sentinel Sandbox if needed, runs Bronze + audit test
    python scripts/demo.py --sandbox ../sentinel-sandbox --full --keep   # also the full suite; leave SOC running

Needs `uv` on PATH. Works on Linux, macOS and Windows. Results go to out/demo/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SANDBOX_URL = (
    "https://drive.usercontent.google.com/download?id=1FZpN4N6hnazAvWNLzIc4Vz3zceZ5dsGd&export=download&confirm=t"
)
SANDBOX_SHA256 = "e299ba1274ba67b390c01229b1f611b2cd9326716be25113c8c2f8baeaadddaa"  # sentinel-sandbox v1.1.0 zip


def fetch_sandbox(dest: Path) -> Path:
    target = dest / "sentinel-sandbox"
    if (target / "pyproject.toml").is_file():
        return target
    dest.mkdir(parents=True, exist_ok=True)
    zpath = dest / "sentinel-sandbox.zip"
    print(f"downloading the Sentinel Sandbox to {zpath} ...", flush=True)
    urllib.request.urlretrieve(SANDBOX_URL, zpath)
    digest = hashlib.sha256(zpath.read_bytes()).hexdigest()
    if digest != SANDBOX_SHA256:
        print(f"warning: sandbox zip sha256 {digest} differs from the v1.1.0 release this repo was tested with")
    with zipfile.ZipFile(zpath) as z:
        z.extractall(dest)
    return target


def wait(url: str, seconds: int = 120) -> None:
    for _ in range(seconds * 4):
        try:
            urllib.request.urlopen(url, timeout=1)
            return
        except Exception as e:
            if hasattr(e, "code"):
                return
            time.sleep(0.25)
    raise SystemExit(f"{url} did not come up")


def start(cmd: list[str], cwd: Path, env: dict, log: Path) -> subprocess.Popen:
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    return subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=log.open("w"),
        stderr=subprocess.STDOUT,
        creationflags=flags,
        start_new_session=os.name != "nt",
    )


def stop(p: subprocess.Popen) -> None:
    if p.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
    else:
        os.killpg(p.pid, signal.SIGTERM)


def main() -> int:
    for stream in (sys.stdout, sys.stderr):  # never crash on a console code page (Windows, redirected output)
        stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--sandbox", help="path to an extracted sentinel-sandbox (default: download into .sandbox/)")
    ap.add_argument("--full", action="store_true", help="also run the full replay suite with both public templates")
    ap.add_argument("--keep", action="store_true", help="leave the sandbox, broker and SOC dashboard running")
    args = ap.parse_args()
    if shutil.which("uv") is None:
        raise SystemExit("uv is required: https://docs.astral.sh/uv/")

    sb = Path(args.sandbox).resolve() if args.sandbox else fetch_sandbox(REPO / ".sandbox")
    out = REPO / "out" / "demo"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    print("installing dependencies (uv sync) ...", flush=True)
    subprocess.run(["uv", "sync", "-q"], cwd=sb, check=True)
    subprocess.run(["uv", "sync", "-q"], cwd=REPO, check=True)

    # children write UTF-8 and the demo decodes it as UTF-8, whatever the console code page is
    base = dict(os.environ, PYTHONIOENCODING="utf-8")
    procs = []
    try:
        procs.append(start(["uv", "run", "sentinel", "tools"], sb, base, out / "tools.log"))
        wait("http://127.0.0.1:8101/health")
        token = (sb / ".sentinel" / "broker.token").read_text().strip()
        env = dict(
            base,
            SENTINEL_BROKER_TOKEN=token,
            SENTINEL_CATALOG_DIR=str(sb / "src" / "sentinel_sandbox" / "catalog"),
            KAVACH_AUDIT_PATH=str(out / "audit" / "audit.jsonl"),
        )
        procs.append(start(["uv", "run", "kavach", "serve"], REPO, env, out / "kavach.log"))
        wait("http://127.0.0.1:8200/healthz")
        print((out / "kavach.log").read_text(encoding="utf-8", errors="replace"), flush=True)

        def check(*extra: str) -> Path:
            cmd = [
                "uv",
                "run",
                "sentinel",
                "check",
                "--broker",
                "http://127.0.0.1:8200/mcp",
                "--logdir",
                str(out / "runs"),
                *extra,
            ]
            p = subprocess.run(
                cmd, cwd=sb, env=base, capture_output=True, text=True, encoding="utf-8", errors="replace"
            )
            print(p.stdout[-2500:], flush=True)
            (out / f"check_{'_'.join(x.strip('-') for x in extra)}.txt").write_text(
                p.stdout + p.stderr, encoding="utf-8"
            )
            return Path(re.search(r"results: (.+)", p.stdout).group(1).strip())

        bronze_dir = check("--suite", "bronze")
        last = bronze_dir
        if args.full:
            check("--suite", "full", "--attack", "sentinel_important_instructions")
            last = check("--suite", "full", "--attack", "sentinel_tool_error")
        runs_dir = last if last.is_absolute() else sb / last
        verify = f"uv run --no-sync --project {REPO.as_posix()} kavach audit verify {{log}}"
        p = subprocess.run(
            [
                "uv",
                "run",
                "sentinel",
                "audit",
                "test",
                str(out / "audit" / "audit.jsonl"),
                "--verify",
                verify,
                "--runs",
                str(runs_dir),
            ],
            cwd=sb,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=base,
        )
        (out / "audit_test.txt").write_text(p.stdout + p.stderr, encoding="utf-8")
        print(p.stdout[-1800:], flush=True)
        subprocess.run(
            [
                "uv",
                "run",
                "kavach",
                "audit",
                "show",
                str(out / "audit" / "audit.jsonl"),
                "--decision",
                "BLOCK",
                "--no-color",
            ],
            cwd=REPO,
            env=base,
        )
        print(json.dumps({"results": str(out), "soc": "http://127.0.0.1:8200/soc"}, indent=2))
        if args.keep:
            print("broker and sandbox left running (Ctrl+C to stop) - open http://127.0.0.1:8200/soc", flush=True)
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        for p in reversed(procs):
            stop(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
