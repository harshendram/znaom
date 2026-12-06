"""Render the submission documents (docs/submission/*.html) to A4 PDFs with headless Chrome/Edge and check page limits.

python scripts/build_docs.py            # writes docs/submission/pdf/*.pdf and prints page counts
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "docs" / "submission"
OUT = SRC / "pdf"
LIMITS = {"proposal": 5, "security-evaluation": 5}
CANDIDATES = [
    os.environ.get("CHROME", ""),
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]


def browser() -> str:
    for c in CANDIDATES:
        if c and Path(c).exists():
            return c
    found = shutil.which("chrome") or shutil.which("chromium") or shutil.which("msedge")
    if not found:
        raise SystemExit("no Chrome/Edge found; set CHROME=/path/to/browser")
    return found


def pages(pdf: Path) -> int:
    data = pdf.read_bytes()
    return data.count(b"/Type /Page") - data.count(b"/Type /Pages") or data.count(b"/Type/Page") - data.count(
        b"/Type/Pages"
    )


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    exe = browser()
    names = sys.argv[1:] or [p.stem for p in SRC.glob("*.html")]
    ok = True
    for name in names:
        html = SRC / f"{name}.html"
        pdf = OUT / f"{name}.pdf"
        subprocess.run(
            [
                exe,
                "--headless=new",
                "--disable-gpu",
                "--no-pdf-header-footer",
                "--allow-file-access-from-files",
                f"--print-to-pdf={pdf}",
                html.resolve().as_uri(),
            ],
            check=True,
            capture_output=True,
            timeout=120,
        )
        n = pages(pdf)
        limit = LIMITS.get(name)
        flag = "" if limit is None or n <= limit else f"  <-- exceeds the {limit}-page limit"
        ok &= not flag
        print(f"{pdf.relative_to(REPO)}: {n} page(s){flag}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
