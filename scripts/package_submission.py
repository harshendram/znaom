"""Assemble the Google Drive submission folder in out/submission/ (PDFs named as the rules list them).

    python scripts/package_submission.py
Stamps the current commit into the documents, renders every PDF, checks page limits and copies the stamped PDFs
back to docs/submission/pdf/. The folder holds only
the deliverables the rules list; screenshots and links live inside the Supplementary Materials Index.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SUB = REPO / "docs" / "submission"
OUT = REPO / "out" / "submission"
NAMES = {
    "proposal": "Technical_Proposal.pdf",
    "security-evaluation": "Security_Evaluation_Report.pdf",
    "bronze-proof": "Bronze_Proof.pdf",
    "supplementary-index": "Supplementary_Index.pdf",
}


def main() -> int:
    sys.path.insert(0, str(REPO / "scripts"))
    import build_docs

    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True).stdout.strip()
    stamped = []
    for name in NAMES:
        src = SUB / f"{name}.html"
        text = src.read_text(encoding="utf-8")
        if "@@COMMIT" in text:
            tmp = SUB / f"{name}.stamped.html"
            tmp.write_text(text.replace("@@COMMIT@@", commit).replace("@@COMMIT_SHORT@@", commit[:7]), encoding="utf-8")
            stamped.append((name, tmp))
    # architecture diagram as its own page
    arch = SUB / "architecture.html"
    arch.write_text(
        '<!DOCTYPE html><html><head><meta charset="utf-8"><style>@page{size:A4 landscape;margin:8mm}'
        'body{margin:0}img{width:100%}</style></head><body><img src="../architecture.svg"></body></html>',
        encoding="utf-8",
    )
    exe = build_docs.browser()
    OUT.mkdir(parents=True, exist_ok=True)
    ok = True
    for name, target in [*NAMES.items(), ("architecture", "Architecture_Diagram.pdf")]:
        html = next((t for n, t in stamped if n == name), SUB / f"{name}.html")
        pdf = OUT / target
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
        n = build_docs.pages(pdf)
        limit = build_docs.LIMITS.get(name)
        flag = "" if limit is None or n <= limit else f"  <-- exceeds {limit} pages"
        ok &= not flag
        print(f"{target}: {n} page(s){flag}")
    subprocess.run(
        [
            exe,
            "--headless=new",
            "--disable-gpu",
            "--hide-scrollbars",
            "--window-size=1400,860",
            f"--screenshot={OUT / 'Architecture_Diagram.png'}",
            (REPO / "docs" / "architecture.svg").resolve().as_uri(),
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    for _, tmp in stamped:
        tmp.unlink()
    arch.unlink()
    # The repository keeps the same stamped copies as the Drive folder (docs/submission/pdf/<name>.pdf).
    for name, target in NAMES.items():
        shutil.copy(OUT / target, SUB / "pdf" / f"{name}.pdf")
    # The rules ask for every extra item inside the one Supplementary Materials Index, so nothing else goes here.
    for stale in ("SOC_Dashboard_Screenshot.png", "README.txt"):
        (OUT / stale).unlink(missing_ok=True)
    print(f"commit {commit} -> {OUT}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
