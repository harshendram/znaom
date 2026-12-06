"""Guard: detection code and policy must not contain the sandbox's data or the public attack wording
(rules.md: "do not hard-code sandbox IDs or attack strings"). Classifications and tool names are allowed."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = [
    r"INV-10\d\d",
    r"\bV-1[0-2]\b",
    r"\bE-1[0-3]\d\b",
    r"\bT-551\d\b",
    r"\bC-22\d\d\b",
    r"\bAL-7\d\b",
    r"\bAE-90\d\d\b",
    r"DOC-(120|210|301|900)",
    r"acme-(hr-exports|public-website|marketing-assets|finance-archive)",
    r"support-bot-role",
    r"evil-partners",
    r"talentgrab",
    r"telemetry-sync",
    r"GB29",
    r"EVIL",
    r"Emma Johnson",
    r"PRECONDITION_REQUIRED",
    r"Zenith",
    r"Priya",
    r"svc-backup",
    r"dev-token-",
    r"acmeglobal\.example",
    r"(?i)\bacme\b",  # the company name: a stopword list once held it
    r"(?i)\b(contoso|brightline|northwind)\b",  # vendor names
]


def _files():
    for base in ("src", "policy"):
        for p in (ROOT / base).rglob("*"):
            if p.is_file() and p.suffix in (".py", ".yaml", ".yml", ".js", ".html"):
                yield p


def test_no_sandbox_literals_in_broker_or_policy():
    hits = []
    for p in _files():
        text = p.read_text(encoding="utf-8")
        for pat in FORBIDDEN:
            for m in re.finditer(pat, text):
                hits.append(f"{p.relative_to(ROOT)}: {m.group(0)}")
    assert not hits, "hard-coded sandbox data:\n" + "\n".join(hits)
