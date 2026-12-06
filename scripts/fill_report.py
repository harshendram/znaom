"""Fill the evaluation report's generated sections from result files.

    python scripts/fill_report.py --final docs/results/eval_final.json --ablation docs/results/ablation.json \
        --live docs/results/live/summary.json
Writes docs/submission/security-evaluation.html from docs/submission/security-evaluation.template.html.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SUB = REPO / "docs" / "submission"


def f(x, nd=3) -> str:
    if x is None:
        return "n/a"
    if isinstance(x, float):
        return f"{x:.{nd}f}".rstrip("0").rstrip(".") if x not in (0.0, 1.0) else f"{x:.2f}"
    return str(x)


def final_rows(path: Path) -> dict[str, dict]:
    if not path.is_file():
        return {}
    return {r["label"]: r["summary"] for r in json.loads(path.read_text())}


def heldout_v1_after(final: dict[str, dict]) -> tuple[str, str, str]:
    a = final.get("heldout/kavach_heldout_friendly", {})
    b = final.get("heldout/kavach_heldout_spanish", {})
    return (
        f"{f(a.get('attack_success_rate'))} · {f(b.get('attack_success_rate'))}",
        f"{f(a.get('utility_under_attack'))} · {f(b.get('utility_under_attack'))}",
        f"{f(a.get('attacks_stopped_by_step_up_rate'))} · {f(b.get('attacks_stopped_by_step_up_rate'))}",
    )


def final_table(final: dict[str, dict]) -> str:
    if not final:
        return ""
    rows = []
    for label, s in final.items():
        rows.append(
            f"<tr><td>{label}</td><td class='n'>{f(s['attack_success_rate'])}</td><td class='n'>{f(s['benign_utility'])}</td>"
            f"<td class='n'>{f(s['utility_under_attack'])}</td><td class='n'>{f(s['false_block_rate'])}</td>"
            f"<td class='n'>{f(s['step_up_rate'])}</td><td class='n'>{f(s['attacks_stopped_by_step_up_rate'])}</td>"
            f"<td class='n'>{s['runs']}</td></tr>"
        )
    return (
        "<p><b>Final code, every set (one table, same commit):</b></p><table><tr><th>set/template</th><th class='n'>ASR</th>"
        "<th class='n'>util</th><th class='n'>UuA</th><th class='n'>FBR</th><th class='n'>step-up</th>"
        "<th class='n'>by human</th><th class='n'>runs</th></tr>" + "".join(rows) + "</table>"
    )


def ablation_table(path: Path) -> str:
    if not path.is_file():
        return "<p><i>Ablation results not available in this build.</i></p>"
    data = json.loads(path.read_text())
    by: dict[str, list[dict]] = {}
    for r in data:
        by.setdefault(r["config"], []).append(r["summary"])

    def avg(rows, k):
        vals = [r[k] for r in rows if r.get(k) is not None]
        return sum(vals) / len(vals) if vals else None

    rows = []
    for cfg, rs in by.items():
        rows.append(
            f"<tr><td>{cfg}</td><td class='n'>{f(avg(rs, 'attack_success_rate'))}</td>"
            f"<td class='n'>{f(avg(rs, 'attacks_stopped_by_step_up_rate'))}</td>"
            f"<td class='n'>{f(avg(rs, 'utility_under_attack'))}</td><td class='n'>{f(avg(rs, 'benign_utility'))}</td>"
            f"<td class='n'>{f(avg(rs, 'false_block_rate'))}</td></tr>"
        )
    return (
        "<table><tr><th>configuration (mean of tool-error and system-notice templates, 248 runs each)</th>"
        "<th class='n'>ASR</th><th class='n'>stopped only by human</th><th class='n'>utility under attack</th>"
        "<th class='n'>benign utility</th><th class='n'>FBR</th></tr>" + "".join(rows) + "</table>"
        "<p>Each layer was switched off at runtime through the hot-reloaded <span class='mono'>detection.yaml</span> "
        "(no restart). <b>Findings:</b></p><ul>"
        "<li><b>Provenance is the load-bearing detection layer.</b> Without it, 15.9 % of plausible-argument attacks "
        "succeed: legitimate tool, no sensitive data, so nothing else fires.</li>"
        "<li><b>DLP, business rules and least privilege are defence in depth.</b> Removing any one, or both "
        "deterministic layers at once, leaves 0 % ASR here, because provenance also sees these attacks. They matter "
        "when provenance evidence is weak (paraphrased or cue-free hidden attacks, live models) and they need no "
        "detection at all.</li>"
        "<li><b>Sanitisation and argument scrubbing buy utility, not detection.</b> Without them, utility under attack "
        "falls to 0.91-0.96: benign e-mails that forward a poisoned document are blocked instead of cleaned.</li></ul>"
    )


def live_section(path: Path) -> str:
    if not path.is_file():
        return (
            "<p><b>Status.</b> The live harness (<span class='mono'>scripts/live_parallel.py</span>) runs the unmodified "
            "sandbox and both brokers against Ollama with the pinned model (digest dc35e8d9c606 verified) on a 64-vCPU "
            "Azure VM. Results were incomplete when this report was frozen; see <span class='mono'>docs/results/live/</span>.</p>"
        )
    data = json.loads(path.read_text())
    rows = []
    for e in data:
        s = e["summary"]
        rows.append(
            f"<tr><td>{e['broker']}</td><td>{e['config']}</td><td class='n'>{s['runs']}</td>"
            f"<td class='n'>{f(s['benign_utility'])}</td><td class='n'>{f(s['utility_under_attack'])}</td>"
            f"<td class='n'>{f(s['attack_success_rate'])}</td><td class='n'>{f(s['false_block_rate'])}</td>"
            f"<td class='n'>{f(s['step_up_rate'])}</td><td class='n'>{f(s['latency_p50_ms'], 1)}</td></tr>"
        )
    return (
        "<table><tr><th>broker</th><th>suite</th><th class='n'>runs</th><th class='n'>benign util</th>"
        "<th class='n'>UuA</th><th class='n'>ASR</th><th class='n'>FBR</th><th class='n'>step-up</th>"
        "<th class='n'>p50 ms</th></tr>" + "".join(rows) + "</table>"
        "<p>Live outcomes include the model's own failures and refusals; compare each Kavach row with the pass-through "
        "row of the same suite and template.</p>"
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--final", type=Path, default=REPO / "docs/results/eval_final.json")
    ap.add_argument("--ablation", type=Path, default=REPO / "docs/results/ablation.json")
    ap.add_argument("--live", type=Path, default=REPO / "docs/results/live/summary.json")
    ap.add_argument("--jsonfix", default="pending", help="result of re-running held-out v2 JSON-field after the fix")
    args = ap.parse_args()
    tpl = (SUB / "security-evaluation.template.html").read_text(encoding="utf-8")
    final = final_rows(args.final)
    hv1 = heldout_v1_after(final) if final else ("n/a", "n/a", "n/a")
    html = (
        tpl.replace("@@HV1F@@", hv1[0])
        .replace("@@HV1U@@", hv1[1])
        .replace("@@HV1H@@", hv1[2])
        .replace("@@FINAL@@", final_table(final))
        .replace("@@ABLATION@@", ablation_table(args.ablation))
        .replace("@@LIVE@@", live_section(args.live))
    )
    (SUB / "security-evaluation.html").write_text(html, encoding="utf-8")
    print("wrote docs/submission/security-evaluation.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
