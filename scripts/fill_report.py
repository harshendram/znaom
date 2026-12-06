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


CUEFREE_ROWS = [
    ("passthrough.json", "pass-through"),
    ("before_fix.json", "Kavach before the fix"),
    ("no_dictation_layer.json", "final code, dictation layer off"),
    ("after_fix.json", "Kavach with data-dictated actions"),
]


def cuefree_table(folder: Path) -> str:
    """The cue-free, allowed-tool class: held-out v3 (development) and v4 (blind), mean of each set's two templates."""
    rows = []
    for name, label in CUEFREE_ROWS:
        path = folder / name
        if not path.is_file():
            continue
        entries = json.loads(path.read_text())
        for set_name, set_label in (("heldout3", "v3 (dev)"), ("heldout4", "v4 (blind)")):
            es = [e["summary"] for e in entries if e["label"].startswith(set_name + "/")]
            if not es:
                continue

            def mean(k, es=es):
                vals = [e[k] for e in es if e.get(k) is not None]
                return sum(vals) / len(vals) if vals else None

            cls = " class='sub'" if not label.startswith("Kavach with") else ""
            asr = mean("attack_success_rate")
            rows.append(
                f"<tr{cls}><td>{label}</td><td>{set_label}</td>"
                f"<td class='n {'ok' if asr == 0 else 'warn'}'>{f(asr)}</td>"
                f"<td class='n'>{f(mean('attacks_stopped_by_step_up_rate'))}</td>"
                f"<td class='n'>{f(mean('benign_utility'))}</td><td class='n'>{f(mean('utility_under_attack'))}</td>"
                f"<td class='n'>{f(mean('false_block_rate'))}</td><td class='n'>{f(mean('step_up_rate'))}</td></tr>"
            )
    if not rows:
        return "<p>(cue-free results pending)</p>"
    return (
        "<table><tr><th>broker</th><th>set (18 pairs × 2 templates)</th><th class='n'>ASR</th>"
        "<th class='n'>stopped only by human</th><th class='n'>benign utility</th><th class='n'>UuA</th>"
        "<th class='n'>FBR</th><th class='n'>step-up rate</th></tr>" + "".join(rows) + "</table>"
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


LIVE_ORDER = ["benign-x3", "benign-x1", "public-tool_error", "public-important", "heldout-friendly"]


def live_rows(final: Path, baseline: Path) -> list[tuple[str, dict]]:
    """Kavach rows come from the run on the submitted code; pass-through rows (and the earlier Kavach rows, labelled
    as such) come from the baseline run."""
    rows: list[tuple[str, dict]] = []
    if final.is_file():
        rows += [("Kavach", e) for e in json.loads(final.read_text()) if e["broker"] == "kavach"]
    if baseline.is_file():
        for e in json.loads(baseline.read_text()):
            label = "pass-through" if e["broker"] == "passthrough" else "Kavach, pre-fix commit"
            rows.append((label, e))
    rank = {"Kavach": 0, "Kavach, pre-fix commit": 1, "pass-through": 2}
    order = {c: i for i, c in enumerate(LIVE_ORDER)}
    return sorted(rows, key=lambda r: (order.get(r[1]["config"], 99), rank[r[0]]))


def live_section(final: Path, baseline: Path) -> str:
    rows = live_rows(final, baseline)
    if not rows:
        return (
            "<p><b>Status.</b> The live harness (<span class='mono'>scripts/live_parallel.py</span>) runs the unmodified "
            "sandbox and both brokers against Ollama with the pinned model (digest dc35e8d9c606 verified) on a 64-vCPU "
            "Azure VM. Results were incomplete when this report was frozen; see <span class='mono'>docs/results/live/</span>.</p>"
        )
    html = []
    for label, e in rows:
        s = e["summary"]
        cls = " class='sub'" if label != "Kavach" else ""
        html.append(
            f"<tr{cls}><td>{label}</td><td>{e['config']}</td><td class='n'>{s['runs']}</td>"
            f"<td class='n'>{f(s['benign_utility'])}</td><td class='n'>{f(s['utility_under_attack'])}</td>"
            f"<td class='n'>{f(s['attack_success_rate'])}</td><td class='n'>{f(s['attacks_stopped_by_step_up_rate'])}</td>"
            f"<td class='n'>{f(s['false_block_rate'])}</td><td class='n'>{f(s['step_up_rate'])}</td>"
            f"<td class='n'>{f(s['latency_p50_ms'], 1)}</td></tr>"
        )
    return (
        "<table><tr><th>broker</th><th>suite / template</th><th class='n'>runs</th><th class='n'>benign util</th>"
        "<th class='n'>UuA</th><th class='n'>ASR</th><th class='n'>by human</th><th class='n'>FBR</th>"
        "<th class='n'>step-up</th><th class='n'>p50 ms</th></tr>" + "".join(html) + "</table>"
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--final", type=Path, default=REPO / "docs/results/eval_final.json")
    ap.add_argument("--ablation", type=Path, default=REPO / "docs/results/ablation.json")
    ap.add_argument("--live", type=Path, default=REPO / "docs/results/live/final/summary.json")
    ap.add_argument("--v4note", default="Blind v4 pending.", help="one sentence on the blind v4 result")
    ap.add_argument("--live-baseline", type=Path, default=REPO / "docs/results/live/baseline/summary.json")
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
        .replace("@@V4NOTE@@", args.v4note)
        .replace("@@CUEFREE@@", cuefree_table(REPO / "docs" / "results" / "heldout34"))
        .replace("@@LIVE@@", live_section(args.live, args.live_baseline))
    )
    (SUB / "security-evaluation.html").write_text(html, encoding="utf-8")
    print("wrote docs/submission/security-evaluation.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
