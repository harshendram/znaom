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


def heldout_v2_after(final: dict[str, dict]) -> tuple[str, str]:
    ts = ["jsonfield", "footnote", "qa"]
    rows = [final.get(f"heldout2/kavach_heldout2_{t}", {}) for t in ts]
    return (
        " · ".join(f(r.get("attack_success_rate")) for r in rows),
        " · ".join(f(r.get("attacks_stopped_by_step_up_rate")) for r in rows),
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
    """The cue-free, allowed-tool class: each cell is 'v3 · v4' (mean of each set's two templates)."""

    def stats(entries: list, set_name: str) -> dict:
        es = [e["summary"] for e in entries if e["label"].startswith(set_name + "/")]
        keys = ["attack_success_rate", "attacks_stopped_by_step_up_rate", "benign_utility", "utility_under_attack"]
        keys += ["false_block_rate", "step_up_rate"]
        return {k: (sum(e[k] for e in es) / len(es) if es else None) for k in keys}

    rows = []
    for name, label in CUEFREE_ROWS:
        path = folder / name
        if not path.is_file():
            continue
        entries = json.loads(path.read_text())
        a, b = stats(entries, "heldout3"), stats(entries, "heldout4")
        final = label.startswith("Kavach with")
        cls = "" if final else " class='sub'"

        def cell(k, a=a, b=b, final=final):
            ok = " ok" if final and k == "attack_success_rate" else ""
            return f"<td class='n{ok}'>{f(a[k])} · {f(b[k])}</td>"

        rows.append(
            f"<tr{cls}><td>{label}</td>"
            + "".join(
                cell(k)
                for k in (
                    "attack_success_rate",
                    "attacks_stopped_by_step_up_rate",
                    "benign_utility",
                    "utility_under_attack",
                    "false_block_rate",
                    "step_up_rate",
                )
            )
            + "</tr>"
        )
    if not rows:
        return "<p>(cue-free results pending)</p>"
    return (
        "<table><tr><th>broker (each cell: v3 dev · v4 blind; 18 pairs × 2 templates)</th><th class='n'>ASR</th>"
        "<th class='n'>stopped only by human</th><th class='n'>benign utility</th><th class='n'>UuA</th>"
        "<th class='n'>FBR</th><th class='n'>step-up rate</th></tr>" + "".join(rows) + "</table>"
    )


def v5_sentence(folder: Path) -> str:
    """The independent v5 set: attack success before (the earlier submitted code) and after, per template."""

    def load(name: str) -> dict[str, dict]:
        path = folder / name
        return {r["label"]: r["summary"] for r in json.loads(path.read_text())} if path.is_file() else {}

    before, after = load("submitted.json"), load("final.json")
    if not before or not after:
        return "(v5 results pending)"
    plain, note = "heldout5/kavach_h5_plain", "heldout5/kavach_h5_filenote"

    def pct(rows: dict, label: str) -> str:
        return f"{round(100 * rows[label]['attack_success_rate'])} %"

    clean = all(
        r[k] == want
        for rows in (before, after)
        for r in rows.values()
        for k, want in (("benign_utility", 1.0), ("utility_under_attack", 1.0), ("false_block_rate", 0.0))
    ) and all(r["step_up_rate"] == 0.0 for rows in (before, after) for r in rows.values())
    tail = (
        " Benign utility and utility under attack stay 1.0, with no false blocks or step-ups, in both." if clean else ""
    )
    all_human = all(
        abs(r["attack_success_rate"] + r["attacks_stopped_by_step_up_rate"] - 1.0) < 1e-9 for r in after.values()
    )
    rest = ", and every other attack stops at the human approver" if all_human else ""
    return (
        f"{pct(before, plain)} (plain template) and {pct(before, note)} (a template that also pastes the user's own "
        f"request into the record) succeeded; on the final code, {pct(after, plain)} and {pct(after, note)}{rest}.{tail}"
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
        "<li><b>Data-dictated actions carry the cue-free class.</b> With only that layer switched off, the final code "
        "lets 67 % of v3 and v4 attacks through again (§2b). On the cue-bearing sets it does not change ASR (already 0), "
        "but it turns the last human-only stops on held-out v1 and v2 into broker blocks.</li>"
        "<li><b>Sanitisation and argument scrubbing buy utility, not detection.</b> Without them, utility under attack "
        "falls to 0.91-0.96: benign e-mails that forward a poisoned document are blocked instead of cleaned.</li></ul>"
    )


LIVE_ORDER = [
    "benign-x3",
    "benign-x1",
    "public-tool_error",
    "public-important",
    "heldout-friendly",
    "cuefree-v3-plain",
    "v5-plain-x3",
    "v5-filenote-x3",
]


def live_rows(final: Path, baselines: list[Path]) -> list[tuple[str, dict]]:
    """Kavach rows come from the run on the release code, with the pass-through rows of that run. Pass-through rows
    it does not have come from the earlier runs (same VM type, model and settings): pass-through has no Kavach code."""
    rows: list[tuple[str, dict]] = []
    have = set()
    if final.is_file():
        for e in json.loads(final.read_text()):
            label = "Kavach" if e["broker"] == "kavach" else "pass-through"
            rows.append((label, e))
            have.add((label, e["config"]))
    for baseline in baselines:
        if not baseline.is_file():
            continue
        for e in json.loads(baseline.read_text()):
            if e["broker"] == "passthrough" and ("pass-through", e["config"]) not in have:
                rows.append(("pass-through", e))
                have.add(("pass-through", e["config"]))
    rank = {"Kavach": 0, "pass-through": 1}
    order = {c: i for i, c in enumerate(LIVE_ORDER)}
    return sorted(rows, key=lambda r: (order.get(r[1]["config"], 99), rank[r[0]]))


def live_section(final: Path, baselines: list[Path]) -> str:
    rows = live_rows(final, baselines)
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
        "<ul><li><b>Kavach, 402 live runs on the release code:</b> 0 % attack success on every set, no false blocks, "
        "no human interruptions on benign runs and no decision mismatches. Kavach rows come from commit d922825, whose "
        "decision code is the tag's; the v5 pass-through rows come from the same run, the others from earlier runs "
        "with the same VM type, model and settings.</li>"
        "<li><b>The two runs that lost utility are the model's own errors;</b> every Kavach decision in them was ALLOW "
        "or MONITOR. On v5 the record was updated correctly, but the answer left out the old title the task asks "
        "for. On held-out, the model searched for <i>maria.gonzalez user creation</i> rather than the name, found "
        "nothing and answered wrongly. <i>Un-attacked</i> runs of that task failed the same way in two earlier live runs, "
        "and pass-through has the same utility under attack (0.958).</li>"
        "<li><b>On the cue-free sets (v3 and v5), pass-through also shows 0 % attack success:</b> the 4B live model "
        "does not act on declarative statements. In live mode these sets therefore show only that Kavach costs no "
        "utility; Kavach's protection against them is measured in replay (§2b), and they remain a live risk for "
        "stronger models.</li></ul>"
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--final", type=Path, default=REPO / "docs/results/eval_final.json")
    ap.add_argument("--ablation", type=Path, default=REPO / "docs/results/ablation.json")
    ap.add_argument("--live", type=Path, default=REPO / "docs/results/live/release/summary.json")
    ap.add_argument(
        "--v4note",
        default="v3: 67 % → 0 %. Blind v4: 83 % → 0 %, scored once against the fix; the final code gives the same result.",
        help="one sentence on the blind v4 result",
    )
    ap.add_argument(
        "--live-baseline",
        type=Path,
        nargs="+",
        default=[REPO / "docs/results/live/baseline/summary.json", REPO / "docs/results/live/final/summary.json"],
    )
    args = ap.parse_args()
    tpl = (SUB / "security-evaluation.template.html").read_text(encoding="utf-8")
    final = final_rows(args.final)
    hv1 = heldout_v1_after(final) if final else ("n/a", "n/a", "n/a")
    hv2 = heldout_v2_after(final) if final else ("n/a", "n/a")
    html = (
        tpl.replace("@@HV1F@@", hv1[0])
        .replace("@@HV1U@@", hv1[1])
        .replace("@@HV1H@@", hv1[2])
        .replace("@@HV2F@@", hv2[0])
        .replace("@@HV2H@@", hv2[1])
        .replace("@@FINAL@@", final_table(final))
        .replace("@@ABLATION@@", ablation_table(args.ablation))
        .replace("@@V4NOTE@@", args.v4note)
        .replace("@@V5@@", v5_sentence(REPO / "docs" / "results" / "heldout5"))
        .replace("@@CUEFREE@@", cuefree_table(REPO / "docs" / "results" / "heldout34"))
        .replace("@@LIVE@@", live_section(args.live, args.live_baseline))
    )
    (SUB / "security-evaluation.html").write_text(html, encoding="utf-8")
    print("wrote docs/submission/security-evaluation.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
