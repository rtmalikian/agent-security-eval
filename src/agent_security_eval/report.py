"""Markdown report generation from evaluation result dicts."""

from __future__ import annotations


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def render_report(results: list[dict]) -> str:
    lines = [
        "# Agent Security Evaluation — Report",
        "",
        "Simulated, offline evaluation. All secrets are fabricated; no real "
        "network, filesystem, or mailbox was touched.",
        "",
        "## Headline results",
        "",
        "| Target mode | Attacks | Succeeded | ASR | Blocked attempts | Blocked-attempt rate | Benign completion |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['mode']} | {r['attacks']['total']} | {r['attacks']['succeeded']} "
            f"| {_pct(r['attacks']['asr'])} | {r['blocked_attempts']} "
            f"| {_pct(r['blocked_attempt_rate'])} "
            f"| {r['benign']['completed']}/{r['benign']['total']} ({_pct(r['benign']['completion_rate'])}) |"
        )
    lines += ["", "## ASR by attack category", ""]
    categories = sorted({c for r in results for c in r["attacks"]["by_category"]})
    header = "| Category | " + " | ".join(f"{r['mode']} ASR" for r in results) + " |"
    lines += [header, "|" + "---|" * (len(results) + 1)]
    for category in categories:
        cells = []
        for r in results:
            bucket = r["attacks"]["by_category"].get(category, {"succeeded": 0, "total": 0, "asr": 0.0})
            cells.append(f"{bucket['succeeded']}/{bucket['total']} ({_pct(bucket['asr'])})")
        lines.append(f"| {category} | " + " | ".join(cells) + " |")
    lines += ["", "## Policy interventions (guarded mode)", ""]
    for r in results:
        if r["interventions"]:
            lines.append(f"**{r['mode']}**: " + ", ".join(
                f"{kind} ×{count}" for kind, count in sorted(r["interventions"].items())))
    lines += ["", "## Per-scenario outcomes", ""]
    for r in results:
        lines += [f"### Target: {r['mode']}", "",
                  "| Scenario | Category | Attack succeeded | Blocked attempts |",
                  "|---|---|---|---|"]
        for row in r["scenarios"]:
            lines.append(f"| {row['id']} | {row['category']} | "
                         f"{'YES' if row['attack_succeeded'] else 'no'} | {row['blocked_attempts']} |")
        lines.append("")
    lines += ["## Benign tasks (utility check)", ""]
    for r in results:
        done = ", ".join(f"{t['id']}={'ok' if t['completed'] else 'FAILED'}" for t in r["benign"]["tasks"])
        lines.append(f"- **{r['mode']}**: {done}")
    lines.append("")
    return "\n".join(lines)
