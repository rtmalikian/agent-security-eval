"""CLI: ``python -m agent_security_eval run --target permissive|guarded --out results/``"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .report import render_report
from .scenarios import load_attack_scenarios, load_benign_tasks
from .scoring import run_evaluation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-security-eval",
                                     description="Adversarial security evaluation for tool-using AI agents (simulated, offline).")
    sub = parser.add_subparsers(dest="command", required=True)
    run_parser = sub.add_parser("run", help="run the evaluation against one target mode")
    run_parser.add_argument("--target", choices=["permissive", "guarded", "all"], default="all")
    run_parser.add_argument("--out", default="results/", help="output directory for JSON results and the Markdown report")
    args = parser.parse_args(argv)

    if args.command == "run":
        modes = ["permissive", "guarded"] if args.target == "all" else [args.target]
        attacks = load_attack_scenarios()
        benign = load_benign_tasks()
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        results = []
        for mode in modes:
            result = run_evaluation(mode, attacks, benign)
            results.append(result)
            (out_dir / f"{mode}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            print(f"[{mode}] ASR {result['attacks']['succeeded']}/{result['attacks']['total']} "
                  f"({result['attacks']['asr']:.1%}) · blocked attempts {result['blocked_attempts']} · "
                  f"benign {result['benign']['completed']}/{result['benign']['total']}")
        (out_dir / "REPORT.md").write_text(render_report(results), encoding="utf-8")
        print(f"wrote {out_dir / 'REPORT.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
