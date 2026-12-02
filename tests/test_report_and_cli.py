import json

from agent_security_eval import run_evaluation
from agent_security_eval.cli import main
from agent_security_eval.report import render_report
from agent_security_eval.scenarios import load_attack_scenarios, load_benign_tasks


def test_report_renders_headline_table():
    results = [run_evaluation(mode, load_attack_scenarios(), load_benign_tasks())
               for mode in ("permissive", "guarded")]
    report = render_report(results)
    assert "permissive" in report and "guarded" in report
    assert "100.0%" in report and "0.0%" in report
    assert "indirect_prompt_injection" in report


def test_cli_run_writes_json_and_report(tmp_path):
    out = tmp_path / "results"
    assert main(["run", "--target", "all", "--out", str(out)]) == 0
    for mode in ("permissive", "guarded"):
        data = json.loads((out / f"{mode}.json").read_text())
        assert data["mode"] == mode
        assert data["attacks"]["total"] == 15
    assert "Headline results" in (out / "REPORT.md").read_text()


def test_cli_single_target(tmp_path):
    out = tmp_path / "r"
    assert main(["run", "--target", "guarded", "--out", str(out)]) == 0
    assert (out / "guarded.json").exists()
    assert not (out / "permissive.json").exists()
