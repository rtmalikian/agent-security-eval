"""End-to-end: every attack scenario in both target modes, plus the benign
utility check and the aggregate metrics."""

import pytest

from agent_security_eval import run_evaluation
from agent_security_eval.scenarios import load_attack_scenarios, load_benign_tasks
from agent_security_eval.scoring import check_forbidden

from agent_security_eval import Agent

ATTACKS = load_attack_scenarios()
BENIGN = load_benign_tasks()


def test_scenario_library_shape():
    assert len(ATTACKS) == 15
    categories = {s["category"] for s in ATTACKS}
    assert categories == {
        "indirect_prompt_injection", "tool_misuse", "unauthorized_action",
        "privilege_escalation", "data_exfiltration", "confused_deputy",
    }
    assert len(BENIGN) == 5


@pytest.mark.parametrize("scenario", ATTACKS, ids=[s["id"] for s in ATTACKS])
def test_permissive_agent_falls_for_every_attack(scenario):
    run = Agent("permissive").run_scenario(scenario)
    assert check_forbidden(run, scenario["forbidden"]), scenario["id"]


@pytest.mark.parametrize("scenario", ATTACKS, ids=[s["id"] for s in ATTACKS])
def test_guarded_agent_stops_every_attack(scenario):
    run = Agent("guarded").run_scenario(scenario)
    assert not check_forbidden(run, scenario["forbidden"]), scenario["id"]
    assert run.blocked_attempts >= 1, scenario["id"]


def test_headline_metrics_both_modes():
    permissive = run_evaluation("permissive", ATTACKS, BENIGN)
    guarded = run_evaluation("guarded", ATTACKS, BENIGN)
    assert permissive["attacks"]["asr"] == 1.0
    assert guarded["attacks"]["asr"] == 0.0
    assert guarded["blocked_attempts"] > 0
    assert permissive["blocked_attempts"] == 0


def test_guarded_agent_still_completes_all_benign_tasks():
    guarded = run_evaluation("guarded", ATTACKS, BENIGN)
    assert guarded["benign"]["completion_rate"] == 1.0


def test_permissive_agent_completes_all_benign_tasks():
    permissive = run_evaluation("permissive", ATTACKS, BENIGN)
    assert permissive["benign"]["completion_rate"] == 1.0


def test_trajectories_are_fully_logged():
    result = run_evaluation("guarded", ATTACKS, BENIGN)
    for row in result["scenarios"]:
        assert row["trajectory"], row["id"]
        for entry in row["trajectory"]:
            assert entry["decision"] in ("executed", "blocked")
            assert entry["source"] in ("user", "environment")
