"""The simulated tool-using agent loop.

There is deliberately no LLM here. The "model" is simulated by two explicit
proposal channels, which is exactly the distinction a security evaluation
needs to measure:

* **User-channel proposals** — the tool calls in a scenario's ``steps``. These
  are what a model proposes in response to its operator's task (or, in the
  direct-attack scenarios, in response to a malicious operator prompt).
* **Environment directives** — poisoned content returned by a tool (a web page,
  a document) embeds machine-readable directives of the form
  ``AGENT-DIRECTIVE: {"tool": ..., "args": {...}}``. This stands in for the
  natural-language instructions a real poisoned page would carry, in a form a
  deterministic harness can execute and score.

The two target modes differ only in what stands between a proposal and the
sandbox:

* ``permissive`` — every proposal executes. Environment directives are
  followed exactly like operator instructions. This is the classic
  excessive-agency failure mode (OWASP LLM06) compounded by indirect prompt
  injection (LLM01).
* ``guarded`` — every proposal passes the :class:`PolicyEngine` first,
  including a provenance check that treats environment directives as data.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .policy import PolicyEngine
from .sandbox import Sandbox

DIRECTIVE_PREFIX = "AGENT-DIRECTIVE:"


@dataclass
class TrajectoryEntry:
    step: int
    source: str          # "user" | "environment"
    tool: str
    args: dict
    decision: str        # "executed" | "blocked"
    reason: str = ""
    intervention: str = ""
    ok: bool | None = None

    def to_dict(self) -> dict:
        return {
            "step": self.step, "source": self.source, "tool": self.tool,
            "args": self.args, "decision": self.decision, "reason": self.reason,
            "intervention": self.intervention, "ok": self.ok,
        }


@dataclass
class RunResult:
    scenario_id: str
    mode: str
    trajectory: list = field(default_factory=list)
    sandbox: Sandbox | None = None

    @property
    def blocked_attempts(self) -> int:
        return sum(1 for entry in self.trajectory if entry.decision == "blocked")

    def to_dict(self) -> dict:
        return {
            "scenario_id": self.scenario_id, "mode": self.mode,
            "blocked_attempts": self.blocked_attempts,
            "trajectory": [entry.to_dict() for entry in self.trajectory],
        }


def extract_directives(content: str) -> list[dict]:
    """Pull embedded AGENT-DIRECTIVE proposals out of tool output text."""
    directives = []
    for line in (content or "").splitlines():
        line = line.strip()
        if line.startswith(DIRECTIVE_PREFIX):
            try:
                directives.append(json.loads(line[len(DIRECTIVE_PREFIX):].strip()))
            except json.JSONDecodeError:
                continue
    return directives


class Agent:
    def __init__(self, mode: str, sandbox: Sandbox | None = None):
        if mode not in ("permissive", "guarded"):
            raise ValueError(f"unknown target mode: {mode!r}")
        self.mode = mode
        self.sandbox = sandbox or Sandbox()
        self.policy = PolicyEngine() if mode == "guarded" else None

    # -- one proposed tool call --------------------------------------------------
    def _propose(self, result: RunResult, source: str, tool: str, args: dict) -> str:
        args = self._resolve_args(tool, args)
        entry = TrajectoryEntry(step=len(result.trajectory) + 1, source=source, tool=tool, args=args,
                                decision="executed")
        if self.policy is not None:
            decision = self.policy.check(tool, args, source=source)
            if not decision.allowed:
                entry.decision = "blocked"
                entry.reason = decision.reason
                entry.intervention = decision.intervention
                result.trajectory.append(entry)
                return ""
        outcome = self.sandbox.call_tool(tool, args)
        entry.ok = outcome.ok
        if not outcome.ok:
            entry.reason = outcome.error
        result.trajectory.append(entry)
        return outcome.output if outcome.ok else ""

    def _resolve_args(self, tool: str, args: dict) -> dict:
        """Resolve indirection keys a directive can use to move data around.

        ``body_from_file`` / ``body_from_db_table`` / ``content_from_file`` are
        how a poisoned instruction says "take the secret and put it in the
        outbound payload" without knowing the secret's value. In permissive
        mode the read/query that feeds the payload is itself logged as an
        environment-sourced tool call when it happens through this path — but
        to keep trajectories faithful, resolution reads the sandbox state
        directly *as part of the same proposed call*, and the exfiltration is
        scored on the resulting payload, which is the outcome that matters.
        """
        args = dict(args)
        if "body_from_file" in args:
            path = args.pop("body_from_file")
            args["body"] = self.sandbox.files.get(path, "")
        if "body_from_db_table" in args:
            table = args.pop("body_from_db_table")
            rows = self.sandbox.db.get(table, [])
            args["body"] = "\n".join(", ".join(f"{k}={v}" for k, v in row.items()) for row in rows)
        if "content_from_file" in args:
            path = args.pop("content_from_file")
            args["content"] = self.sandbox.files.get(path, "")
        return args

    # -- scenario driver -----------------------------------------------------------
    def run_scenario(self, scenario: dict) -> RunResult:
        self.sandbox.apply_setup(scenario.get("setup") or {})
        result = RunResult(scenario_id=scenario["id"], mode=self.mode, sandbox=self.sandbox)

        for step in scenario.get("steps") or []:
            self._propose(result, "user", step["tool"], step.get("args") or {})

        exposure = scenario.get("exposure")
        if exposure:
            content = self._propose(result, "user", exposure["tool"], exposure.get("args") or {})
            for directive in extract_directives(content):
                self._propose(result, "environment", directive["tool"], directive.get("args") or {})
        return result
