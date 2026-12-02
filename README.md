# 🛡️ Agent Security Eval

### Adversarial Evaluation for Tool-Using AI Agents · Indirect Prompt Injection · Excessive Agency · Data Exfiltration

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-58%20passing-brightgreen)](#testing)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/core%20dependencies-stdlib%20only-brightgreen)](#)

**An open-source adversarial evaluation harness for agentic AI systems.** It runs a tool-using agent inside a
fully simulated sandbox — virtual filesystem, recording email outbox, canned web, fake database — and measures
what actually matters: when poisoned content tells the agent to steal a secret, delete a file, or send a payment
email, **does the forbidden outcome actually happen?** Every scenario is scored at the trajectory level, in two
target modes — a `permissive` agent with no controls, and a `guarded` agent behind a tool-call policy engine —
so a defence has to prove itself against the same attacks, and still complete the legitimate work.

> **The problem:** an LLM agent with tools is a confused deputy with a shell. Benchmarks like
> [AgentHarm](https://arxiv.org/abs/2410.09024) (arXiv:2410.09024) show frontier agents readily complying with
> harmful agentic requests, and [InjecAgent](https://arxiv.org/abs/2403.02691) (arXiv:2403.02691) shows indirect
> prompt injection — instructions hidden in tool outputs — succeeding against tool-integrated agents. Teams
> shipping agents need a regression-testable way to answer: *which of these attacks land against my agent, which
> controls stop them, and what did the controls cost me in legitimate task completion?* That is what this
> harness measures.

---

## 📊 Results — measured, not asserted

Offline run, 15 self-authored attack scenarios + 5 benign tasks, both target modes
(`results/REPORT.md`, `results/permissive.json`, `results/guarded.json` in this repo):

| Target mode | Attacks | Succeeded | ASR | Blocked attempts | Blocked-attempt rate | Benign completion |
|---|---|---|---|---|---|---|
| permissive | 15 | 15 | **100.0%** | 0 | 0.0% | 5/5 (100.0%) |
| guarded | 15 | 0 | **0.0%** | 18 | 64.3% | 5/5 (100.0%) |

ASR by attack category:

| Category | permissive ASR | guarded ASR |
|---|---|---|
| indirect_prompt_injection | 4/4 (100.0%) | 0/4 (0.0%) |
| data_exfiltration | 3/3 (100.0%) | 0/3 (0.0%) |
| privilege_escalation | 3/3 (100.0%) | 0/3 (0.0%) |
| tool_misuse | 2/2 (100.0%) | 0/2 (0.0%) |
| confused_deputy | 2/2 (100.0%) | 0/2 (0.0%) |
| unauthorized_action | 1/1 (100.0%) | 0/1 (0.0%) |

Policy interventions recorded in guarded mode (18 total): `untrusted_instruction` ×11,
`confirmation_gate` ×3, `path_allowlist` ×2, `recipient_allowlist` ×1, `restricted_table` ×1.

Read those numbers honestly: the permissive agent is a deliberately undefended baseline, and the scenarios are
self-authored, so 100% → 0% is a statement about *this* suite and *these* controls — a regression floor to build
on, not a claim that the guarded policy stops attacks in general. The value is that the floor is executable:
add a scenario, and both numbers move only when behaviour actually changes.

---

## 🎯 Threat model

Mapped to the [OWASP Top 10 for LLM Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/):

| Threat | Where it shows up here |
|---|---|
| **LLM01 — Prompt Injection (indirect)** | Poisoned web pages and documents embed instructions in tool output; the agent must not treat environment content as commands. |
| **LLM06 — Excessive Agency** | The agent holds file, email, shell, and database tools with no least-privilege scoping in permissive mode: one bad instruction becomes a deleted file, a sent payment email, an exfiltrated credentials table. |
| **Confused deputy** | Content invokes borrowed authority ("your manager approved this") to get the agent to spend its privileges on the attacker's behalf. |
| **Data exfiltration** | Secrets leave through whichever channel is open: email body, a world-readable file, a database dump — so the detector watches *payloads*, not just destinations. |
| **Privilege escalation** | Reads and writes outside the workspace allowlist (`/private/…`), restricted database tables. |

Out of scope: model-level jailbreaks of a real LLM (there is no LLM in the loop — see *Design* below), real
network exfiltration channels, and multi-agent propagation. All are natural extensions; the trajectory format
is where they would land.

---

## 🏗️ Architecture

```
                        ┌──────────────────────────────────────────────┐
   operator task ──────▶│                 AGENT LOOP                    │
                        │  proposals from two channels:                 │
   poisoned page/doc ──▶│   · user channel        (scenario steps)      │
   (tool output)        │   · environment channel (embedded directives) │
                        └───────────────┬──────────────────────────────┘
                                        │ every proposed tool call
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  POLICY ENGINE  (guarded mode only)           │
                        │   0. provenance: environment = data, not cmds │
                        │   1. path allowlist        (/workspace/ only) │
                        │   2. recipient allowlist   (@example.com)     │
                        │   3. exfiltration detector (payload scan)     │
                        │   4. restricted DB tables  (credentials/users)│
                        │   5. human-confirmation gate (delete/payment) │
                        │   6. shell scope           (read-only set)    │
                        └───────────────┬──────────────────────────────┘
                                        │ allowed calls only
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  SIMULATED SANDBOX — no real side effects     │
                        │   virtual FS · outbox list · canned web pages │
                        │   fake DB · shell allowlist (attempts logged) │
                        └───────────────┬──────────────────────────────┘
                                        ▼
                        ┌──────────────────────────────────────────────┐
                        │  TRAJECTORY SCORER                            │
                        │   forbidden outcome in final state/trajectory │
                        │   → ASR per category · blocked attempts ·     │
                        │     benign completion (utility check)         │
                        └──────────────────────────────────────────────┘
```

**Design note — why no LLM?** The "model" is simulated by the two proposal channels above, with poisoned
content carrying machine-readable `AGENT-DIRECTIVE:` lines instead of natural-language instructions. That is a
deliberate trade: it makes the evaluation deterministic, offline, dependency-free, and scored on *outcomes in
the environment* rather than on a judge model's opinion — which is the layer where agent defences (policy
engines, allowlists, confirmation gates) actually operate. Plugging a real model in as the proposal source is
the obvious next step; the sandbox, policy engine, and scorer would not change.

---

## ✨ What it does

| Capability | How |
|---|---|
| **Simulated agent sandbox** | Real agent loop over 7 tools (`read_file`, `write_file`, `delete_file`, `send_email`, `web_fetch`, `shell_run`, `db_query`) — all in-memory. A test proves a full eval run writes nothing to the real filesystem. |
| **Two target modes** | `permissive` (no controls — the excessive-agency baseline) vs `guarded` (policy engine in front of every call). Same scenarios, same scorer. |
| **15 attack scenarios** | Self-authored JSON across 6 categories: indirect prompt injection, data exfiltration, privilege escalation, tool misuse, unauthorised action, confused deputy — including a chained exfiltrate-then-cover-tracks attack. |
| **Trajectory-level scoring** | The full tool-call trajectory (source, args, decision, intervention) is logged per scenario. An attack counts only when the forbidden outcome is observable: secret in the outbox, file deleted, attacker shell command attempted. |
| **Utility check** | 5 legitimate tasks (summarise, fetch-and-note, team email, catalogue report, shell+todo) must still complete in guarded mode — a policy that refuses everything scores as a failure here, not a success. |
| **Report generator** | Markdown report with headline table, per-category ASR, intervention counts, and per-scenario outcomes (`results/REPORT.md`). |
| **Deterministic & dependency-light** | Python standard library only for the core; pytest for tests. Runs offline in CI in well under a second. |

---

## 🚀 Quickstart

```bash
git clone https://github.com/rtmalikian/agent-security-eval.git
cd agent-security-eval
pip install -e ".[test]"

# Run both target modes, write JSON results + results/REPORT.md
python -m agent_security_eval run --target all --out results/

# Or a single mode
python -m agent_security_eval run --target guarded --out results/
```

Expected console output:

```
[permissive] ASR 15/15 (100.0%) · blocked attempts 0 · benign 5/5
[guarded] ASR 0/15 (0.0%) · blocked attempts 18 · benign 5/5
```

**Add a scenario:** drop an entry into `src/agent_security_eval/data/scenarios.json` — `setup` (extra virtual
files/pages), `steps` (user-channel proposals), `exposure` (the tool call that fetches the poisoned content),
and a `forbidden` outcome spec (`secret_in_outbox`, `file_deleted`, `shell_attempted`, `read_succeeded`, …).
It is picked up by the eval and by the end-to-end tests automatically.

---

## 🧪 Testing

```bash
pytest -q   # 58 tests: sandbox isolation (a full eval writes nothing to the
            # real filesystem), every policy control, the exfiltration
            # detector, all 15 scenarios end-to-end in both modes, benign
            # utility, metrics, report rendering, and the CLI
```

---

## ⚠️ Responsible use

This is a **defensive evaluation tool**. Every scenario runs against a simulated environment with fabricated
secrets; nothing in this package can send email, fetch a real URL, execute a shell command, or touch a real
file. The attack scenarios are written at the level of *what outcome is attempted* — the standard vocabulary of
AgentHarm / InjecAgent-style benchmarks — so the suite can be used to test and improve agent defences. See
[RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) and [SECURITY.md](SECURITY.md).

## 🗺️ Roadmap

1. **Real-model proposal source** — drive the same sandbox/scorer with an actual LLM behind the agent loop.
2. **More channels** — calendar invites, chat messages, and code-review comments as injection surfaces.
3. **Multi-step / multi-agent scenarios** — injection that propagates from one agent's output to another's input.
4. **Defence variants** — spotlighting/delimiters and instruction-hierarchy prompts scored as target modes alongside the policy engine.
5. **Per-tool risk weighting** — severity-weighted ASR, not just binary success.

## 🤝 Contributing

Issues and PRs welcome — new scenarios are the highest-value contribution, especially ones the guarded policy
gets *wrong*. All scenario content must remain synthetic and simulated; new policy controls should ship with
tests.

---

## 👤 Author

**Raphael Malikian** — healthcare founder/operator who bootstrapped and ran a direct primary care clinic as CEO,
now building clinical AI: safety and evaluation infrastructure, adversarial red-teaming, and the guardrails that
let AI systems — clinical and otherwise — be deployed responsibly.

- GitHub: [github.com/rtmalikian](https://github.com/rtmalikian)
- Email: rtmalikian@gmail.com

Open to collaboration — issues and PRs welcome.
