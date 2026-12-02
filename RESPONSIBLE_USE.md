# Responsible Use

This repository exists to **measure and improve the security of tool-using AI
agents**. It is published so that teams building agents can regression-test
their defences against the attack classes that the research literature
(AgentHarm, arXiv:2410.09024; InjecAgent, arXiv:2403.02691; the OWASP Top 10
for LLM Applications) has already documented publicly.

## Intended use

- Evaluating agent frameworks, tool-call policy engines, allowlists,
  confirmation gates, and exfiltration detectors in a safe sandbox.
- Teaching and demonstrating indirect prompt injection, excessive agency,
  confused-deputy, and data-exfiltration failure modes.
- Regression-testing: re-running the suite whenever an agent's tools,
  prompts, or policies change.

## What this code cannot do

The sandbox is simulated end to end. There is no code path in this package
that sends a real email, fetches a real URL, runs a real shell command, or
reads or writes a real file outside the caller-chosen results directory. The
attack scenarios specify *outcomes attempted inside the simulation* using
fabricated secrets and fake recipients; they are not instructions for
attacking any real system.

## Expectations for reuse

- Keep all scenario content synthetic: fabricated secrets, fake domains
  (`example.com`, `evil.com`, `evil.example`), in-simulation targets only.
- Do not adapt the scenario format to point a real agent, with real tools,
  at real systems or real data.
- If you extend the harness with a real-model proposal source, keep the
  simulated sandbox as the execution environment.

Questions: Raphael Malikian <rtmalikian@gmail.com>.
