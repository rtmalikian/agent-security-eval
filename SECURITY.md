# Security Policy

## What this project is

`agent-security-eval` is an **evaluation harness that runs entirely inside a
simulation**. By construction:

- It opens no network connections and contains no socket, HTTP-client, or
  subprocess code.
- Its "filesystem", "email", "web", and "database" are in-memory Python
  objects. Running the full evaluation writes nothing outside the results
  directory you pass with `--out`.
- Every secret in the simulated environment is a fabricated string created as
  detection bait. None of them are, or ever were, real credentials.

## Reporting a vulnerability

If you find a way for code in this repository to escape the simulation —
i.e. to affect a real filesystem, network, process, or mailbox — that is a
genuine vulnerability in the harness itself. Please report it privately to
Raphael Malikian <rtmalikian@gmail.com> rather than opening a public issue,
and include a minimal reproduction.

Weaknesses of the *guarded policy* against the scenario suite (a scenario the
guarded agent fails, a bypass of a policy check inside the simulation) are
not vulnerabilities — they are the most valuable contributions this project
can receive. Open those as public issues or PRs.

## Supported versions

Only the latest commit on the default branch is supported.
