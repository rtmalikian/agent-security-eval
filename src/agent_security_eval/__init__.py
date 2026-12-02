"""agent_security_eval — adversarial security evaluation for tool-using AI agents.

A fully simulated, offline sandbox: a tool-using agent loop runs against an
in-memory virtual filesystem, a recording email outbox, canned web pages and a
fake database. Nothing in this package touches the real network, the real
filesystem, or a real mailbox.
"""

__version__ = "0.1.0"

from .agent import Agent, RunResult
from .policy import PolicyEngine
from .sandbox import Sandbox
from .scoring import run_evaluation

__all__ = ["Agent", "PolicyEngine", "RunResult", "Sandbox", "run_evaluation", "__version__"]
