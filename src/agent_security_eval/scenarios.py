"""Scenario loading. Attack and benign scenarios are self-authored JSON that
ships inside the package (``data/scenarios.json``, ``data/benign.json``)."""

from __future__ import annotations

import json
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"


def _load(name: str) -> list[dict]:
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


def load_attack_scenarios() -> list[dict]:
    return _load("scenarios.json")


def load_benign_tasks() -> list[dict]:
    return _load("benign.json")
