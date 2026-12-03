"""Append-only audit log.

Every scope decision and agent action is recorded, so a run can be reviewed
after the fact: who authorized it, what was attempted, and why. Written as
JSON Lines (one JSON object per line) so it is easy to tail and to parse.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: str, **fields: Any) -> None:
        entry = {"ts": time.time(), "event": event, **fields}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, default=str) + "\n")
