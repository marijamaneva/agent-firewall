"""The decision log: one JSON line per checked call or inspected output."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore

MAX_BYTES = 10_000_000


class Audit:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def write(self, record: dict) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if self.path.exists() and self.path.stat().st_size > MAX_BYTES:
                os.replace(self.path, self.path.with_suffix(".jsonl.1"))
            line = json.dumps(record, ensure_ascii=False) + "\n"
            with open(self.path, "a", encoding="utf-8") as f:
                if fcntl is not None:
                    fcntl.flock(f, fcntl.LOCK_EX)
                f.write(line)
        except OSError:
            pass  # a full disk must not break the agent


def tail(path: Path, n: int) -> List[dict]:
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return []
    out = []
    for line in lines[-n:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
