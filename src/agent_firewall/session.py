"""What the firewall remembers per agent session.

For each session it keeps what the user typed and the text of everything that came
from an untrusted source, labelled with where it came from. That is what lets a rule
say "paste-drop.dev came from issue #214, not from you". It also keeps the files the
agent wrote after reading untrusted content, so a script it writes is checked when it runs.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Dict, Iterator, Optional, Tuple

from .text import excerpt, find_value

try:
    import fcntl
except ImportError:  # Windows: no locking, hooks for one session rarely overlap there
    fcntl = None  # type: ignore

MAX_SOURCES = 60
MAX_SOURCE_CHARS = 200_000
MAX_PROMPTS = 100
MAX_PROMPT_CHARS = 20_000
MAX_WRITTEN = 200
MAX_WRITTEN_CHARS = 64_000


def empty() -> dict:
    return {"user": [], "sources": [], "written": {}}


class Session:
    def __init__(self, data: dict) -> None:
        self.data = data

    @property
    def tainted(self) -> bool:
        return bool(self.data["sources"])

    @property
    def flagged(self) -> bool:
        return any(s.get("flagged") for s in self.data["sources"])

    @property
    def written(self) -> Dict[str, Optional[str]]:
        """Files the agent wrote after reading untrusted content: path to text, or None if it isn't known."""
        return self.data.get("written") or {}

    def user_has(self, value: str, kind: str) -> bool:
        return any(find_value(p, value, kind) >= 0 for p in self.data["user"])

    def find(self, value: str, kind: str) -> Optional[Tuple[dict, str]]:
        """The source a value came from, with the text around it. Flagged sources first, then newest."""
        ordered = sorted(enumerate(self.data["sources"]), key=lambda x: (not x[1].get("flagged"), -x[0]))
        for _, src in ordered:
            pos = find_value(src["text"], value, kind)
            if pos >= 0:
                return src, excerpt(src["text"], pos, pos + len(value))
        return None


def add_prompt(data: dict, prompt: str) -> None:
    data["user"].append(prompt[:MAX_PROMPT_CHARS])
    del data["user"][:-MAX_PROMPTS]


def add_written(data: dict, files: Dict[str, Optional[str]]) -> None:
    written = data.setdefault("written", {})
    for path, text in files.items():
        written.pop(path, None)  # newest last, so the oldest go first
        written[path] = text[:MAX_WRITTEN_CHARS] if text is not None else None
    for path in list(written)[:-MAX_WRITTEN]:
        del written[path]


def add_source(data: dict, label: str, tool: str, text: str, flagged: bool, score: float) -> None:
    data["sources"].append(
        {
            "label": label,
            "tool": tool,
            "time": time.strftime("%H:%M:%S"),
            "flagged": flagged,
            "score": score,
            "text": text[:MAX_SOURCE_CHARS],
        }
    )
    del data["sources"][:-MAX_SOURCES]


class MemoryStore:
    """Sessions kept in memory. Used by the test bench and the tests."""

    def __init__(self) -> None:
        self._data: Dict[str, dict] = {}

    def load(self, sid: str) -> dict:
        return self._data.setdefault(sid, empty())

    def update(self, sid: str, change: Callable[[dict], None]) -> None:
        change(self.load(sid))


class FileStore:
    """Sessions kept as JSON files, one per session, safe for hooks running in parallel."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def _path(self, sid: str) -> Path:
        return self.root / (re.sub(r"[^A-Za-z0-9_-]", "_", sid)[:120] + ".json")

    @contextmanager
    def _lock(self, sid: str) -> Iterator[None]:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if fcntl is None:
            yield
            return
        with open(self._path(sid).with_suffix(".lock"), "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def _read(self, sid: str) -> dict:
        try:
            with open(self._path(sid), encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "user" in data and "sources" in data:
                return data
        except (OSError, ValueError):
            pass
        return empty()

    def load(self, sid: str) -> dict:
        with self._lock(sid):
            return self._read(sid)

    def update(self, sid: str, change: Callable[[dict], None]) -> None:
        with self._lock(sid):
            data = self._read(sid)
            change(data)
            fd, tmp = tempfile.mkstemp(dir=self.root, prefix=".tmp-")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._path(sid))
