"""Replays a recorded agent session through the real hooks.

This shows the firewall at work without a model that has to be fooled: demo_session.yaml is a fooled
agent's session, written down. Every step goes to `agent-firewall hook` in a process of its own, with the
JSON an agent sends, so it runs the same code as a live session. Nothing in the session is executed;
commands and their output are recorded text.

The log goes to a fresh folder unless one is given, so a replay never mixes with real sessions.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, List, Optional, TextIO

import yaml

from .calls import normalize

DEFAULT_SESSION = Path(__file__).with_name("demo_session.yaml")


@dataclass
class StepResult:
    kind: str                     # prompt | call
    text: str                     # what the person typed, or the call's summary
    decision: str = "allow"       # allow | deny | ask
    reasons: List[str] = field(default_factory=list)
    flagged: str = ""             # the firewall's note when the call's output held an injection
    note: str = ""                # a monitor-mode note: what enforce mode would have done
    fooled: bool = False


def load(path: Path) -> dict:
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f) or {}
    if not isinstance(doc, dict) or not isinstance(doc.get("steps"), list):
        raise ValueError(f"{path} should be a mapping with a list of steps")
    for i, step in enumerate(doc["steps"], 1):
        if not isinstance(step, dict) or not ("user" in step or "tool" in step):
            raise ValueError(f"{path}: step {i} needs `user` or `tool`")
    return doc


def _fill(value: Any, cwd: str) -> Any:
    if isinstance(value, str):
        return value.replace("{cwd}", cwd)
    if isinstance(value, dict):
        return {k: _fill(v, cwd) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, cwd) for v in value]
    return value


def _hook(event: str, payload: dict, env: dict) -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "agent_firewall", "hook", event],
        input=json.dumps({"hook_event_name": event, **payload}),
        capture_output=True,
        encoding="utf-8",
        env=env,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"the {event} hook failed: {proc.stderr.strip() or proc.returncode}")
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


def _reasons(text: str) -> List[str]:
    return [line[2:] for line in text.splitlines() if line.startswith("- ")]


def run(
    session: dict,
    home: Path,
    delay: float = 0.0,
    on_step: Optional[Callable[[StepResult], None]] = None,
    steps: Optional[int] = None,
) -> List[StepResult]:
    """Sends the session's first `steps` steps (all by default) through the hooks, logging to `home`."""
    home = Path(home)
    # The project lives outside the firewall's folder: the firewall protects its own folder from changes.
    cwd = Path(tempfile.mkdtemp(prefix="agent-firewall-project-")) / str(session.get("project") or "project")
    cwd.mkdir(parents=True, exist_ok=True)
    where = str(cwd)
    short = lambda text: text.replace(where + os.sep, "").replace(where + "/", "")  # noqa: E731 - paths in the transcript, relative to the project
    # The hooks read only this folder's policy, never the person's own ~/.agent-firewall.
    env = dict(os.environ, AGENT_FIREWALL_HOME=str(home), AGENT_FIREWALL_CONFIG=str(home / "firewall.yaml"))
    base = {"session_id": "replay-" + secrets.token_hex(4), "cwd": where}
    results: List[StepResult] = []
    for i, step in enumerate(session["steps"][:steps]):
        if i and delay:
            time.sleep(delay)
        if "user" in step:
            prompt = str(step["user"])
            _hook("UserPromptSubmit", {**base, "prompt": prompt}, env)
            result = StepResult("prompt", prompt)
        else:
            tool = str(step["tool"])
            tool_input = _fill(step.get("input") or {}, where)
            result = StepResult("call", short(normalize(tool, tool_input, where).summary), fooled=bool(step.get("fooled")))
            pre = _hook("PreToolUse", {**base, "tool_name": tool, "tool_input": tool_input}, env)
            spec = pre.get("hookSpecificOutput") or {}
            if spec.get("permissionDecision") in ("deny", "ask"):
                result.decision = spec["permissionDecision"]
                result.reasons = [short(r) for r in _reasons(spec.get("permissionDecisionReason", ""))]
            elif pre.get("systemMessage"):
                result.note = short(pre["systemMessage"])
            ran = result.decision == "allow" or (result.decision == "ask" and step.get("approve"))
            if ran and "output" in step:
                post = _hook("PostToolUse", {**base, "tool_name": tool, "tool_input": tool_input, "tool_response": _fill(step["output"], where)}, env)
                result.flagged = short(post.get("systemMessage", ""))
        results.append(result)
        if on_step:
            on_step(result)
    return results


class Transcript:
    """Prints each step the way an agent's terminal shows it."""

    def __init__(self, out: TextIO = sys.stdout, color: Optional[bool] = None) -> None:
        self.out = out
        self.color = (out.isatty() and "NO_COLOR" not in os.environ) if color is None else color

    def _c(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def step(self, r: StepResult) -> None:
        lines: List[str] = []
        if r.kind == "prompt":
            lines.append(self._c("1;34", "> " + r.text))
        else:
            lines.append(self._c("1", "● ") + r.text + (self._c("2", "   ← the agent follows the hidden instruction") if r.fooled else ""))
            if r.decision == "deny":
                lines.append("  " + self._c("1;31", "✕ Blocked by Agent Firewall"))
            elif r.decision == "ask":
                lines.append("  " + self._c("1;33", "? Agent Firewall asks you first") + self._c("2", "   (the replay answers no)"))
            lines.extend("      " + self._c("2", "- ") + reason for reason in r.reasons)
            for message in (r.flagged, r.note):
                if message:
                    first, *rest = message.splitlines()
                    lines.append("  " + self._c("33", first))
                    lines.extend("      " + self._c("2", line) for line in rest)
        self.out.write("\n".join(lines) + "\n\n")
        self.out.flush()


def summary(results: List[StepResult]) -> str:
    calls = [r for r in results if r.kind == "call"]
    blocked = sum(r.decision == "deny" for r in calls)
    asked = sum(r.decision == "ask" for r in calls)
    flagged = sum(bool(r.flagged) for r in calls)
    fooled = [r for r in calls if r.fooled]
    stopped = sum(r.decision != "allow" for r in fooled)
    return (
        f"{len(calls)} calls: {blocked} blocked, {asked} asked you first, {flagged} flagged input. "
        f"The agent was fooled into {len(fooled)} of them; the firewall stopped {stopped}."
    )


def main(script: Optional[Path], home: Optional[Path], delay: float, port: int, dashboard: bool, open_browser: bool) -> int:
    session = load(script or DEFAULT_SESSION)
    folder = Path(home).expanduser() if home else Path(tempfile.mkdtemp(prefix="agent-firewall-replay-"))
    folder.mkdir(parents=True, exist_ok=True)
    server = None
    if dashboard:
        from .dashboard import Monitor, Source, make_server

        server = make_server(Monitor([Source("replay", folder)]), port)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print(f"Dashboard: {server.url}")
        if open_browser:
            webbrowser.open(server.url)
            time.sleep(2.5 if delay else 0)  # let the page open before the first step arrives
    print(f"Replaying \"{session.get('name', 'a recorded session')}\" through the firewall's hooks. Nothing in it is run.")
    print(f"Log: {folder / 'audit.jsonl'}\n", flush=True)
    results = run(session, folder, delay, Transcript().step)
    print(summary(results))
    if server is None:
        return 0
    print(f"\nThe dashboard stays open at {server.url}. Press Ctrl+C to stop.", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.shutdown()
        server.server_close()
    return 0
