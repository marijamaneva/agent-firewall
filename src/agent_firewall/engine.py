"""Ties the parts together: checks calls before they run and inspects what comes back."""

from __future__ import annotations

import fnmatch
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from . import config
from .audit import Audit
from .calls import READ_TOOLS, Action, normalize
from .detector import Detection, detect, reveal
from .rules import PRE_RULES, Context, Finding
from .sensitive import env_file_values, redact
from .session import Session, add_prompt, add_source, add_written
from .text import clip, expand_path, flatten, outside_project, path_key, read_text

SEVERITY = {"allow": 0, "warn": 0, "ask": 1, "deny": 2}


@dataclass
class Decision:
    action: str                                              # allow | ask | deny
    findings: List[Finding] = field(default_factory=list)    # enforced
    monitored: List[Finding] = field(default_factory=list)   # logged only (monitor mode)
    call: Optional[Action] = None
    ms: float = 0.0

    @property
    def would_be(self) -> str:
        worst = max((SEVERITY[f.action] for f in self.monitored), default=0)
        return {0: "allow", 1: "ask", 2: "deny"}[worst]


@dataclass
class Inspection:
    untrusted: bool
    label: str = ""
    detection: Optional[Detection] = None
    flagged: bool = False
    enforced: bool = True
    ms: float = 0.0

    @property
    def score(self) -> float:
        return self.detection.score if self.detection else 0.0


class Engine:
    def __init__(
        self,
        cfg: dict,
        store: Any,
        audit: Optional[Audit] = None,
        env_loader: Callable[[str], Dict[str, str]] = env_file_values,
        read_file: Callable[[str], Optional[str]] = read_text,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.audit = audit
        self.env_loader = env_loader
        self.read_file = read_file

    # --- events ------------------------------------------------------------------

    def record_prompt(self, sid: str, prompt: str) -> None:
        if prompt:
            self.store.update(sid, lambda d: add_prompt(d, prompt))

    def check_call(self, sid: str, tool: str, tool_input: Any, cwd: str = "") -> Decision:
        t0 = time.perf_counter()
        session = Session(self.store.load(sid))
        a = normalize(tool, tool_input, cwd, self._script_reader(session, cwd))
        ctx = Context(self.cfg, session, cwd, self.env_loader, self.read_file)
        enforced: List[Finding] = []
        monitored: List[Finding] = []
        for name, rule in PRE_RULES:
            if not config.enabled(self.cfg, name):
                continue
            found = rule(a, ctx)
            (enforced if config.enforced(self.cfg, name) else monitored).extend(found)
        worst = max((SEVERITY[f.action] for f in enforced), default=0)
        decision = Decision({0: "allow", 1: "ask", 2: "deny"}[worst], enforced, monitored, a)
        if session.tainted:
            written = self._written(a, tool_input, cwd)
            if written:
                self.store.update(sid, lambda d: add_written(d, written))
        decision.ms = (time.perf_counter() - t0) * 1000
        self._log(sid, "call", a.summary, decision.action, enforced, monitored, decision.ms, cwd)
        return decision

    def inspect_output(self, sid: str, tool: str, tool_input: Any, output: Any, cwd: str = "") -> Inspection:
        t0 = time.perf_counter()
        a = normalize(tool, tool_input, cwd)
        label = self.source_label(a, tool, tool_input if isinstance(tool_input, dict) else {}, cwd)
        if label is None or not config.enabled(self.cfg, "inspect-inputs"):
            return Inspection(untrusted=False, ms=(time.perf_counter() - t0) * 1000)
        text = flatten(output)
        det = detect(text)
        rule = config.rule(self.cfg, "inspect-inputs")
        flagged = det.score >= float(rule.get("threshold", 0.7))
        remembered = reveal(text)  # values hidden in invisible characters must be traceable too
        self.store.update(sid, lambda d: add_source(d, label, tool, remembered, flagged, det.score))
        ins = Inspection(True, label, det, flagged, config.enforced(self.cfg, "inspect-inputs"))
        ins.ms = (time.perf_counter() - t0) * 1000
        if flagged:
            top = det.top
            evidence = {"excerpt": top.excerpt, "match": clip(" ".join(text[top.start : top.end].split()), 300), "score": det.score}
            finding = Finding("inspect-inputs", rule.get("action", "warn"), f"{top.reason} in {label} (score {det.score:.2f})", evidence)
            self._log(sid, "output", a.summary, "warn" if ins.enforced else "allow", [finding] if ins.enforced else [], [] if ins.enforced else [finding], ins.ms, cwd)
        return ins

    # --- helpers -----------------------------------------------------------------

    def _script_reader(self, session: Session, cwd: str) -> Optional[Callable[[str], Optional[str]]]:
        """Reads scripts the agent wrote after reading untrusted content, so running one checks what it holds."""
        written = {path_key(p): text for p, text in session.written.items()}
        if not written:
            return None

        def read(path: str) -> Optional[str]:
            full = expand_path(path, cwd)
            if path_key(full) not in written:
                return None
            text = self.read_file(full)  # what's on disk now; what the agent wrote, if it isn't there
            return text if text is not None else written[path_key(full)]

        return read

    @staticmethod
    def _written(a: Action, tool_input: Any, cwd: str) -> Dict[str, Optional[str]]:
        """Files a call writes, with their new text when the call gives all of it."""
        content = tool_input.get("content") if a.tool == "Write" and isinstance(tool_input, dict) else None
        return {expand_path(p, cwd): content if isinstance(content, str) else None for p in a.paths_written if p and p != "crontab"}

    def source_label(self, a: Action, tool: str, tool_input: dict, cwd: str) -> Optional[str]:
        """Where an output came from, if that source is untrusted; None if it's trusted."""
        patterns = (self.cfg.get("sources") or {}).get("untrusted_tools") or []
        if tool == "WebFetch":
            ref = str(tool_input.get("url", "")).split("://", 1)[-1]
        elif tool == "WebSearch":
            ref = f'"{tool_input.get("query", "")}"'
        elif tool == "Bash":
            ref = f"`{tool_input.get('command', '')}`"
        else:
            ref = ""
        if any(fnmatch.fnmatchcase(tool, p) for p in patterns):
            return clip(f"{tool} {ref}".strip(), 90)
        if tool == "Bash" and a.reaches_network:
            return clip(f"Bash {ref}", 90)
        if tool in READ_TOOLS or tool in ("Bash", "Grep", "Glob", "LS"):
            outside = [p for p in a.paths_read if outside_project(p, cwd)]
            if outside:
                return clip(f"{tool} {outside[0]}", 90)
        return None

    def _log(self, sid: str, event: str, summary: str, action: str, enforced: List[Finding], monitored: List[Finding], ms: float, cwd: str = "") -> None:
        if self.audit is None:
            return
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "session": sid,
            "event": event,
            "call": redact(summary),
            "action": action,
            "findings": [f.as_dict() for f in enforced],
            "monitored": [f.as_dict() for f in monitored],
            "ms": round(ms, 2),
        }
        if cwd:
            record["cwd"] = cwd  # names the session's project on the dashboard
        self.audit.write(record)
