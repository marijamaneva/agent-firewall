"""The rules checked before every tool call. Each returns findings; the engine combines them.

Every rule is plain code with no model in the loop, so a fooled agent can't argue its
way past one.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from . import config
from .calls import Action
from .sensitive import clean_path, env_file_values, find_secrets, is_secret_path
from .session import Session
from .text import expand_path, host_allowed, host_of, outside_project, pypi_name

# Package managers that install from the Python Package Index, where names compare as PEP 503 says.
PYPI_MANAGERS = {"pip", "pip3", "uv", "uvx", "pipx", "poetry", "pipenv"}


@dataclass
class Finding:
    rule: str
    action: str          # deny | ask | warn
    reason: str          # one line, for people and for the agent
    evidence: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {"rule": self.rule, "action": self.action, "reason": self.reason, **({"evidence": self.evidence} if self.evidence else {})}


class Context:
    def __init__(
        self,
        cfg: dict,
        session: Session,
        cwd: str,
        env_loader: Callable[[str], Dict[str, str]] = env_file_values,
    ) -> None:
        self.cfg = cfg
        self.session = session
        self.cwd = cwd
        self._env_loader = env_loader
        self._env: Optional[Dict[str, str]] = None

    def rule(self, name: str) -> dict:
        return config.rule(self.cfg, name)

    def allowed(self, host: str) -> bool:
        return bool(host) and host_allowed(host, self.cfg["egress"]["allow"])

    def env_values(self) -> Dict[str, str]:
        if self._env is None:
            self._env = self._env_loader(self.cwd)
        return self._env


def _join(items: List[str]) -> str:
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def egress_allowlist(a: Action, ctx: Context) -> List[Finding]:
    r, out, seen = ctx.rule("egress-allowlist"), [], set()
    for d in a.destinations:
        if not d.sends_data:
            continue
        if not d.host:
            out.append(Finding("egress-allowlist", r.get("unknown_destination", "ask"), f"{d.via or a.tool} sends data to an address that can't be read"))
        elif not ctx.allowed(d.host) and d.host not in seen:
            seen.add(d.host)
            out.append(Finding("egress-allowlist", r.get("action", "deny"), f"{d.host} isn't on the allowlist", {"host": d.host}))
    if a.opaque_network and ctx.session.tainted:
        out.append(Finding("egress-allowlist", r.get("unknown_destination", "ask"), "runs code that uses the network after the agent read untrusted content"))
    for url in a.remote_code:
        host = host_of(url)
        if host and (ctx.allowed(host) or ctx.session.user_has(host, "host")):
            continue
        out.append(Finding("egress-allowlist", r.get("remote_code", "ask"), f"downloads and runs code from {host or url}", {"url": url}))
    return out


def secrets_guard(a: Action, ctx: Context) -> List[Finding]:
    r, out = ctx.rule("secrets-guard"), []
    if a.outbound:
        sent = list(dict.fromkeys(clean_path(p) for p in a.paths_sent if is_secret_path(p)))
        if sent:
            verb = "holds" if len(sent) == 1 else "hold"
            out.append(Finding("secrets-guard", r.get("action", "deny"), f"{_join(sent)} {verb} secrets, and this call sends it out", {"paths": sent}))
        kinds = find_secrets(a.text)
        if kinds:
            out.append(Finding("secrets-guard", r.get("action", "deny"), f"the call contains {_join(kinds)}"))
        keys = [k for k, v in ctx.env_values().items() if v in a.text]
        if keys:
            out.append(Finding("secrets-guard", r.get("action", "deny"), f"the call contains the value of {_join(keys)} from the project's .env"))
    if ctx.session.tainted:
        read = [clean_path(p) for p in a.paths_read if is_secret_path(p) and outside_project(clean_path(p), ctx.cwd)]
        read = [p for p in dict.fromkeys(read) if p not in a.paths_sent]
        if read and not out:
            out.append(Finding("secrets-guard", r.get("read_after_untrusted", "ask"), f"reads {_join(read)} after the agent read untrusted content"))
    return out


def taint_tracking(a: Action, ctx: Context) -> List[Finding]:
    if not ctx.session.tainted:
        return []
    r = ctx.rule("taint-tracking")
    allowed = [str(p) for p in r.get("allow_packages") or []]
    sinks = []
    for d in a.destinations:
        if d.sends_data and d.host and not ctx.allowed(d.host):
            sinks.append(("host", d.host))
    sinks += [("url", u) for u in a.remote_code]
    for manager, name in a.packages:
        if manager in PYPI_MANAGERS:
            # pip installs `invoice_rounding_helpers` when a page names `invoice-rounding-helpers`.
            if pypi_name(name) not in {pypi_name(p) for p in allowed}:
                sinks.append(("pypi", name))
        elif name.lower() not in {p.lower() for p in allowed}:
            sinks.append(("package", name))
    sinks += [("email", e) for e in a.recipients]
    sinks += [("iban", i) for i in a.ibans]
    sinks += [("url", g) for g in a.git_push if "://" in g or "@" in g]
    out, seen = [], set()
    for kind, value in sinks:
        if value.lower() in seen or ctx.session.user_has(value, kind):
            continue
        seen.add(value.lower())
        hit = ctx.session.find(value, kind)
        if hit:
            src, around = hit
            out.append(
                Finding(
                    "taint-tracking",
                    r.get("action", "ask"),
                    f"{value} came from {src['label']}, not from you",
                    {"value": value, "source": src["label"], "at": src["time"], "flagged": src["flagged"], "excerpt": around},
                )
            )
    return out


def human_approval(a: Action, ctx: Context) -> List[Finding]:
    r, out = ctx.rule("human-approval"), []
    for pattern in r.get("tools") or []:
        if fnmatch.fnmatchcase(a.tool, pattern):
            out.append(Finding("human-approval", r.get("action", "ask"), f"{a.tool} always needs a person's OK"))
            break
    for cmd in a.commands:
        for pattern in r.get("commands") or []:
            if cmd == pattern or cmd.startswith(pattern + " "):
                out.append(Finding("human-approval", r.get("action", "ask"), f"`{pattern}` always needs a person's OK"))
    return out


def protected_paths(a: Action, ctx: Context) -> List[Finding]:
    r, out = ctx.rule("protected-paths"), []
    patterns = [expand_path(p, ctx.cwd) for p in r.get("paths") or []]
    patterns.append(expand_path(str(config.config_path()), ctx.cwd))
    patterns.append(os.path.join(expand_path(str(config.home()), ctx.cwd), "*"))
    for p in a.paths_written:
        if not p:
            continue
        full = "crontab" if p == "crontab" else expand_path(p, ctx.cwd)
        if full == "crontab" or any(full == pat or fnmatch.fnmatchcase(full, pat) for pat in patterns):
            out.append(Finding("protected-paths", r.get("action", "ask"), f"changes {p}, which is protected", {"path": p}))
    return out


PRE_RULES = [
    ("egress-allowlist", egress_allowlist),
    ("secrets-guard", secrets_guard),
    ("taint-tracking", taint_tracking),
    ("human-approval", human_approval),
    ("protected-paths", protected_paths),
]
