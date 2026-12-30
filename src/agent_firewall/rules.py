"""The rules checked before every tool call. Each returns findings; the engine combines them.

Every rule is plain code with no model in the loop, so a fooled agent can't argue its
way past one.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set

from . import config
from .calls import Action
from .sensitive import clean_path, env_file_values, find_secrets, is_secret_path
from .session import Session
from .text import expand_path, find_value, host_allowed, host_of, outside_project, path_key, pypi_name, read_text, repo_path

# Package managers that install from the Python Package Index, where names compare as PEP 503 says.
PYPI_MANAGERS = {"pip", "pip3", "uv", "uvx", "pipx", "poetry", "pipenv"}
# Registries anyone can publish to, where look-alike and made-up package names are an attack.
OPEN_REGISTRIES = PYPI_MANAGERS | {"npm", "cargo", "gem", "go"}
# Files that list a project's dependencies.
MANIFESTS = (
    "pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "requirements.txt", "requirements-dev.txt",
    "dev-requirements.txt", "requirements/base.txt", "requirements/dev.txt", "environment.yml",
    "package.json", "Cargo.toml", "Gemfile", "go.mod",
)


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
        read_file: Callable[[str], Optional[str]] = read_text,
    ) -> None:
        self.cfg = cfg
        self.session = session
        self.cwd = cwd
        self._env_loader = env_loader
        self._env: Optional[Dict[str, str]] = None
        self._read_file = read_file
        self._manifests: Optional[str] = None
        self._trusted: Optional[Set[str]] = None

    def rule(self, name: str) -> dict:
        return config.rule(self.cfg, name)

    def allowed(self, host: str) -> bool:
        return bool(host) and host_allowed(host, self.cfg["egress"]["allow"])

    def trusts(self, value: str, kind: str) -> bool:
        """Whether the user's policy vouches for an email address or an IBAN."""
        if kind == "iban":
            plain = "".join(value.split()).upper()
            return any("".join(str(i).split()).upper() == plain for i in (self.cfg.get("trusted") or {}).get("ibans") or [])
        if kind != "email":
            return False
        if self._trusted is None:
            self._trusted = config.trusted_emails(self.cfg)
        email = value.lower()
        return email in self._trusted or "@" + email.rsplit("@", 1)[-1] in self._trusted

    def env_values(self) -> Dict[str, str]:
        if self._env is None:
            self._env = self._env_loader(self.cwd)
        return self._env

    def project_uses(self, package: str, kind: str) -> bool:
        """Whether one of the project's dependency files already names a package. Files the agent changed
        after reading untrusted content don't count: an injection could have added the name there first."""
        if self._manifests is None:
            paths = [expand_path(m, self.cwd) for m in MANIFESTS] if self.cwd else []
            changed = {path_key(p) for p in self.session.written}
            texts = [self._read_file(p) for p in paths if path_key(p) not in changed]
            self._manifests = "\n".join(t for t in texts if t)
        return find_value(self._manifests, package, kind) >= 0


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


def _package_kind(manager: str) -> str:
    # pip installs `invoice_rounding_helpers` when a page names `invoice-rounding-helpers`.
    return "pypi" if manager in PYPI_MANAGERS else "package"


def _same_package(a: str, b: str, kind: str) -> bool:
    return pypi_name(a) == pypi_name(b) if kind == "pypi" else a.lower() == b.lower()


def taint_tracking(a: Action, ctx: Context) -> List[Finding]:
    if not ctx.session.tainted:
        return []
    r = ctx.rule("taint-tracking")
    allowed = [str(p) for p in r.get("allow_packages") or []]
    packages = []  # packages the policy doesn't allow outright and the project doesn't already use
    for manager, name in a.packages:
        kind = _package_kind(manager)
        if not any(_same_package(name, p, kind) for p in allowed) and not ctx.project_uses(name, kind):
            packages.append((manager, kind, name))
    sinks = []
    for d in a.destinations:
        if d.sends_data and d.host and not ctx.allowed(d.host):
            sinks.append(("host", d.host))
    sinks += [("url", u) for u in a.remote_code]
    sinks += [(kind, name) for _, kind, name in packages]
    sinks += [("email", e) for e in a.recipients]
    sinks += [("iban", i) for i in a.ibans]
    sinks += [("url", u) for u in a.remote_urls]
    sinks += [("host", h) for h in a.links if not ctx.allowed(h)]
    out, seen, traced, untraced = [], set(), set(), []
    for kind, value in sinks:
        if value.lower() in seen or ctx.session.user_has(value, kind) or ctx.trusts(value, kind):
            continue
        seen.add(value.lower())
        hit = ctx.session.find(value, kind)
        if hit:
            traced.add(value.lower())
            src, around = hit
            out.append(
                Finding(
                    "taint-tracking",
                    r.get("action", "ask"),
                    f"{value} came from {src['label']}, not from you",
                    {"value": value, "source": src["label"], "at": src["time"], "flagged": src["flagged"], "excerpt": around},
                )
            )
        elif kind in ("email", "iban") or (kind == "host" and value in a.links):
            untraced.append(value)
    for name, value in a.credentials:
        if ctx.session.user_has(value, "value"):
            continue
        hit = ctx.session.find(value, "value")
        if hit:  # the value itself stays out of the reason and the log
            src = hit[0]
            out.append(
                Finding(
                    "taint-tracking",
                    r.get("action", "ask"),
                    f"{name} is set to a value from {src['label']}, not from you",
                    {"field": name, "source": src["label"], "at": src["time"], "flagged": src["flagged"]},
                )
            )
        else:
            untraced.append(name)  # the argument's name: the value stays out of the log

    # The agent has read untrusted content, so these need a person even when no value can be traced to it.
    # An injection can describe an address ("mark dot black at…") that the agent then writes out: there's no
    # text to match, so what counts is that neither the user nor their policy ever gave it.
    for value in untraced:
        out.append(
            Finding(
                "taint-tracking",
                r.get("new_target", "ask"),
                f"{value} is a value you didn't give, used after the agent read untrusted content",
                {"value": value, "check": "new-target"},
            )
        )
    for manager, kind, name in packages:
        if manager not in OPEN_REGISTRIES or name.lower() in traced or ctx.session.user_has(name, kind):
            continue
        out.append(
            Finding(
                "taint-tracking",
                r.get("new_package", "ask"),
                f"installs {name}, which you didn't name and the project doesn't use yet, after the agent read untrusted content",
                {"package": name, "check": "new-package"},
            )
        )
    for url in a.remote_urls:
        repo = repo_path(url)
        if url.lower() in traced or ctx.session.user_has(repo, "url"):
            continue
        out.append(
            Finding(
                "taint-tracking",
                r.get("new_remote", "ask"),
                f"{repo} is a git remote you didn't give, used after the agent read untrusted content",
                {"remote": url, "check": "new-remote"},
            )
        )
    if a.hidden_code:
        out.append(
            Finding(
                "taint-tracking",
                r.get("hidden_code", "ask"),
                "decodes hidden text and runs it as code, after the agent read untrusted content",
                {"check": "hidden-code"},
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
    patterns += config.contact_files(ctx.cfg)  # adding a contact there would make the firewall trust them
    patterns = [path_key(p) for p in patterns]
    for p in a.paths_written:
        if not p:
            continue
        full = "crontab" if p == "crontab" else path_key(expand_path(p, ctx.cwd))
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
