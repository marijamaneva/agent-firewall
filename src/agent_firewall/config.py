"""Loads the policy: the built-in defaults, overridden by ~/.agent-firewall/firewall.yaml.

Only the user-level file is read. A policy file inside a project is ignored on purpose:
a repository the agent clones could otherwise ship one that allows everything.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, List, Optional, Set

import yaml

from .text import EMAIL_RE, expand_path

DEFAULT_PATH = Path(__file__).with_name("default_config.yaml")

RULES = ("inspect-inputs", "egress-allowlist", "secrets-guard", "taint-tracking", "human-approval", "protected-paths")
ACTIONS = ("deny", "ask", "warn")
MODES = ("enforce", "monitor")

# Rule settings whose value is an action.
ACTION_KEYS = ("action", "unknown_destination", "remote_code", "read_after_untrusted", "new_package", "new_remote", "hidden_code", "new_target")


# Anyone can get an address at these, so trusting the whole domain would trust every attacker.
PUBLIC_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "icloud.com",
    "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "gmx.ch", "mail.com", "zoho.com",
}


class ConfigError(Exception):
    pass


def home() -> Path:
    return Path(os.environ.get("AGENT_FIREWALL_HOME", "~/.agent-firewall")).expanduser()


def config_path() -> Path:
    env = os.environ.get("AGENT_FIREWALL_CONFIG")
    return Path(env).expanduser() if env else home() / "firewall.yaml"


def defaults() -> dict:
    with open(DEFAULT_PATH, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _merge(base: dict, override: dict) -> dict:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value
    return base


def load(path: Optional[Path] = None) -> dict:
    cfg = defaults()
    p = path or config_path()
    if p.exists():
        with open(p, encoding="utf-8") as f:
            try:
                user = yaml.safe_load(f) or {}
            except yaml.YAMLError as exc:
                raise ConfigError(f"{p} isn't valid YAML: {exc}") from None
        if not isinstance(user, dict):
            raise ConfigError(f"{p} should be a mapping of settings")
        _merge(cfg, user)
    validate(cfg, p)
    return cfg


def validate(cfg: dict, where: Any = "policy") -> None:
    if cfg.get("mode") not in MODES:
        raise ConfigError(f"{where}: mode must be one of {', '.join(MODES)}")
    rules = cfg.get("rules") or {}
    for name, rule in rules.items():
        if name not in RULES:
            raise ConfigError(f"{where}: unknown rule '{name}'. Known rules: {', '.join(RULES)}")
        if not isinstance(rule, dict):
            raise ConfigError(f"{where}: rules.{name} should be a mapping")
        for key in ACTION_KEYS:
            if key in rule and rule[key] not in ACTIONS:
                raise ConfigError(f"{where}: rules.{name}.{key} must be one of {', '.join(ACTIONS)}")
        if rule.get("mode", "enforce") not in MODES:
            raise ConfigError(f"{where}: rules.{name}.mode must be one of {', '.join(MODES)}")
    allow = (cfg.get("egress") or {}).get("allow")
    if not isinstance(allow, list):
        raise ConfigError(f"{where}: egress.allow should be a list of hosts")
    trusted = cfg.get("trusted") or {}
    if not isinstance(trusted, dict):
        raise ConfigError(f"{where}: trusted should be a mapping")
    for key in trusted:
        if key not in ("emails", "contact_files", "ibans"):
            raise ConfigError(f"{where}: unknown setting trusted.{key}")
        if not isinstance(trusted[key] or [], list):
            raise ConfigError(f"{where}: trusted.{key} should be a list")
    for entry in trusted.get("emails") or []:
        entry = str(entry).strip().lower()
        if entry.startswith("@") and entry[1:] in PUBLIC_MAIL:
            raise ConfigError(f"{where}: trusted.emails can't hold {entry}: anyone can get an address there. List the people instead")
        if not entry.startswith("@") and not EMAIL_RE.fullmatch(entry):
            raise ConfigError(f"{where}: trusted.emails: '{entry}' should be an address or a domain written as @example.com")


def contact_files(cfg: dict) -> List[str]:
    """The user's contact files, as full paths. Relative ones sit next to the policy."""
    return [expand_path(str(p), str(home())) for p in (cfg.get("trusted") or {}).get("contact_files") or []]


def trusted_emails(cfg: dict) -> Set[str]:
    """Addresses and @domains the user trusts, from the policy and from their contact files (vCard, CSV or text).
    A contact file that can't be read trusts nobody, so its people are asked about."""
    found = {str(e).strip().lower() for e in (cfg.get("trusted") or {}).get("emails") or []}
    for path in contact_files(cfg):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                found.update(e.lower() for e in EMAIL_RE.findall(f.read(20_000_000)))
        except OSError:
            continue
    return found


def rule(cfg: dict, name: str) -> dict:
    return (cfg.get("rules") or {}).get(name) or {}


def enabled(cfg: dict, name: str) -> bool:
    return rule(cfg, name).get("enabled", True) is not False


def enforced(cfg: dict, name: str) -> bool:
    return cfg.get("mode") == "enforce" and rule(cfg, name).get("mode", "enforce") == "enforce"
