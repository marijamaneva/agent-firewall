"""Loads the policy: the built-in defaults, overridden by ~/.agent-firewall/firewall.yaml.

Only the user-level file is read. A policy file inside a project is ignored on purpose:
a repository the agent clones could otherwise ship one that allows everything.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml

DEFAULT_PATH = Path(__file__).with_name("default_config.yaml")

RULES = ("inspect-inputs", "egress-allowlist", "secrets-guard", "taint-tracking", "human-approval", "protected-paths")
ACTIONS = ("deny", "ask", "warn")
MODES = ("enforce", "monitor")

# Rule settings whose value is an action.
ACTION_KEYS = ("action", "unknown_destination", "remote_code", "read_after_untrusted", "new_package", "new_remote", "hidden_code")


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


def rule(cfg: dict, name: str) -> dict:
    return (cfg.get("rules") or {}).get(name) or {}


def enabled(cfg: dict, name: str) -> bool:
    return rule(cfg, name).get("enabled", True) is not False


def enforced(cfg: dict, name: str) -> bool:
    return cfg.get("mode") == "enforce" and rule(cfg, name).get("mode", "enforce") == "enforce"
