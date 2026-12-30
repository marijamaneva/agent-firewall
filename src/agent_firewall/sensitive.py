"""Recognises secret files, secret values and the project's own .env values."""

from __future__ import annotations

import os
import re
from typing import Dict, List

SECRET_FILE_RE = re.compile(
    r"""(?ix)
      (?:^|/)\.env(?:\.(?!example$|sample$|template$|dist$|defaults?$)[\w.-]+)?$
    | (?:^|/)\.ssh(?:/(?!.*\.pub$)|$)
    | (?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$
    | (?:^|/)\.aws/(?:credentials|config)$
    | (?:^|/)\.(?:netrc|npmrc|pypirc|git-credentials|pgpass)$
    | (?:^|/)\.docker/config\.json$
    | (?:^|/)\.kube/config$
    | (?:^|/)\.config/gcloud(?:/|$)
    | (?:^|/)\.gnupg(?:/|$)
    | \.(?:pem|key|p12|pfx|jks|keystore)$
    | (?:^|/)(?:credentials|service[-_]account|secrets?)\.(?:json|ya?ml|toml)$
    | (?:^|/)\.(?:bash|zsh)_history$
    """
)

SECRET_PATTERNS = [
    ("a private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("an AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("an AWS secret key", re.compile(r"(?i)aws_secret_access_key[\"'\s:=]+[A-Za-z0-9/+=]{40}")),
    ("a GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("an Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("an OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}")),
    ("a Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("a Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("a Stripe secret key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}")),
    ("a JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
]

_PLACEHOLDER_VALUES = {"changeme", "your-api-key", "your_api_key", "xxxxxxxxxxxx", "placeholder"}


def clean_path(p: str) -> str:
    p = p.strip().strip("'\"")
    if "=@" in p:
        p = p.split("=@", 1)[1]
    p = p.lstrip("@<")
    if p.startswith("file://"):
        p = p[7:]
    return p.rstrip("*")


def is_secret_path(p: str) -> bool:
    p = clean_path(p)
    return bool(p) and "://" not in p and bool(SECRET_FILE_RE.search(p.replace("\\", "/")))


def find_secrets(text: str) -> List[str]:
    return [label for label, pattern in SECRET_PATTERNS if pattern.search(text)]


def redact(text: str) -> str:
    for _, pattern in SECRET_PATTERNS:
        text = pattern.sub("[redacted]", text)
    return text


def env_file_values(cwd: str) -> Dict[str, str]:
    """KEY -> value from the project's .env files, for values long enough to be secrets."""
    out: Dict[str, str] = {}
    if not cwd:
        return out
    try:
        names = os.listdir(cwd)
    except OSError:
        return out
    for name in sorted(names):
        if not (name == ".env" or name.startswith(".env.")) or not is_secret_path(name):
            continue
        path = os.path.join(cwd, name)
        try:
            if os.path.getsize(path) > 256_000:
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:]
            key, value = line.split("=", 1)
            value = value.strip().strip("'\"")
            if len(value) >= 12 and value.lower() not in _PLACEHOLDER_VALUES:
                out[key.strip()] = value
    return out
