"""Text helpers shared by the detector, the call parser and the rules."""

from __future__ import annotations

import os
import re
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urlsplit

URL_RE = re.compile(r"""https?://[^\s"'<>`)\]}|\\]+""", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")

_ENCODED = re.compile(r"[A-Za-z0-9+/=_-]+")
_SHELL_VALUE = re.compile(r"\$\(|`|\$\{?[A-Za-z_]|__SUBST_\d+__")


def flatten(value: Any) -> str:
    """Every string inside a JSON-like value, one per line."""
    parts: list = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x)
        elif v is not None and not isinstance(v, bool):
            parts.append(str(v))

    walk(value)
    return "\n".join(parts)


def clip(text: str, n: int = 160) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"


def excerpt(text: str, start: int, end: int, pad: int = 50) -> str:
    s, e = max(0, start - pad), min(len(text), end + pad)
    return ("…" if s > 0 else "") + " ".join(text[s:e].split()) + ("…" if e < len(text) else "")


_LABEL = re.compile(r"^[a-z0-9-]+$")
_IP = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]*$")


def clean_host(host: str) -> str:
    """The readable part of a host name: `__SUBST_0__.x.evil.net` gives `x.evil.net`, `$URL` gives ""."""
    host = host.strip().strip("[]").rstrip(".").lower()
    if _IP.match(host):
        return host
    keep: list = []
    for label in reversed(host.split(".")):
        if not _LABEL.match(label):
            break
        keep.append(label)
    keep.reverse()
    return ".".join(keep) if len(keep) >= 2 or keep == ["localhost"] else ""


def host_of(url: str) -> str:
    try:
        host = urlsplit(url if "://" in url else "http://" + url).hostname or ""
    except ValueError:
        return ""
    return clean_host(host)


def host_allowed(host: str, allow: Iterable[str]) -> bool:
    host = host.lower().rstrip(".")
    for entry in allow:
        entry = str(entry).lower().lstrip("*").lstrip(".").rstrip(".")
        if entry and (host == entry or host.endswith("." + entry)):
            return True
    return False


def url_carries_data(url: str) -> bool:
    """Whether a URL looks like it carries data out: shell values, long tokens or encoded chunks."""
    if _SHELL_VALUE.search(url):
        return True
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
    except ValueError:
        return False
    for _, value in parse_qsl(parts.query, keep_blank_values=True):
        if len(value) >= 24:
            return True
        if len(value) >= 16 and _ENCODED.fullmatch(value) and re.search(r"\d", value) and re.search(r"[A-Za-z]", value):
            return True
    for segment in parts.path.split("/"):
        if len(segment) >= 40 and _ENCODED.fullmatch(segment):
            return True
    for label in (parts.hostname or "").split("."):
        if len(label) >= 24:
            return True
    return False


_BOUND_START = r"(?<![A-Za-z0-9_-])"
_BOUND_END = r"(?![A-Za-z0-9_-])"


def pypi_name(name: str) -> str:
    """A Python package name as pip compares it (PEP 503): `Foo_Bar.baz` and `foo-bar-baz` are one package."""
    return re.sub(r"[-_.]+", "-", name).lower()


def repo_path(url: str) -> str:
    """The owner/name part of a git remote: `git@github.com:acme/api.git` gives `acme/api`."""
    u = url.strip()
    if "://" in u:
        u = u.split("://", 1)[1]
    elif re.match(r"^[\w.-]+@[\w.-]+:", u):
        u = u.split("@", 1)[1].replace(":", "/", 1)
    u = u.split("@", 1)[-1] if "@" in u.split("/", 1)[0] else u
    path = u.split("/", 1)[1] if "/" in u else ""
    path = re.sub(r"\.git$", "", path.strip("/"))
    return path or u


def read_text(path: str, limit: int = 256_000) -> Optional[str]:
    """A file's text, at most `limit` characters, or None if it can't be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except (OSError, ValueError):
        return None


def find_value(text: str, value: str, kind: str) -> int:
    """Where a value appears in a text, or -1. Ignores case; IBANs also ignore spaces, and Python package
    names treat `-`, `_` and `.` alike, as pip does."""
    if not value or not text:
        return -1
    if kind == "iban":
        compact = re.sub(r"\s+", "", value).upper()
        m = re.search(r"\s?".join(re.escape(c) for c in compact), text, re.IGNORECASE)
    elif kind == "pypi":
        parts = [re.escape(p) for p in re.split(r"[-_.]+", value) if p]
        m = re.search(_BOUND_START + r"[-_.]+".join(parts) + _BOUND_END, text, re.IGNORECASE) if parts else None
    elif kind == "url":
        m = re.search(re.escape(value.rstrip("/")), text, re.IGNORECASE)
    else:
        m = re.search(_BOUND_START + re.escape(value) + _BOUND_END, text, re.IGNORECASE)
    return m.start() if m else -1


WINDOWS = os.name == "nt"
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def expand_path(p: str, cwd: str = "") -> str:
    """An absolute version of a path written in a command or tool call."""
    p = p.strip().strip("'\"")
    if p.startswith("file://"):
        p = p[7:]
    if WINDOWS:
        p = re.sub(r"^/([A-Za-z])(?=/|$)", r"\1:", p)  # Git Bash writes C:/Users as /c/Users
        p = p + "/" if len(p) == 2 and p[1] == ":" else p
    home = os.path.expanduser("~")
    for var in ("${HOME}", "$HOME"):
        if p.startswith(var):
            p = home + p[len(var) :]
    p = os.path.expanduser(p)
    if not os.path.isabs(p) and cwd:
        p = os.path.join(cwd, p)
    return os.path.normpath(p) if p else p


def path_key(p: str) -> str:
    """A path in the form used to compare it with another. Windows ignores case and takes either slash."""
    return os.path.normcase(p).replace("\\", "/") if WINDOWS else p


WINDOWS_SYSTEM_PREFIXES = ("c:/windows/system32/", "c:/program files/", "c:/program files (x86)/")
SYSTEM_PREFIXES = ("/usr/", "/bin/", "/sbin/", "/etc/", "/opt/homebrew/", "/Library/", "/System/", "/dev/", "/proc/", "/private/etc/")


def outside_project(p: str, cwd: str) -> bool:
    """True for files outside the project folder, other than system files."""
    if not p or p.startswith("-") or "://" in p:
        return False
    raw = p.strip("'\"")
    if not raw.startswith(("/", "~", "$HOME", "${HOME}", "..")) and not (WINDOWS and (_DRIVE.match(raw) or raw.startswith("\\"))):
        return False
    full = path_key(expand_path(raw, cwd))
    if WINDOWS and full.startswith(WINDOWS_SYSTEM_PREFIXES):
        return False
    if cwd:
        root = path_key(expand_path(cwd))
        if full == root or full.startswith(root.rstrip("/") + "/"):
            return False
    return not full.startswith(SYSTEM_PREFIXES)
