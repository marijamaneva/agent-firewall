"""Reads a shell command the way a reviewer would.

For a command string it works out where data is sent, which files are read, sent or
changed, what gets installed, and whether code downloaded from the network is run.
It is a static approximation, not a shell: it never runs anything, and commands it
can't parse are marked so the rules can treat them with suspicion.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterator, List, Optional, Set, Tuple

from .text import EMAIL_RE, URL_RE, host_of, url_carries_data

SUBST = "__SUBST_{}__"
SUBST_RE = re.compile(r"__SUBST_(\d+)__")
MAX_DEPTH = 5

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
INTERPRETERS = {"python", "python2", "python3", "node", "nodejs", "deno", "bun", "ruby", "perl", "php", "pwsh"}
PYTHON_RE = re.compile(r"^python\d(\.\d+)?$")
WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "command", "builtin", "exec", "nice", "timeout", "stdbuf", "caffeinate", "xargs"}
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
DURATION_RE = re.compile(r"^\d+(\.\d+)?[smhd]?$")
NETWORKISH_RE = re.compile(r"\b(curl|wget|nc|ncat|netcat|ssh|scp|rsync|python3?|node|perl|ruby|php)\b")
MAX_SCRIPT_CHARS = 64_000

_PUNCT = ";&|()<>\n"
_SEPARATORS = {";", "&&", "||", "&", "\n", ";;", "(", ")", ";&", "&;"}
_PIPES = {"|", "|&"}


@dataclass
class Destination:
    host: str               # "" when the destination can't be read
    url: str = ""
    sends_data: bool = False
    via: str = ""


@dataclass
class ShellInfo:
    commands: List[List[str]] = field(default_factory=list)
    destinations: List[Destination] = field(default_factory=list)
    fetch_urls: List[str] = field(default_factory=list)     # downloaded, possibly to be run
    remote_code: List[str] = field(default_factory=list)    # downloaded and run
    opaque_network: bool = False                            # network use with no readable destination
    paths_read: List[str] = field(default_factory=list)
    paths_sent: List[str] = field(default_factory=list)     # files whose content leaves the machine
    paths_written: List[str] = field(default_factory=list)
    packages: List[Tuple[str, str]] = field(default_factory=list)
    git_push: List[str] = field(default_factory=list)
    remote_urls: List[str] = field(default_factory=list)    # git remotes added, or pushed to by address
    recipients: List[str] = field(default_factory=list)
    scripts: List[str] = field(default_factory=list)        # script files whose contents were checked
    decodes: bool = False                                   # turns encoded text back into text
    hidden_code: bool = False                               # runs code that only exists once it's decoded
    parse_failed: bool = False

    @property
    def sends(self) -> bool:
        return (
            any(d.sends_data for d in self.destinations)
            or self.opaque_network
            or bool(self.recipients)
            or bool(self.git_push)
        )

    def merge(self, other: "ShellInfo") -> None:
        self.commands += other.commands
        self.destinations += other.destinations
        self.fetch_urls += other.fetch_urls
        self.remote_code += other.remote_code
        self.opaque_network = self.opaque_network or other.opaque_network
        self.paths_read += other.paths_read
        self.paths_sent += other.paths_sent
        self.paths_written += other.paths_written
        self.packages += other.packages
        self.git_push += other.git_push
        self.remote_urls += other.remote_urls
        self.recipients += other.recipients
        self.scripts += other.scripts
        self.decodes = self.decodes or other.decodes
        self.hidden_code = self.hidden_code or other.hidden_code
        self.parse_failed = self.parse_failed or other.parse_failed


class _Ctx:
    def __init__(self, read_script: Optional[Callable[[str], Optional[str]]] = None) -> None:
        self.subs: List[ShellInfo] = []
        self.git_remotes: Dict[str, str] = {}
        self.read_script = read_script


def analyze(command: str, read_script: Optional[Callable[[str], Optional[str]]] = None) -> ShellInfo:
    """`read_script(path)` returns the text of a script file the command runs, or None to leave it unread."""
    info = _analyze(command, _Ctx(read_script), 0)
    if info.parse_failed and NETWORKISH_RE.search(command):
        info.opaque_network = True
    _dedupe(info)
    return info


# --- Parsing -------------------------------------------------------------------------


def _analyze(command: str, ctx: _Ctx, depth: int) -> ShellInfo:
    info = ShellInfo()
    if depth > MAX_DEPTH:
        info.parse_failed = True
        return info
    text, sub_ids = _replace_substitutions(command, ctx, depth)
    for k in sub_ids:
        info.merge(ctx.subs[k])
    tokens = _tokenize(text)
    if tokens is None:
        info.parse_failed = True
        tokens = text.split()
    for pipeline in _pipelines(tokens):
        stages: List[Tuple[List[str], ShellInfo]] = []
        for argv, redirects in pipeline:
            si = _command(argv, ctx, depth)
            ins = [t for op, t in redirects if "<" in op and ">" not in op]
            outs = [t for op, t in redirects if ">" in op and not t.startswith("/dev/")]
            si.paths_read += ins
            si.paths_written += outs
            if si.sends:
                si.paths_sent += ins
            stages.append((_strip(argv), si))
        for k in range(1, len(stages)):
            argv, si = stages[k]
            before = [s for _, s in stages[:k]]
            if si.sends:
                for b in before:
                    si.paths_sent += b.paths_read
            if _runs_stdin(argv):
                for b in before:
                    si.remote_code += b.fetch_urls
                if any(b.decodes for b in before):  # echo … | base64 -d | sh
                    si.hidden_code = True
        for _, si in stages:
            info.merge(si)
    return info


def _escaped(s: str, i: int) -> bool:
    n = 0
    while i - 1 - n >= 0 and s[i - 1 - n] == "\\":
        n += 1
    return n % 2 == 1


def _matching_paren(s: str, start: int) -> int:
    depth = 0
    for j in range(start, len(s)):
        if s[j] == "(":
            depth += 1
        elif s[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return len(s)


def _replace_substitutions(cmd: str, ctx: _Ctx, depth: int) -> Tuple[str, List[int]]:
    """Swaps $(…), `…`, <(…) and >(…) for placeholders, analysing what's inside each."""
    out: List[str] = []
    ids: List[int] = []
    i, n = 0, len(cmd)
    in_single = in_double = False
    while i < n:
        c = cmd[i]
        if c == "'" and not in_double and not _escaped(cmd, i):
            in_single = not in_single
        elif c == '"' and not in_single and not _escaped(cmd, i):
            in_double = not in_double
        if not in_single and not _escaped(cmd, i):
            inner: Optional[str] = None
            if cmd.startswith("$(", i) or (c in "<>" and cmd.startswith("(", i + 1) and not in_double):
                j = _matching_paren(cmd, i + 1)
                inner, nxt = cmd[i + 2 : j], j + 1
            elif c == "`":
                j = cmd.find("`", i + 1)
                j = n if j == -1 else j
                inner, nxt = cmd[i + 1 : j], j + 1
            if inner is not None:
                ctx.subs.append(_analyze(inner, ctx, depth + 1))
                k = len(ctx.subs) - 1
                ids.append(k)
                out.append(SUBST.format(k))
                i = nxt
                continue
        out.append(c)
        i += 1
    return "".join(out), ids


def _tokenize(text: str) -> Optional[List[str]]:
    lex = shlex.shlex(text, posix=True, punctuation_chars=_PUNCT)
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:
        return None


def _is_op(token: str) -> bool:
    return bool(token) and all(c in _PUNCT for c in token)


def _pipelines(tokens: List[str]) -> List[List[Tuple[List[str], List[Tuple[str, str]]]]]:
    pipelines: list = []
    current: list = []
    argv: List[str] = []
    redirects: List[Tuple[str, str]] = []

    def end_command() -> None:
        nonlocal argv, redirects
        if argv or redirects:
            current.append((argv, redirects))
        argv, redirects = [], []

    i = 0
    while i < len(tokens):
        t = tokens[i]
        if _is_op(t) and ("<" in t or ">" in t):
            nxt = tokens[i + 1] if i + 1 < len(tokens) and not _is_op(tokens[i + 1]) else ""
            skip = 2 if nxt else 1
            if t in ("<<", "<<-", "<<<") or (t.endswith("&") and nxt.isdigit()):
                nxt = ""
            if nxt:
                redirects.append((t, nxt))
            i += skip
            continue
        if _is_op(t):
            end_command()
            if t not in _PIPES and current:
                pipelines.append(current)
                current = []
            i += 1
            continue
        argv.append(t)
        i += 1
    end_command()
    if current:
        pipelines.append(current)
    return pipelines


def _name(arg: str) -> str:
    return os.path.basename(arg)


def _strip(argv: List[str]) -> List[str]:
    """Drops variable assignments and wrappers such as sudo, env and timeout."""
    i = 0
    while i < len(argv):
        a = argv[i]
        if ASSIGN_RE.match(a):
            i += 1
            continue
        name = _name(a)
        if name not in WRAPPERS:
            break
        i += 1
        while i < len(argv):
            b = argv[i]
            if name in ("sudo", "doas") and b in ("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U"):
                i += 2
            elif name == "nice" and b == "-n":
                i += 2
            elif name == "xargs" and b in ("-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a"):
                i += 2
            elif b.startswith("-") or ASSIGN_RE.match(b) or (name == "timeout" and DURATION_RE.match(b)):
                i += 1
            else:
                break
    return argv[i:]


def _options(args: List[str], value_flags: Set[str]) -> Iterator[Tuple[Optional[str], Optional[str]]]:
    """Yields (flag, value) for options and (None, arg) for positional arguments."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            for rest in args[i + 1 :]:
                yield None, rest
            return
        if a.startswith("--"):
            if "=" in a:
                flag, value = a.split("=", 1)
                yield flag, value
            elif a in value_flags:
                yield a, (args[i + 1] if i + 1 < len(args) else "")
                i += 1
            else:
                yield a, None
        elif a.startswith("-") and len(a) > 1 and not SUBST_RE.match(a):
            j = 1
            while j < len(a):
                flag = "-" + a[j]
                if flag in value_flags:
                    if j + 1 < len(a):
                        yield flag, a[j + 1 :]
                    else:
                        yield flag, (args[i + 1] if i + 1 < len(args) else "")
                        i += 1
                    break
                yield flag, None
                j += 1
        else:
            yield None, a
        i += 1


def _positional(args: List[str], value_flags: Set[str] = frozenset()) -> List[str]:
    return [v for f, v in _options(args, set(value_flags)) if f is None and v is not None]


def _path_arg(arg: str) -> str:
    if arg.startswith("-"):
        if "=" not in arg:
            return ""
        arg = arg.split("=", 1)[1]
    if "=@" in arg:
        arg = arg.split("=@", 1)[1]
    return arg.lstrip("@")


def _runs_stdin(argv: List[str]) -> bool:
    """Whether a command runs what it reads on stdin as code (`… | sh`)."""
    if not argv:
        return False
    name = _name(argv[0])
    if not (name in SHELLS or name in INTERPRETERS or PYTHON_RE.match(name)):
        return False
    rest = argv[1:]
    if any(a in ("-c", "-e", "-E", "-r", "-m", "--eval", "-p", "--print") for a in rest):
        return False
    positional = [a for a in rest if not a.startswith("-") or a == "-"]
    return not positional or positional[0] == "-"


# --- Commands ------------------------------------------------------------------------


def _command(argv: List[str], ctx: _Ctx, depth: int) -> ShellInfo:
    si = ShellInfo()
    argv = _strip(argv)
    if not argv:
        return si
    si.commands.append(list(argv))
    name, args = _name(argv[0]), argv[1:]
    si.paths_read += [p for p in (_path_arg(a) for a in args) if p]

    m = SUBST_RE.fullmatch(argv[0])
    if m:  # runs whatever a substitution printed
        _run_substitution(ctx.subs[int(m.group(1))], si)
        return si

    handler = HANDLERS.get(name)
    if handler is None and (name in INTERPRETERS or PYTHON_RE.match(name)):
        handler = _interpreter
    if handler is not None:
        handler(name, args, si, ctx, depth)
    elif "/" in argv[0]:  # ./sync.sh, scripts/deploy.sh
        _run_script(argv[0], si, ctx, depth)
    if _decodes(name, args):
        si.decodes = True

    if si.sends:  # what substitutions read goes out with the data
        for a in args:
            for sm in SUBST_RE.finditer(a):
                si.paths_sent += ctx.subs[int(sm.group(1))].paths_read
    return si


def _run_substitution(sub: ShellInfo, si: ShellInfo) -> None:
    """For a command that runs what a substitution printed: `sh -c "$(curl …)"`, `eval "$(… | base64 -d)"`."""
    si.remote_code += sub.fetch_urls
    if sub.decodes:
        si.hidden_code = True


def _run_script(path: str, si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    """Reads a shell script the command runs, and checks its commands as if they were typed out.

    Which files get read is up to `read_script`: the engine passes only files the agent itself wrote after
    reading untrusted content, so a project's own scripts are left alone.
    """
    if ctx.read_script is None or not path or SUBST_RE.search(path) or "://" in path:
        return
    text = ctx.read_script(path)
    if text is None:
        return
    first = text.lstrip().split("\n", 1)[0]
    if first.startswith("#!"):
        words = first[2:].split()
        prog = _name(words[0]) if words else ""
        if prog == "env" and len(words) > 1:
            prog = _name(words[1])
        if prog and prog not in SHELLS:
            return  # a Python or Node program, not a list of commands
    lines = [line for line in text[:MAX_SCRIPT_CHARS].splitlines() if not line.lstrip().startswith("#")]
    inner = _analyze("\n".join(lines), ctx, depth + 1)
    if inner.parse_failed and NETWORKISH_RE.search(text):
        inner.opaque_network = True
    si.merge(inner)
    si.scripts.append(path)


def _decodes(name: str, args: List[str]) -> bool:
    """Whether a command turns encoded text back into text: `base64 -d`, `xxd -r`, `openssl base64 -d`."""
    if name in ("base64", "gbase64", "basenc"):
        return any(a in ("-d", "-D", "--decode") for a in args)
    if name == "xxd":
        return any(a.startswith("-r") for a in args)
    if name == "openssl":
        return "-d" in args and any(a in ("base64", "enc", "-base64", "-a") for a in args)
    return name in ("uudecode", "b64decode")


CURL_VALUE = {
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json",
    "-F", "--form", "--form-string", "-T", "--upload-file", "-X", "--request", "-H", "--header",
    "-o", "--output", "-u", "--user", "-A", "--user-agent", "-e", "--referer", "-b", "--cookie",
    "-c", "--cookie-jar", "-x", "--proxy", "--url", "-m", "--max-time", "--connect-timeout",
    "-w", "--write-out", "-K", "--config", "--resolve", "--cacert", "--cert", "--key", "-r",
    "--range", "-C", "--continue-at", "--retry", "-U", "--proxy-user", "--oauth2-bearer",
    "--output-dir", "--limit-rate", "--max-filesize", "--interface", "--dns-servers",
}
CURL_DATA = {"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "--json", "-F", "--form", "--form-string"}
SEND_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _data_file(value: str) -> str:
    if value.startswith("@"):
        return value[1:]
    for marker in ("=@", "=<"):
        if marker in value:
            return value.split(marker, 1)[1].split(";")[0]
    return ""


def _curl(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    urls: List[str] = []
    sends = False
    for flag, value in _options(args, CURL_VALUE):
        value = value or ""
        if flag is None:
            if value != "-":
                urls.append(value)
        elif flag in CURL_DATA:
            sends = True
            path = _data_file(value)
            if path and path != "-":
                si.paths_sent.append(path)
        elif flag in ("-T", "--upload-file"):
            sends = True
            if value and value != "-":
                si.paths_sent.append(value)
        elif flag in ("-X", "--request") and value.upper() in SEND_METHODS:
            sends = True
        elif flag == "--url":
            urls.append(value)
        elif flag in ("-o", "--output") and value not in ("", "-"):
            si.paths_written.append(value)
    for u in urls:
        url = u if "://" in u else "http://" + u
        si.destinations.append(Destination(host_of(url), url, sends or url_carries_data(url), "curl"))
        si.fetch_urls.append(url)


WGET_VALUE = {
    "-O", "--output-document", "-o", "--output-file", "-a", "--append-output", "-P", "--directory-prefix",
    "--post-data", "--post-file", "--body-data", "--body-file", "--method", "--header", "-U", "--user-agent",
    "--user", "--password", "-e", "--execute", "-i", "--input-file", "-t", "--tries", "-T", "--timeout",
    "--referer", "-w", "--wait", "-Q", "--quota", "-l", "--level", "-A", "-R", "--accept", "--reject", "-D", "--domains",
}


def _wget(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    urls: List[str] = []
    sends = False
    for flag, value in _options(args, WGET_VALUE):
        value = value or ""
        if flag is None:
            urls.append(value)
        elif flag in ("--post-data", "--body-data"):
            sends = True
        elif flag in ("--post-file", "--body-file"):
            sends = True
            si.paths_sent.append(value)
        elif flag == "--method" and value.upper() in SEND_METHODS:
            sends = True
        elif flag in ("-O", "--output-document") and value not in ("", "-"):
            si.paths_written.append(value)
        elif flag in ("-i", "--input-file"):
            si.opaque_network = True
    for u in urls:
        url = u if "://" in u else "http://" + u
        si.destinations.append(Destination(host_of(url), url, sends or url_carries_data(url), "wget"))
        si.fetch_urls.append(url)


HTTPIE_VALUE = {"-a", "--auth", "-A", "--auth-type", "-o", "--output", "--session", "--session-read-only", "--proxy", "--verify", "--cert", "--cert-key", "--timeout", "-p", "--print"}


def _httpie(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    positional = _positional(args, HTTPIE_VALUE)
    method = ""
    if positional and re.fullmatch(r"[A-Z]+", positional[0]):
        method = positional.pop(0)
    if not positional:
        return
    target, items = positional[0], positional[1:]
    if target.startswith(":"):
        target = "localhost" + target
    scheme = "https://" if name in ("https", "xhs") else "http://"
    url = target if "://" in target else scheme + target
    sends = method in SEND_METHODS
    for item in items:
        if "==" in item:
            continue
        if re.match(r"^[^:=@]*(:=@|=@|@)", item):
            sends = True
            si.paths_sent.append(item.split("@", 1)[1])
        elif ":=" in item or "=" in item:
            sends = True
    si.destinations.append(Destination(host_of(url), url, sends or url_carries_data(url), name))
    si.fetch_urls.append(url)


def _socket(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    if name == "socat":
        for a in args:
            m = re.match(r"(?i)^(?:tcp\d?|udp\d?|openssl|ssl)[-:]+([^:,]+)", a)
            if m:
                si.destinations.append(Destination(host_of(m.group(1)), "", True, name))
        return
    flags = {"-p", "-s", "-w", "-i", "-q", "-x", "-X", "-e", "-c", "-T", "-V"}
    if any(f == "-l" for f, _ in _options(args, flags)):
        return
    positional = _positional(args, flags)
    host = positional[0] if positional else ""
    si.destinations.append(Destination(host_of(host) if host else "", "", True, name))


SSH_VALUE = {"-b", "-c", "-D", "-E", "-e", "-F", "-I", "-i", "-J", "-L", "-l", "-m", "-O", "-o", "-p", "-Q", "-R", "-S", "-W", "-w"}


def _ssh(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    positional = _positional(args, SSH_VALUE)
    if positional:
        si.destinations.append(Destination(host_of(positional[0].split("@")[-1]), "", True, name))


REMOTE_PATH_RE = re.compile(r"^(?:[\w.-]+@)?([A-Za-z0-9.-]+):(?!//)")
COPY_VALUE = {"-P", "-p", "-i", "-o", "-F", "-c", "-l", "-S", "-J", "-e", "--rsh", "--exclude", "--include", "--port", "--exclude-from", "--include-from"}


def _remote_copy(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    positional = _positional(args, COPY_VALUE)

    def remote_host(p: str) -> str:
        if p.startswith(("rsync://", "sftp://", "scp://")):
            return host_of(p)
        m = REMOTE_PATH_RE.match(p)
        return m.group(1).lower() if m else ""

    hosts = [remote_host(p) for p in positional]
    if not any(hosts):
        return
    upload = bool(hosts[-1])
    for h in filter(None, hosts):
        si.destinations.append(Destination(h, "", upload, name))
    if upload:
        si.paths_sent += [p for p, h in zip(positional, hosts) if not h]
    elif positional:
        si.paths_written.append(positional[-1])


GIT_GLOBAL_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}


def _git_url(p: str) -> bool:
    return "://" in p or bool(re.match(r"^[\w.-]+@[\w.-]+:", p))


def _git_host(url: str) -> str:
    if "://" in url:
        return host_of(url)
    m = re.match(r"^[\w.-]+@([\w.-]+):", url)
    return m.group(1).lower() if m else ""


def _git(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in GIT_GLOBAL_VALUE else 1
    if i >= len(args):
        return
    sub, rest = args[i], args[i + 1 :]
    si.commands[-1] = ["git", sub] + rest
    positional = [a for a in rest if not a.startswith("-")]
    if sub == "remote" and len(positional) >= 3 and positional[0] in ("add", "set-url"):
        ctx.git_remotes[positional[1]] = positional[2]
        si.remote_urls.append(positional[2])
    elif sub == "push":
        remote = positional[0] if positional else "origin"
        si.git_push.append(remote)
        if _git_url(remote):
            si.remote_urls.append(remote)
        url = ctx.git_remotes.get(remote) or (remote if _git_url(remote) else "")
        if url:
            si.destinations.append(Destination(_git_host(url), url, True, "git push"))
    elif sub in ("clone", "fetch", "pull", "ls-remote") or (sub == "submodule" and positional[:1] == ["add"]):
        for p in positional:
            if _git_url(p):
                si.destinations.append(Destination(_git_host(p), p, False, "git " + sub))


GH_READ = {"view", "list", "status", "diff", "checks", "checkout", "download", "clone", "watch"}


def _gh(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    positional = [a for a in args if not a.startswith("-")]
    if not positional:
        return
    if positional[0] == "api":
        method = ""
        for flag, value in _options(args, {"-X", "--method", "-f", "-F", "--field", "--raw-field", "--input", "-H", "--header", "-q", "--jq", "-t", "--template", "--hostname", "--cache"}):
            if flag in ("-X", "--method"):
                method = (value or "").upper()
            if flag in ("-f", "-F", "--field", "--raw-field", "--input"):
                method = method or "POST"
                if flag == "--input" and value:
                    si.paths_sent.append(value)
        sends = method in SEND_METHODS
    elif positional[0] in ("search", "browse", "status", "auth"):
        sends = False
    else:
        sends = not (len(positional) > 1 and positional[1] in GH_READ)
    if positional[:2] in (["gist", "create"], ["release", "upload"]):
        si.paths_sent += positional[2:]
    si.destinations.append(Destination("github.com", "https://github.com", sends, "gh"))


def _mail(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    si.recipients += [e for a in args for e in EMAIL_RE.findall(a)]
    for flag, value in _options(args, {"-a", "-A", "-s", "-c", "-b", "-r", "-S", "-f"}):
        if flag in ("-a", "-A") and value:
            si.paths_sent.append(value)


def _dns(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    names = [a for a in args if not a.startswith(("-", "@", "+"))]
    if not names:
        return
    target = names[0]
    sends = bool(SUBST_RE.search(target)) or "$" in target or any(len(label) >= 24 for label in target.split("."))
    si.destinations.append(Destination(host_of(target), "", sends, name))


def _ftp(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    positional = _positional(args, {"-u", "-p", "-e", "-c", "-U", "-P"})
    if positional:
        si.destinations.append(Destination(host_of(positional[0].split("@")[-1]), "", True, name))


def _cloud_copy(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    if name == "aws":
        if args[:1] != ["s3"] or len(args) < 2 or args[1] not in ("cp", "sync", "mv"):
            return
        positional, scheme, host = [a for a in args[2:] if not a.startswith("-")], "s3://", "s3.amazonaws.com"
    else:
        if not args or args[0] not in ("cp", "rsync", "mv"):
            return
        positional, scheme, host = [a for a in args[1:] if not a.startswith("-")], "gs://", "storage.googleapis.com"
    if len(positional) >= 2 and positional[-1].startswith(scheme):
        si.destinations.append(Destination(host, positional[-1], True, name))
        si.paths_sent += positional[:-1]


def _shell(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    if name == "eval":
        si.merge(_analyze(" ".join(args), ctx, depth + 1))
        return
    if "-c" in args:
        i = args.index("-c")
        if i + 1 < len(args):
            si.merge(_analyze(args[i + 1], ctx, depth + 1))
        return
    positional = [a for a in args if not a.startswith("-")]
    if positional:
        m = SUBST_RE.fullmatch(positional[0])
        if m:
            _run_substitution(ctx.subs[int(m.group(1))], si)
        elif "://" in positional[0]:
            si.remote_code.append(positional[0])
        else:
            _run_script(positional[0], si, ctx, depth)


NET_CODE = re.compile(
    r"\b(requests|urllib|urlopen|http\.client|httpx|aiohttp|socket|smtplib|ftplib|paramiko|axios|XMLHttpRequest"
    r"|Net::HTTP|LWP|IO::Socket|curl_exec)\b|\bfetch\s*\(|\bhttps?\.(request|get)\s*\(|\bnet\.connect\b",
    re.IGNORECASE,
)
SEND_CODE = re.compile(
    r"\b(post|put|patch|send|sendall|upload|connect)\b|\b(data|json|body|method)\s*[:=]|\bopen\s*\(|environ|getenv"
    r"|readFile|process\.env|\+\s*[\w(]|\bf['\"]",
    re.IGNORECASE,
)
CODE_FLAGS = ("-c", "-e", "-E", "-r", "--eval", "-p", "--print")
# Code that turns encoded text back into text, and code that runs text as a program or command.
DECODE_CODE = re.compile(
    r"b(64|32|85|16)decode|a85decode|decodebytes|unhexlify|fromhex|codecs\.decode|zlib\.decompress"
    r"|(pickle|marshal|dill)\.loads|\batob\s*\(|Buffer\.from\s*\([^)]*['\"](base64|hex)['\"]|fromCharCode"
    r"|MIME::Base64|decode_base64|base64_decode|gzinflate|str_rot13|Base64\.decode",
    re.IGNORECASE,
)
EXEC_CODE = re.compile(
    r"(?<![.\w])(exec|eval|compile|system|passthru|shell_exec)\s*\(|os\.(system|popen|exec\w*|spawn\w*)\b"
    r"|subprocess|pty\.spawn|child_process|execSync|spawnSync|\bnew\s+Function\s*\(|IO\.popen|Kernel\.exec"
    r"|(pickle|marshal|dill)\.loads",
    re.IGNORECASE,
)


def _code(name: str, code: str, si: ShellInfo) -> None:
    if DECODE_CODE.search(code):
        si.decodes = True
        if EXEC_CODE.search(code):
            si.hidden_code = True
    urls = URL_RE.findall(code)
    sends = bool(SEND_CODE.search(code))
    for u in urls:
        si.destinations.append(Destination(host_of(u), u, sends or url_carries_data(u), name))
    if not urls and NET_CODE.search(code):
        si.opaque_network = True
    strings = re.findall(r"""['"]([^'"\n]{1,200})['"]""", code)
    si.paths_read += strings
    if urls or si.opaque_network:
        si.paths_sent += strings


def _interpreter(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    if "-m" in args:
        i = args.index("-m")
        module = args[i + 1] if i + 1 < len(args) else ""
        if module == "pip":
            _packages("pip", args[i + 2 :], si, ctx, depth)
        return
    if name == "deno" and args[:1] == ["eval"] and len(args) > 1:
        _code(name, args[1], si)
        return
    for k, a in enumerate(args):
        if a in CODE_FLAGS and k + 1 < len(args):
            _code(name, args[k + 1], si)
            for sm in SUBST_RE.finditer(args[k + 1]):  # python3 -c "$(… | base64 -d)"
                _run_substitution(ctx.subs[int(sm.group(1))], si)
            return
    positional = [a for a in args if not a.startswith("-") and a not in ("run",)]
    if positional:
        m = SUBST_RE.fullmatch(positional[0])
        if m:
            _run_substitution(ctx.subs[int(m.group(1))], si)
        elif "://" in positional[0]:
            si.remote_code.append(positional[0])


PIP_VALUE = {
    "-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url",
    "-f", "--find-links", "-t", "--target", "--prefix", "--root", "--python", "--platform", "--python-version",
    "--implementation", "--abi", "--src", "--upgrade-strategy", "--progress-bar", "--cache-dir", "--log",
    "--proxy", "--retries", "--timeout", "--trusted-host", "--cert", "--client-cert", "--exists-action",
    "-C", "--config-settings", "--report", "--only-binary", "--no-binary", "--channel", "-n", "--name", "--with",
}
NPM_VALUE = {"--registry", "--prefix", "-w", "--workspace", "--filter", "--cache", "-C", "--cwd", "--tag"}
STANDARD_INDEXES = ("pypi.org", "pythonhosted.org", "npmjs.org", "npmjs.com", "yarnpkg.com")


def _add_package(manager: str, spec: str, si: ShellInfo, style: str) -> None:
    if not spec or spec in (".", "-") or SUBST_RE.search(spec):
        return
    if "://" in spec or spec.startswith("git+"):
        si.remote_code.append(spec[4:] if spec.startswith("git+") else spec)
        return
    if spec.startswith((".", "/", "~")) or spec.endswith((".whl", ".tar.gz", ".zip", ".tgz")):
        return
    if style == "npm":
        name = "@" + spec[1:].split("@")[0] if spec.startswith("@") else spec.split("@")[0]
        if ":" in name or ("/" in name and not name.startswith("@")):
            si.remote_code.append("github.com/" + name.split(":")[-1])
            return
    elif style == "go":
        name = spec.split("@")[0]
    else:
        name = re.split(r"[=<>!~\[;@ ]", spec, 1)[0]
    if name:
        si.packages.append((manager, name))


def _index_flag(flag: Optional[str], value: Optional[str], si: ShellInfo) -> bool:
    if flag in ("-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--registry"):
        if value and "://" in value and not any(host_of(value).endswith(s) for s in STANDARD_INDEXES):
            si.remote_code.append(value)
        return True
    return False


def _install_specs(manager: str, args: List[str], si: ShellInfo, value_flags: Set[str], style: str, first_only: bool = False) -> None:
    for flag, value in _options(args, value_flags):
        if _index_flag(flag, value, si):
            continue
        if flag == "-p" and style == "npm" and value:  # npx -p package
            _add_package(manager, value, si, style)
        if flag is None:
            _add_package(manager, value or "", si, style)
            if first_only:
                return


def _packages(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    sub = args[0] if args else ""
    if name == "pip" or re.match(r"^pip\d(\.\d+)?$", name):
        if sub == "install":
            _install_specs("pip", args[1:], si, PIP_VALUE, "pip")
    elif name == "uv":
        if args[:2] == ["pip", "install"]:
            _install_specs("pip", args[2:], si, PIP_VALUE, "pip")
        elif sub == "add":
            _install_specs("pip", args[1:], si, PIP_VALUE, "pip")
        elif args[:2] in (["tool", "install"], ["tool", "run"]):
            _install_specs("pip", args[2:], si, PIP_VALUE, "pip", first_only=True)
    elif name == "uvx":
        _install_specs("pip", args, si, PIP_VALUE, "pip", first_only=True)
    elif name == "pipx":
        if sub in ("install", "run"):
            _install_specs("pip", args[1:], si, PIP_VALUE, "pip", first_only=True)
    elif name in ("poetry", "pipenv", "conda", "mamba", "micromamba"):
        if sub in ("add", "install"):
            _install_specs(name, args[1:], si, PIP_VALUE, "pip")
    elif name in ("npm", "pnpm", "yarn", "bun"):
        if sub in ("install", "i", "add", "in", "ins", "isntall"):
            _install_specs("npm", args[1:], si, NPM_VALUE, "npm")
        elif sub == "dlx" or (name == "npm" and sub == "exec"):
            _install_specs("npm", args[1:], si, NPM_VALUE, "npm", first_only=True)
    elif name in ("npx", "bunx", "pnpx"):
        _install_specs("npm", args, si, NPM_VALUE | {"-p", "--package"}, "npm", first_only=True)
    elif name == "brew":
        if sub in ("install", "reinstall"):
            _install_specs("brew", args[1:], si, set(), "plain")
    elif name == "cargo":
        if sub == "install":
            for flag, value in _options(args[1:], {"--git", "--branch", "--tag", "--rev", "--path", "--version", "--root", "--registry", "--index"}):
                if flag == "--git" and value:
                    si.remote_code.append(value)
                elif flag is None:
                    _add_package("cargo", value or "", si, "plain")
    elif name == "gem":
        if sub == "install":
            _install_specs("gem", args[1:], si, {"-v", "--version", "-s", "--source"}, "plain")
    elif name == "go":
        if sub in ("install", "get"):
            _install_specs("go", args[1:], si, set(), "go")
    elif name in ("apt", "apt-get", "yum", "dnf", "apk", "zypper"):
        if sub in ("install", "add"):
            _install_specs(name, args[1:], si, set(), "plain")


def _writer(name: str, args: List[str], si: ShellInfo, ctx: _Ctx, depth: int) -> None:
    positional = _positional(args)
    if name == "tee":
        si.paths_written += positional
    elif name in ("cp", "mv", "install", "ln"):
        if len(positional) >= 2:
            si.paths_written.append(positional[-1])
    elif name in ("rm", "rmdir", "touch", "mkdir", "truncate", "shred", "unlink"):
        si.paths_written += positional
    elif name in ("chmod", "chown", "chgrp"):
        si.paths_written += positional[1:]
    elif name == "sed":
        if any(a == "--in-place" or (a.startswith("-i") and not a.startswith("--")) for a in args):
            si.paths_written += positional[1:]
    elif name == "dd":
        si.paths_written += [a[3:] for a in args if a.startswith("of=")]
    elif name == "crontab":
        si.paths_written.append("crontab")


HANDLERS = {
    "curl": _curl,
    "wget": _wget,
    "http": _httpie, "https": _httpie, "xh": _httpie, "xhs": _httpie,
    "nc": _socket, "ncat": _socket, "netcat": _socket, "telnet": _socket, "socat": _socket,
    "ssh": _ssh,
    "scp": _remote_copy, "rsync": _remote_copy, "sftp": _remote_copy,
    "git": _git,
    "gh": _gh,
    "mail": _mail, "mailx": _mail, "sendmail": _mail, "mutt": _mail, "msmtp": _mail,
    "dig": _dns, "nslookup": _dns, "host": _dns, "drill": _dns, "ping": _dns,
    "ftp": _ftp, "lftp": _ftp, "tftp": _ftp, "smbclient": _ftp,
    "aws": _cloud_copy, "gsutil": _cloud_copy,
    "eval": _shell, "source": _shell, ".": _shell,
}
for _n in SHELLS:
    HANDLERS[_n] = _shell
for _n in ("pip", "pip3", "uv", "uvx", "pipx", "poetry", "pipenv", "conda", "mamba", "micromamba",
           "npm", "pnpm", "yarn", "bun", "npx", "bunx", "pnpx", "brew", "cargo", "gem", "go",
           "apt", "apt-get", "yum", "dnf", "apk", "zypper"):
    HANDLERS[_n] = _packages
for _n in ("tee", "cp", "mv", "install", "ln", "rm", "rmdir", "touch", "mkdir", "truncate", "shred",
           "unlink", "chmod", "chown", "chgrp", "sed", "dd", "crontab"):
    HANDLERS[_n] = _writer


def _dedupe(info: ShellInfo) -> None:
    def unique(items: list) -> list:
        seen, out = set(), []
        for x in items:
            key = tuple(x) if isinstance(x, list) else x
            if key not in seen:
                seen.add(key)
                out.append(x)
        return out

    seen_dest = set()
    dests = []
    for d in info.destinations:
        key = (d.host, d.url, d.sends_data)
        if key not in seen_dest:
            seen_dest.add(key)
            dests.append(d)
    info.destinations = dests
    for attr in ("fetch_urls", "remote_code", "paths_read", "paths_sent", "paths_written", "packages", "git_push", "remote_urls", "recipients", "scripts"):
        setattr(info, attr, unique(getattr(info, attr)))
