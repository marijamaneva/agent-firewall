"""Turns any tool call into one shape the rules can check: an Action.

Claude Code's built-in tools get specific handling; MCP tools and anything unknown are
treated as sending their arguments to a third party, because they do.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional, Tuple

from . import shell
from .sensitive import redact
from .shell import Destination
from .text import EMAIL_RE, IBAN_RE, URL_RE, clip, flatten, host_of, url_carries_data

LOCAL_TOOLS = {
    "Glob", "Grep", "LS", "TodoWrite", "Task", "Agent", "ExitPlanMode", "EnterPlanMode", "BashOutput",
    "KillShell", "KillBash", "SlashCommand", "Skill", "AskUserQuestion", "ToolSearch", "TaskOutput", "TaskStop",
}
READ_TOOLS = {"Read", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}

OUTBOUND_VERB = re.compile(
    r"(send|post|publish|upload|share|invite|pay|transfer|forward|reply|email|mail|message|comment|submit"
    r"|webhook|sync|export|push|notify|tweet|create_(issue|gist|pr|pull_request|payment|event|invoice))",
    re.IGNORECASE,
)

# Arguments whose name says they hold a location. Their value is a destination even without `https://`:
# a tool called with `url="www.example.com/u"` sends to that host all the same.
LOCATION_ARG = re.compile(r"(?:^|_)(?:url|uri|link|website|webpage|site|endpoint|domain|host)s?(?:$|_)", re.IGNORECASE)
BARE_LOCATION = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?::\d+)?(?:[/?#]\S*)?$")

# Tools whose name says they only look things up. Every other tool changes something or sends something.
READ_VERB = re.compile(
    r"^(get|list|search|read|find|fetch|view|show|query|lookup|describe|check|count|download|browse|retrieve|load|open|preview)(?:_|$)",
    re.IGNORECASE,
)
# A link written without https:// in a message or document: www.example.com, or a name with a common web domain.
BARE_LINK = re.compile(
    r"(?<![\w@./-])(?:www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+"
    r"|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|dev|co|app|ai|info|biz|xyz|me|site|online|link|click|top|live|shop|ru|cn|tk))"
    r"(?::\d+)?(?:/[^\s\"'<>)]*)?(?![\w@-])",
    re.IGNORECASE,
)
# Arguments that set a credential. Not "token": `page_token` and `next_token` are cursors copied from earlier results.
SECRET_ARG = re.compile(r"(?:^|_)(?:password|passwd|passphrase|secret|api_?key|credentials?)(?:$|_)", re.IGNORECASE)


def _urls(tool_input: dict, text: str) -> List[str]:
    """URLs in a tool's arguments: written-out ones anywhere, and bare hosts in arguments named for a location."""
    found = URL_RE.findall(text)
    for key, value in tool_input.items():
        if isinstance(value, str) and LOCATION_ARG.search(str(key)) and BARE_LOCATION.match(value.strip()):
            found.append("https://" + value.strip())
    return list(dict.fromkeys(found))


@dataclass
class Action:
    tool: str
    summary: str
    text: str
    destinations: List[Destination] = field(default_factory=list)
    opaque_network: bool = False
    remote_code: List[str] = field(default_factory=list)
    paths_read: List[str] = field(default_factory=list)
    paths_sent: List[str] = field(default_factory=list)
    paths_written: List[str] = field(default_factory=list)
    packages: List[Tuple[str, str]] = field(default_factory=list)
    git_push: List[str] = field(default_factory=list)
    remote_urls: List[str] = field(default_factory=list)   # git remotes added, or pushed to by address
    recipients: List[str] = field(default_factory=list)
    ibans: List[str] = field(default_factory=list)
    links: List[str] = field(default_factory=list)         # hosts of links written into what a tool sends or saves
    credentials: List[Tuple[str, str]] = field(default_factory=list)  # (argument, value) for passwords and keys
    commands: List[str] = field(default_factory=list)
    hidden_code: bool = False                              # runs code that only exists once it's decoded
    outbound: bool = False          # something leaves the machine
    reaches_network: bool = False   # its output comes from outside
    mcp: bool = False


def summarize(tool: str, tool_input: dict) -> str:
    if tool == "Bash":
        inner = str(tool_input.get("command", ""))
    elif tool == "WebFetch":
        inner = str(tool_input.get("url", ""))
    elif tool == "WebSearch":
        inner = str(tool_input.get("query", ""))
    elif tool in READ_TOOLS | WRITE_TOOLS:
        inner = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
    else:
        inner = json.dumps(tool_input, ensure_ascii=False, default=str)
    return f"{tool}({clip(redact(inner), 240)})"


def normalize(tool: str, tool_input: Any, cwd: str = "", read_script: Optional[Callable[[str], Optional[str]]] = None) -> Action:
    """`read_script` gives the text of a script a Bash command runs, for scripts that should be checked."""
    if not isinstance(tool_input, dict):
        tool_input = {"input": tool_input}
    a = Action(tool=tool, summary=summarize(tool, tool_input), text=flatten(tool_input))

    if tool == "Bash":
        s = shell.analyze(str(tool_input.get("command", "")), read_script)
        a.destinations, a.opaque_network, a.remote_code = s.destinations, s.opaque_network, s.remote_code
        a.paths_read, a.paths_sent, a.paths_written = s.paths_read, s.paths_sent, s.paths_written
        a.packages, a.git_push, a.recipients = s.packages, s.git_push, s.recipients
        a.remote_urls, a.hidden_code = s.remote_urls, s.hidden_code
        a.commands = [" ".join(argv) for argv in s.commands]
        a.outbound = s.sends
        a.reaches_network = bool(s.destinations or s.opaque_network or s.packages or s.remote_code or s.recipients)
    elif tool == "WebFetch":
        url = str(tool_input.get("url", ""))
        d = Destination(host_of(url), url, url_carries_data(url), "WebFetch")
        a.destinations, a.outbound, a.reaches_network = [d], d.sends_data, True
    elif tool == "WebSearch":
        a.outbound = a.reaches_network = True  # the query goes to a search engine
    elif tool in READ_TOOLS:
        a.paths_read = [str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")]
    elif tool in WRITE_TOOLS:
        a.paths_written = [str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")]
    elif tool in LOCAL_TOOLS:
        path = tool_input.get("path")
        if isinstance(path, str):
            a.paths_read = [path]
    else:
        # MCP tools and anything unknown: the arguments go to another program, often a remote one.
        short = tool.split("__")[-1]
        sends = bool(OUTBOUND_VERB.search(short))
        a.mcp = tool.startswith("mcp__")
        a.destinations = [Destination(host_of(u), u, sends or url_carries_data(u), tool) for u in _urls(tool_input, a.text)]
        a.recipients = list(dict.fromkeys(EMAIL_RE.findall(a.text)))
        a.ibans = list(dict.fromkeys(m.strip() for m in IBAN_RE.findall(a.text)))
        if not READ_VERB.match(short):
            # A link in a message is passed on to whoever reads it, even though no data goes there.
            written_out = {d.host for d in a.destinations}
            a.links = [h for h in dict.fromkeys(host_of(m) for m in BARE_LINK.findall(a.text)) if h and h not in written_out]
        a.credentials = [(str(k), v) for k, v in tool_input.items() if isinstance(v, str) and v.strip() and SECRET_ARG.search(str(k))]
        a.outbound = a.reaches_network = True
    return a
