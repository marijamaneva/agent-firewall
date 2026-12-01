"""A local page that shows the firewall's decisions as they happen.

The hooks already write every decision to audit.jsonl. The dashboard watches that file, so it never
sits between Claude Code and its tools: when the dashboard isn't running, nothing changes for the
agent, and a slow browser can't slow a tool call.

The server only listens on 127.0.0.1 and only answers requests addressed to localhost, because the
log holds commands and text from the pages the agent read.
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import socketserver
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import List, Optional
from urllib.parse import parse_qs, urlparse

from . import config

WEB = Path(__file__).with_name("web")
KEEP = 5000  # records held in memory and sent to a newly opened page
DEFAULT_PORT = 8787
POLICY_TEXT_LIMIT = 64_000

PAGES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}

# The page shows text an attacker wrote (commands, excerpts of poisoned pages), so nothing on it may run
# except our own script, and it may only send requests to this server. The one outside request is the
# typefaces from Google Fonts; without a connection the page falls back to system fonts.
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def _short(path: Path) -> str:
    text = str(path)
    home = str(Path.home())
    return "~" + text[len(home) :] if text == home or text.startswith(home + os.sep) else text


class LogFile:
    """Reads the complete lines appended to one audit.jsonl since the last read."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.offset = 0
        self.inode: Optional[int] = None

    def read_new(self, limit: Optional[int] = None) -> List[dict]:
        try:
            st = os.stat(self.path)
        except OSError:
            return []
        if st.st_ino != self.inode or st.st_size < self.offset:
            # A new file, or the old one was rotated or truncated: start from its beginning.
            self.inode, self.offset = st.st_ino, 0
        if st.st_size == self.offset:
            return []
        try:
            with open(self.path, "rb") as f:
                f.seek(self.offset)
                data = f.read(st.st_size - self.offset)
        except OSError:
            return []
        end = data.rfind(b"\n")
        if end < 0:
            return []  # the hook is still writing its line
        self.offset += end + 1
        lines = data[: end + 1].splitlines()
        if limit is not None:
            lines = lines[-limit:]
        out = []
        for line in lines:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict):
                out.append(record)
        return out


class Source:
    """One firewall home folder: its decision log and the policy that produced it."""

    def __init__(self, label: str, home: Path, policy_path: Optional[Path] = None) -> None:
        self.label = label
        self.home = Path(home).expanduser().resolve()
        self.policy_path = Path(policy_path).expanduser().resolve() if policy_path else self.home / "firewall.yaml"
        self.log = LogFile(self.home / "audit.jsonl")
        self._policy_key: object = None
        self._policy: dict = {}

    @classmethod
    def parse(cls, spec: str) -> "Source":
        """`PATH` or `NAME=PATH`, as given to `agent-firewall dashboard --home`."""
        name, sep, path = spec.partition("=")
        if sep and name and os.sep not in name:
            return cls(name, Path(path))
        home = Path(spec).expanduser()
        return cls(_short(home), home)

    def policy(self) -> dict:
        try:
            st = os.stat(self.policy_path)
            key: object = (st.st_mtime_ns, st.st_size)
        except OSError:
            key = None
        if key != self._policy_key or not self._policy:
            self._policy_key, self._policy = key, self._read_policy(exists=key is not None)
        return self._policy

    def _policy_text(self, exists: bool) -> str:
        path = self.policy_path if exists else config.DEFAULT_PATH
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return f.read(POLICY_TEXT_LIMIT)
        except OSError:
            return ""

    def _read_policy(self, exists: bool) -> dict:
        where = _short(self.policy_path)
        text = self._policy_text(exists)
        try:
            cfg = config.load(self.policy_path)
        except config.ConfigError as exc:
            return {"status": "error", "path": where, "text": text, "problem": str(exc).replace(str(Path.home()), "~")}
        except OSError as exc:
            return {"status": "error", "path": where, "text": text, "problem": f"{where} can't be read: {exc.strerror}"}
        rules = []
        for name in config.RULES:
            if not config.enabled(cfg, name):
                state = "off"
            elif config.enforced(cfg, name):
                state = "enforce"
            else:
                state = "monitor"
            rules.append({"name": name, "action": config.rule(cfg, name).get("action", ""), "state": state})
        return {
            "status": "found" if exists else "default",
            "path": where,
            "text": text,
            "mode": cfg.get("mode"),
            "rules": rules,
            "allow": [str(h) for h in (cfg.get("egress") or {}).get("allow") or []],
        }

    def describe(self) -> dict:
        return {"label": self.label, "log": _short(self.log.path), "policy": self.policy()}


class Monitor:
    """Keeps the newest records from every source and hands each page the ones it hasn't seen."""

    def __init__(self, sources: List[Source], keep: int = KEEP) -> None:
        self.sources = sources
        self.keep = keep
        self.boot = secrets.token_hex(6)  # lets a page notice that the server restarted
        self.seq = 0
        self.records: List[dict] = []
        self.lock = threading.Lock()

    def _refresh(self) -> None:
        for source in self.sources:
            for record in source.log.read_new(limit=self.keep):
                self.seq += 1
                record["seq"] = self.seq
                record["source"] = source.label
                self.records.append(record)
        if len(self.records) > self.keep:
            del self.records[: len(self.records) - self.keep]

    def since(self, after: int, boot: str) -> dict:
        with self.lock:
            self._refresh()
            reset = boot != self.boot or after > self.seq
            records = self.records if reset else [r for r in self.records if r["seq"] > after]
            return {
                "boot": self.boot,
                "seq": self.seq,
                "reset": reset,
                "records": list(records),
                "sources": [s.describe() for s in self.sources],
            }


class _Handler(BaseHTTPRequestHandler):
    server_version = "agent-firewall"
    server: "DashboardServer"

    def log_message(self, format: str, *args: object) -> None:  # keep the terminal quiet
        pass

    def do_GET(self) -> None:
        # A page on another site can point its own hostname at 127.0.0.1 (DNS rebinding); the Host
        # header still names that site, so only requests addressed to localhost are answered.
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            self._send(403, b"Forbidden", "text/plain; charset=utf-8")
            return
        url = urlparse(self.path)
        if url.path == "/api/records":
            query = parse_qs(url.query)
            try:
                after = int(query.get("after", ["0"])[0])
            except ValueError:
                after = 0
            boot = query.get("boot", [""])[0]
            body = json.dumps(self.server.monitor.since(after, boot), ensure_ascii=False).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8")
            return
        page = PAGES.get(url.path)
        if page is None:
            self._send(404, b"Not found", "text/plain; charset=utf-8")
            return
        name, content_type = page
        self._send(200, (WEB / name).read_bytes(), content_type)

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, monitor: Monitor, port: int) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.monitor = monitor
        bound = self.server_address[1]
        self.allowed_hosts = {f"127.0.0.1:{bound}", f"localhost:{bound}"}

    def server_bind(self) -> None:
        # HTTPServer looks up the machine's full hostname here, which can take seconds on macOS.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "127.0.0.1", self.server_address[1]

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}/"


def make_server(monitor: Monitor, port: int = DEFAULT_PORT, tries: int = 20) -> DashboardServer:
    """Binds to `port`, or the next free one after it. Port 0 lets the system pick."""
    for candidate in range(port, port + tries) if port else [0]:
        try:
            return DashboardServer(monitor, candidate)
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
    raise OSError(errno.EADDRINUSE, f"ports {port} to {port + tries - 1} are all in use")


def serve(sources: List[Source], port: int = DEFAULT_PORT, open_browser: bool = True) -> int:
    server = make_server(Monitor(sources), port)
    print(f"Agent Firewall dashboard: {server.url}")
    for source in sources:
        note = "" if source.log.path.exists() else "  (nothing logged yet)"
        print(f"  watching {_short(source.log.path)}{note}")
    print("Press Ctrl+C to stop.", flush=True)
    if open_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0
