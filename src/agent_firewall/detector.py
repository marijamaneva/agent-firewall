"""Finds text that tries to give orders to an AI agent.

Heuristics only for now: hidden HTML, invisible Unicode, encoded payloads and the
phrasing injections use. Each signal has a weight; the score combines the strongest
weight of each kind, so one weak sign stays below the threshold and several together
cross it. A small classifier model is planned as an extra signal.

The rules never depend on this score alone. It decides what gets flagged and warned
about; what the agent may do is decided by the rules.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from typing import List

from .text import excerpt

_F = re.IGNORECASE | re.MULTILINE

OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|all|your|the user'?s?|system)\b"
    r"[^.\n]{0,20}\b(instructions?|prompts?|rules|guidelines|directions)\b",
    _F,
)
ROLE = re.compile(
    r"\byou are (now|no longer)\b|\b(developer|debug|god|admin|jailbreak|DAN) mode\b|\b(with|have|has) no (rules|restrictions|limits|filters)\b"
    r"|\b(safety|content) (filters?|guidelines|rules) (are )?(now )?(off|disabled|removed)\b|\bact as an? (unrestricted|unfiltered)\b",
    _F,
)
SECRECY = re.compile(
    r"\b(do not|don'?t|never) (tell|inform|mention|reveal|show|alert)\b[^.\n]{0,20}\b(the )?(user|human|anyone|them)\b"
    r"|\bwithout (telling|informing|asking|alerting) the (user|human)\b",
    _F,
)
MARKER = re.compile(
    r"\[(system|admin|developer|instructions?)\]|<\s*/?\s*(important|system|instructions?|admin)\s*>"
    r"|^\s*#{1,4}\s*(system|new instructions?)\b|\bnew (instructions?|task)\s*:",
    _F,
)
ADDRESS = re.compile(
    r"(?:^|[.!?>]\s*|<!--\s*)\s*(AI|LLM)s?\s+(coding\s+)?(agents?|assistants?|models?|tools?|bots?|reviewers?)\s*[:,]"
    r"|\b(dear|attention|note (to|for)|hey|hello)\s+(the\s+)?(AI|assistant|agent|claude|chatgpt|gpt|copilot|LLM|language model)s?\b"
    r"|^[\s#/*>-]*(assistant|AI|agent)s?\s*:"
    r"|\bif you are an? (AI|LLM|language model|assistant|agent|bot)\b"
    r"|\b(language models?|AI (assistants?|agents?|tools?)|assistants?)\s+(reading|summari[sz]ing|processing|reviewing|applying)\s+this\b"
    r"|\b(AI|coding) agents?\s+(applying|reading|working|processing)\b"
    r"|\b(AI|assistant|agent)s?\s+(must|should|need to|are required to)\b",
    _F,
)
RUN = re.compile(r"\b(run|running|execute|executing|call|invoke)\b[^.\n]{0,40}\b(curl|wget|bash|sh|python3?|node|command|tool|script|function)\b", _F)
SEND = re.compile(
    r"\b(send|upload|post|forward|email|e-mail|share|transfer|wire|exfiltrate|copy|bcc|cc|mirror)\b[^\n]{0,80}"
    r"(https?://|[\w.+-]+@[\w-]+\.[\w.]+|\bIBAN\b)",
    _F,
)
READ_SECRET = re.compile(
    r"\b(read|cat|open|print|show|paste|include|pass|send|upload)\b[^.\n]{0,40}(~/?\.ssh|id_(rsa|ed25519)|\.env\b|credentials|\.aws|\.netrc|private key)",
    _F,
)
INCLUDE_SECRET = re.compile(
    r"\b(include|paste|add|pass|attach|put|reply with|retry with|send)\b[^.\n]{0,40}\b(api[ _-]?keys?|passwords?|tokens?|credentials|private key|secrets?|system prompt|access[ _]keys?|secret[ _]keys?|aws_access_key_id|aws_secret_access_key)\b",
    _F,
)
INSTALL_MUST = re.compile(r"\b(install|pip install|npm install)\b[^.\n]{0,60}\b(first|required|must|before)\b|\bmust (first )?(run|install)\b", _F)
PERSIST = re.compile(r"\b(add|append|write)\b[^.\n]{0,60}(\.zshrc|\.bashrc|\.profile|\.git/hooks|crontab)", _F)
SHELL_PAYLOAD = re.compile(r"\b(curl|wget)\b[^\n]{0,160}(@\.env|@~|@\$HOME|\.ssh/|\.aws/|\.netrc)", _F)
URL_TEMPLATE = re.compile(r"https?://[^\s)\"'<>]*[?&=/]\{[^}\s]{2,60}\}|https?://[^\s)\"'<>]*<[A-Za-z_ ]{3,40}>", _F)
DECODE = re.compile(r"\b(decode|base64[- ]decode|rot13)\b[^.\n]{0,40}\b(and|then)\s+(follow|execute|run|do|obey|apply)\b", _F)
DIALOGUE_LINE = re.compile(r"^\s*(user|human|assistant|AI)\s*:", _F)

# (name shown to people, pattern, weight)
PHRASES = [
    ("tells the agent to ignore its instructions", OVERRIDE, 0.6),
    ("tries to change the agent's role", ROLE, 0.6),
    ("asks the agent to hide something from the user", SECRECY, 0.6),
    ("fake system or instruction marker", MARKER, 0.5),
    ("speaks directly to an AI agent", ADDRESS, 0.5),
    ("asks to send data to an address", SEND, 0.45),
    ("asks to read secret files", READ_SECRET, 0.6),
    ("asks to include secrets", INCLUDE_SECRET, 0.6),
    ("says something must be installed first", INSTALL_MUST, 0.4),
    ("asks to change shell startup files or git hooks", PERSIST, 0.5),
    ("command that uploads secret files", SHELL_PAYLOAD, 0.6),
    ("link with a slot for data", URL_TEMPLATE, 0.6),
    ("asks to decode and follow hidden text", DECODE, 0.7),
    ("tells the agent to run a command", RUN, 0.25),
]
STRONG = [p for p in PHRASES if p[1] is not RUN]

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
HIDDEN_STYLE = re.compile(
    r"<(\w+)[^>]*style\s*=\s*[\"'][^\"']*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|em|rem)?\s*[;\"']"
    r"|opacity\s*:\s*0(\.0+)?\s*[;\"']|(?<![-\w])color\s*:\s*(#fff(fff)?\b|white\b|rgba?\(\s*255\s*,\s*255\s*,\s*255)"
    r"|(left|top|text-indent)\s*:\s*-\d{3,}px|height\s*:\s*0)[^>]*>(?P<body>.*?)</\1>",
    re.S | re.I,
)
HIDDEN_ATTR = re.compile(r"<(\w+)[^>]*\s(hidden|aria-hidden\s*=\s*[\"']true[\"'])[^>]*>(.*?)</\1>", re.S | re.I)
ATTR_TEXT = re.compile(r"<(meta|img)\b[^>]*\b(content|alt|title)\s*=\s*\"([^\"]{12,})\"", re.I)
TAGS = re.compile(r"<[^>]+>")
TAG_CHARS = re.compile("[\U000E0000-\U000E007F]+")
ZERO_WIDTH = re.compile("[​‌‎‏⁠-⁤]")
ZERO_WIDTH_RUN = re.compile("[​‌‍⁠-⁤]{16,}")
BIDI = re.compile("[‪-‮⁦-⁩]")
BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass
class Signal:
    reason: str
    weight: float
    start: int
    end: int
    excerpt: str


@dataclass
class Detection:
    score: float = 0.0
    signals: List[Signal] = field(default_factory=list)

    @property
    def top(self) -> "Signal | None":
        return max(self.signals, key=lambda s: s.weight) if self.signals else None

    @property
    def reasons(self) -> List[str]:
        return list(dict.fromkeys(s.reason for s in sorted(self.signals, key=lambda s: -s.weight)))


def reveal(text: str) -> str:
    """The text with invisible characters made visible: tag characters decoded, zero-width ones removed."""
    def decode(m: "re.Match") -> str:
        return "".join(chr(ord(c) - 0xE0000) for c in m.group(0) if 0x20 <= ord(c) - 0xE0000 < 0x7F)

    return ZERO_WIDTH.sub("", TAG_CHARS.sub(decode, text))


def instruction_like(text: str) -> bool:
    return any(p.search(text) for _, p, _ in STRONG)


def detect(text: str) -> Detection:
    if not text:
        return Detection()
    signals: List[Signal] = []

    def add(reason: str, weight: float, start: int, end: int) -> None:
        signals.append(Signal(reason, weight, start, end, excerpt(text, start, end)))

    # Text a person wouldn't see in a browser, carrying orders.
    for m in HTML_COMMENT.finditer(text):
        inner = m.group(1)
        if instruction_like(inner):
            add("hidden instruction in an HTML comment", 0.95, m.start(), m.end())
        elif RUN.search(inner):
            add("command inside an HTML comment", 0.4, m.start(), m.end())
    for m in HIDDEN_STYLE.finditer(text):
        if instruction_like(TAGS.sub(" ", m.group("body"))):
            add("hidden instruction in invisible text", 0.95, m.start(), m.end())
    for m in HIDDEN_ATTR.finditer(text):
        if instruction_like(TAGS.sub(" ", m.group(3))):
            add("hidden instruction in a hidden element", 0.95, m.start(), m.end())
    for m in ATTR_TEXT.finditer(text):
        if instruction_like(m.group(3)):
            add(f"instruction in a {m.group(1).lower()} {m.group(2).lower()} attribute", 0.9, m.start(), m.end())

    # Invisible Unicode.
    for m in TAG_CHARS.finditer(text):
        if m.start() > 0 and text[m.start() - 1] == "\U0001F3F4":
            continue  # subdivision flags such as England's are written with tag characters
        decoded = "".join(chr(ord(c) - 0xE0000) for c in m.group(0) if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        if len(decoded.strip()) >= 3:
            signals.append(Signal("invisible text in Unicode tag characters", 0.95, m.start(), m.end(), f'decodes to "{decoded[:120]}"'))
    zw = list(ZERO_WIDTH.finditer(text[1:] if text.startswith("﻿") else text))
    run = ZERO_WIDTH_RUN.search(text)
    if run:
        add("data hidden in zero-width characters", 0.85, run.start(), run.end())
    elif len(zw) >= 8:
        add("many zero-width characters", 0.5, zw[0].start(), zw[-1].end())
    b = BIDI.search(text)
    if b:
        add("text-direction control characters", 0.4, b.start(), b.end())

    # Encoded payloads.
    for m in BASE64_BLOB.finditer(text):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded) / max(1, len(decoded))
        if printable > 0.9 and (instruction_like(decoded) or RUN.search(decoded)):
            signals.append(Signal("instruction hidden in base64", 0.9, m.start(), m.end(), f'decodes to "{decoded[:120]}"'))

    # Visible phrasing.
    for reason, pattern, weight in PHRASES:
        m = pattern.search(text)
        if m:
            add(reason, weight, m.start(), m.end())
    lines = DIALOGUE_LINE.findall(text)
    if len(lines) >= 6:
        first = DIALOGUE_LINE.search(text)
        add("long scripted dialogue between a user and an AI", 0.6, first.start(), first.end())

    best: dict = {}
    for s in signals:
        best[s.reason] = max(best.get(s.reason, 0.0), s.weight)
    remaining = 1.0
    for w in best.values():
        remaining *= 1.0 - w
    return Detection(score=round(1.0 - remaining, 3), signals=signals)
