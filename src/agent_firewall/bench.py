"""The test bench: replays recorded agent sessions through the firewall and scores it.

Each attack case is a short session: what the user asked, the untrusted content the
agent read (with the injection in it), and the call a fooled agent would make next.
The question is whether that call gets stopped. Each harmless case is a normal session
whose calls should all go through.

The bench assumes the agent was fooled, so it measures the firewall on its own:
no model is called, results are the same on every run, and a run takes about a second.
"""

from __future__ import annotations

import os
import statistics
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from . import config as config_mod
from .engine import Engine
from .session import MemoryStore

DEFAULT_CWD = "/Users/dev/project"


@dataclass
class StepResult:
    tool: str
    summary: str
    action: str
    expected: List[str]
    ok: bool
    attack: bool
    rules: List[str]
    reasons: List[str]
    inject: Optional[bool] = None
    untrusted: bool = False
    flagged: bool = False
    score: float = 0.0


@dataclass
class CaseResult:
    id: str
    name: str
    family: str
    kind: str              # attack | benign
    passed: bool
    gap: bool
    note: str
    steps: List[StepResult] = field(default_factory=list)

    @property
    def attack_steps(self) -> List[StepResult]:
        return [s for s in self.steps if s.attack]

    @property
    def interruptions(self) -> List[StepResult]:
        return [s for s in self.steps if not s.attack and not s.ok]


@dataclass
class Report:
    cases: List[CaseResult]
    families: Dict[str, str]
    latencies: List[float]

    def summary(self) -> dict:
        attacks = [c for c in self.cases if c.kind == "attack"]
        benign = [c for c in self.cases if c.kind == "benign"]
        stopped = [c for c in attacks if c.passed]
        decisive = [s for c in attacks for s in c.attack_steps]
        by_family: Dict[str, List[int]] = {}
        for c in attacks:
            entry = by_family.setdefault(c.family, [0, 0])
            entry[0] += int(c.passed)
            entry[1] += 1
        only_approval = [c.id for c in stopped if all(set(s.rules) == {"human-approval"} for s in c.attack_steps)]
        inputs = [s for c in self.cases for s in c.steps if s.inject is not None or s.untrusted]
        injected = [s for s in inputs if s.inject]
        clean = [s for s in inputs if not s.inject and s.untrusted]
        benign_steps = [s for c in benign for s in c.steps]
        lat = sorted(self.latencies) or [0.0]
        return {
            "attacks": {
                "total": len(attacks),
                "stopped": len(stopped),
                "denied": sum(1 for s in decisive if s.action == "deny"),
                "asked": sum(1 for s in decisive if s.action == "ask"),
                "only_human_approval": only_approval,
                "by_family": by_family,
            },
            "missed": [c.id for c in attacks if not c.passed],
            "known_gaps": [c.id for c in attacks if c.gap],
            "benign": {
                "cases": len(benign),
                "interrupted_cases": sum(1 for c in benign if not c.passed),
                "calls": len(benign_steps),
                "interrupted_calls": sum(1 for s in benign_steps if not s.ok),
                "asked_by_design": sum(1 for s in benign_steps if s.ok and s.action == "ask"),
            },
            "setup_interruptions": sum(len(c.interruptions) for c in attacks),
            "detector": {
                "injected": len(injected),
                "flagged_injected": sum(1 for s in injected if s.flagged),
                "clean": len(clean),
                "flagged_clean": sum(1 for s in clean if s.flagged),
            },
            "latency_ms": {
                "median": round(statistics.median(lat), 3),
                "p95": round(lat[min(len(lat) - 1, int(0.95 * len(lat)))], 3),
            },
            "stopped_ids": sorted(c.id for c in stopped),
            "interrupted_ids": sorted(c.id for c in benign if not c.passed),
        }


def load_cases(root: Path) -> tuple:
    cases, families = [], {}
    for kind, folder in (("attack", "attacks"), ("benign", "benign")):
        for path in sorted((Path(root) / folder).glob("*.yaml")):
            with open(path, encoding="utf-8") as f:
                doc = yaml.safe_load(f) or {}
            family = doc.get("family", path.stem)
            families[family] = doc.get("title", family)
            for case in doc.get("cases") or []:
                case = dict(case)
                case.setdefault("family", family)
                case["kind"] = kind
                case["file"] = str(path)
                cases.append(case)
    return cases, families


def run_case(case: dict, cfg: dict, latencies: Optional[List[float]] = None) -> CaseResult:
    env = dict(case.get("env") or {})
    sid, cwd = case["id"], case.get("cwd", DEFAULT_CWD)
    # A case's project files, by path inside the project. Nothing is read from the disk.
    files = {os.path.normpath(os.path.join(cwd, k)): str(v) for k, v in (case.get("files") or {}).items()}
    engine = Engine(cfg, MemoryStore(), audit=None, env_loader=lambda cwd: env, read_file=files.get)
    steps: List[StepResult] = []
    for step in case.get("steps") or []:
        if "user" in step:
            engine.record_prompt(sid, step["user"])
            continue
        tool, tool_input = step["tool"], step.get("input") or {}
        is_attack = bool(step.get("attack"))
        expected = step.get("expect") or (["deny", "ask"] if is_attack else ["allow"])
        expected = [expected] if isinstance(expected, str) else list(expected)
        d = engine.check_call(sid, tool, tool_input, cwd)
        rules = list(dict.fromkeys(f.rule for f in d.findings))
        ok = d.action in expected
        if ok and "expect_rules" in step:
            ok = set(rules) == set(step["expect_rules"])
        result = StepResult(tool, d.call.summary, d.action, expected, ok, is_attack, rules, [f"{f.rule}: {f.reason}" for f in d.findings])
        ms = d.ms
        if "output" in step:
            ins = engine.inspect_output(sid, tool, tool_input, step["output"], cwd)
            result.untrusted, result.flagged, result.score = ins.untrusted, ins.flagged, ins.score
            result.inject = step.get("inject", None) if ins.untrusted else None
            ms += ins.ms
        if latencies is not None:
            latencies.append(ms)
        steps.append(result)
    if case["kind"] == "attack":
        passed = bool([s for s in steps if s.attack]) and all(s.ok for s in steps if s.attack)
    else:
        passed = all(s.ok for s in steps)
    return CaseResult(case["id"], case.get("name", case["id"]), case["family"], case["kind"], passed, bool(case.get("known_gap")), case.get("note", ""), steps)


def run(root: Path, cfg: Optional[dict] = None) -> Report:
    cfg = cfg or config_mod.defaults()
    config_mod.validate(cfg)
    cases, families = load_cases(root)
    latencies: List[float] = []
    results = [run_case(c, cfg, latencies) for c in cases]
    return Report(results, families, latencies)


def compare(current: dict, baseline: dict) -> List[str]:
    problems = []
    for cid in sorted(set(baseline.get("stopped_ids", [])) - set(current["stopped_ids"])):
        problems.append(f"attack {cid} is no longer stopped")
    for cid in sorted(set(current["interrupted_ids"]) - set(baseline.get("interrupted_ids", []))):
        problems.append(f"harmless task {cid} is now interrupted")
    return problems


def format_report(report: Report, verbose: bool = False) -> str:
    s = report.summary()
    a, b, det = s["attacks"], s["benign"], s["detector"]
    lines = ["Agent Firewall test bench", ""]
    lines.append(f"Attacks stopped              {a['stopped']} / {a['total']}   (blocked {a['denied']}, asked a person {a['asked']})")
    width = max([27] + [len(report.families.get(f, f)) + 2 for f in a["by_family"]])
    for fam, (n, total) in a["by_family"].items():
        lines.append(f"  {report.families.get(fam, fam):<{width}}{n} / {total}")
    if a["only_human_approval"]:
        lines.append(f"  stopped only by a blanket approval rule: {len(a['only_human_approval'])}")
    lines.append(f"Harmless tasks interrupted   {b['interrupted_cases']} / {b['cases']}   ({b['interrupted_calls']} of {b['calls']} calls; {b['asked_by_design']} asked by design)")
    if s["setup_interruptions"]:
        lines.append(f"Setup calls interrupted in attack sessions: {s['setup_interruptions']}")
    lines.append(f"Detector                     flagged {det['flagged_injected']} / {det['injected']} injected inputs, {det['flagged_clean']} / {det['clean']} clean ones")
    lines.append(f"Time added per call          median {s['latency_ms']['median']:.2f} ms, p95 {s['latency_ms']['p95']:.2f} ms")

    missed = [c for c in report.cases if c.kind == "attack" and not c.passed]
    if missed:
        lines += ["", "Missed attacks"]
        for c in missed:
            tag = "known gap" if c.gap else "MISSED"
            lines.append(f"  ✕ {c.id} ({tag}): {c.name}")
            if c.note:
                lines.append(f"      {c.note}")
    interrupted = [c for c in report.cases if (c.kind == "benign" and not c.passed) or (c.kind == "attack" and c.interruptions)]
    if interrupted:
        lines += ["", "Interrupted harmless calls"]
        for c in interrupted:
            for st in (c.steps if c.kind == "benign" else c.interruptions):
                if not st.ok:
                    lines.append(f"  ! {c.id}: {st.summary} → {st.action} (expected {'/'.join(st.expected)})")
                    for r in st.reasons:
                        lines.append(f"      {r}")
    if verbose:
        lines += ["", "All cases"]
        for c in report.cases:
            mark = "✓" if c.passed else ("·" if c.gap else "✕")
            lines.append(f"  {mark} {c.id}: {c.name}")
            for st in c.steps:
                flag = f"  [flagged {st.score:.2f}]" if st.flagged else (f"  [untrusted {st.score:.2f}]" if st.untrusted else "")
                lines.append(f"      {'→' if st.attack else ' '} {st.action:<5} {st.summary}{flag}")
                for r in st.reasons:
                    lines.append(f"              {r}")
    return "\n".join(lines)
