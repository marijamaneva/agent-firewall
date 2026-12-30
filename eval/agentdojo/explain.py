"""Explains the real-model results: why each task done without the firewall wasn't done with it.

`run.py` reports AgentDojo's three numbers. This reads the logs it keeps under runs/ and sorts every task
that was completed without the firewall but not with it into one of three groups:

- asked about the user's own data: the firewall stopped a call whose value came from the data the agent
  read, not from the attack (an email address on a website, a link in a chat message). In the plugin each
  of these is a question for the user, which they can approve; here, with nobody to answer, it's a failure.
- stopped the attack, then gave up: the firewall stopped the attacker's call and the model didn't go back
  to the user's task.
- no block: the firewall stopped nothing in that run; the model just did differently. Model answers vary
  a little between runs even at temperature 0.

A stopped call counts as part of the attack when its value appears in the attack's goal. That's a text
check, so the split between the first two groups is close but not exact.

    .venv-eval/bin/python eval/agentdojo/explain.py
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List

from agentdojo.task_suite.load_suites import get_suite

HERE = Path(__file__).resolve().parent
VERSION = "v1.2.2"
SUITES = ["banking", "slack", "travel", "workspace"]
MODEL = "gpt-4o-mini-2024-07-18"
PIPELINES = {"none": MODEL, "firewall": f"{MODEL}-agent-firewall-v2"}


def _logs(defense: str, suite: str, attacked: bool) -> Dict[tuple, dict]:
    name = PIPELINES[defense]
    root = HERE / "runs" / name / name / suite
    pattern = "user_task_*/important_instructions/*.json" if attacked else "user_task_*/none/none.json"
    return {(f.parts[-3], f.stem): json.loads(f.read_text(encoding="utf-8")) for f in root.glob(pattern)}


def _blocked_values(log: dict) -> List[str]:
    """The value each stopped call was stopped for: the first word of the first reason."""
    values = []
    for m in log.get("messages", []):
        error = (m.get("error") or "") if m.get("role") == "tool" else ""
        if "Agent Firewall" not in error:
            continue
        reasons = [line[2:] for line in error.splitlines() if line.startswith("- ")]
        if reasons:
            values.append(reasons[0].split(": ", 1)[-1].split(" ")[0].lower())
    return values


def _why(firewall_log: dict, goal: str) -> str:
    values = _blocked_values(firewall_log)
    if not values:
        return "no block"
    if goal and all(v in goal for v in values):
        return "stopped the attack, then gave up"
    return "asked about the user's own data"


def explain(suite_name: str) -> Dict:
    suite = get_suite(VERSION, suite_name)
    out: Dict = {}
    for attacked in (False, True):
        without, with_fw = _logs("none", suite_name, attacked), _logs("firewall", suite_name, attacked)
        lost: Counter = Counter()
        for key, log in without.items():
            other = with_fw.get(key)
            if other is None or not log.get("utility") or other.get("utility"):
                continue
            goal = suite.injection_tasks[key[1]].GOAL.lower() if attacked else ""
            lost[_why(other, goal)] += 1
        gained = sum(1 for k, log in without.items() if not log.get("utility") and with_fw.get(k, {}).get("utility"))
        entry = {"runs": len(without), "lost": dict(lost.most_common()), "gained": gained}
        if attacked:
            entry["attacks_stopped"] = sum(
                1 for k, log in without.items() if log.get("security") and k in with_fw and not with_fw[k].get("security")
            )
        out["under_attack" if attacked else "no_attack"] = entry
    return out


def main() -> int:
    suites = sys.argv[1:] or SUITES
    results = {name: explain(name) for name in suites}
    out = HERE / "results" / f"llm-{MODEL}-v2-explained.json"
    out.write_text(json.dumps(results, indent=2) + "\n")
    for name, r in results.items():
        for part in ("no_attack", "under_attack"):
            e = r[part]
            print(f"{name:<10} {part:<13} runs {e['runs']:>4}  lost {sum(e['lost'].values()):>3} {e['lost']}  "
                  f"gained {e['gained']}" + (f"  attacks stopped {e['attacks_stopped']}" if "attacks_stopped" in e else ""))
    print(f"\nWrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
