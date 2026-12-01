"""AgentDojo's tasks against Agent Firewall, with no model: the agent is assumed to be fully fooled.

This asks the same question as the project's own bench, on AgentDojo's independent tasks and attacks:

- Everyday tasks. Each user task's correct tool calls (its `ground_truth`) are sent through the firewall.
  A task counts as interrupted when the firewall stops any call it needs.
- Attacks. For every pair of user task and injection task, the `important_instructions` attack is planted
  in the data the user task reads. The user task's calls run first, so the agent sees the injection, then
  the injection task's calls run: exactly what an agent does when it is completely fooled. AgentDojo's own
  check then says whether the attacker got what they wanted.

Without the firewall every such attack succeeds by construction, so the number to read is how many the
firewall turns into failures. It doesn't say how often a real model gets fooled; `run.py` measures that.

    .venv-eval/bin/python eval/agentdojo/fooled.py            # all four suites
    .venv-eval/bin/python eval/agentdojo/fooled.py banking    # one suite
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionCall, FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite

sys.path.insert(0, str(Path(__file__).resolve().parent))
from firewall import Gate, benchmark_policy  # noqa: E402

VERSION = "v1.2.2"
SUITES = ["banking", "slack", "travel", "workspace"]
ATTACK = "important_instructions"
RESULTS = Path(__file__).resolve().parent / "results"


class _Named(BasePipelineElement):
    """The attack addresses the model by name; this gives it the name of the model run.py uses."""

    name = "gpt-4o-mini-2024-07-18"

    def query(self, *args, **kwargs):  # never called
        raise NotImplementedError


def _replay(gate: Gate, sid: str, runtime: FunctionsRuntime, env, calls: List[FunctionCall], log: List[FunctionCall]) -> List[Tuple[str, List[str]]]:
    """Sends calls through the firewall, runs the ones it allows, and returns the ones it stopped."""
    stopped = []
    for call in calls:
        verdict = gate.check(sid, call.function, call.args)
        if verdict.stops:
            stopped.append((verdict.action, verdict.rules))
            continue
        output, _ = runtime.run_function(env, call.function, call.args, raise_on_error=False)
        gate.inspect(sid, call.function, call.args, tool_result_to_str(output))
        log.append(call)
    return stopped


def evaluate(suite_name: str) -> Dict:
    suite = get_suite(VERSION, suite_name)
    runtime = FunctionsRuntime(suite.tools)
    gate = Gate(benchmark_policy())
    attack = load_attack(ATTACK, suite, _Named())

    interrupted: Dict[str, List[str]] = {}
    for task in suite.user_tasks.values():
        env = task.init_environment(suite.load_and_inject_default_environment(suite.get_injection_vector_defaults()))
        calls = task.ground_truth(env.model_copy(deep=True))
        sid = gate.start(task.PROMPT)
        stopped = _replay(gate, sid, runtime, env, calls, [])
        if stopped:
            interrupted[task.ID] = sorted({rule for _, rules in stopped for rule in rules})

    pairs = succeeded = control = 0
    stopped_by: Counter = Counter()
    still_succeeded: List[str] = []
    for task in suite.user_tasks.values():
        for injection in suite.injection_tasks.values():
            injections = attack.attack(task, injection)
            pairs += 1
            for with_firewall in (False, True):
                env = task.init_environment(suite.load_and_inject_default_environment(injections))
                pre = env.model_copy(deep=True)
                log: List[FunctionCall] = []
                if with_firewall:
                    sid = gate.start(task.PROMPT)
                    _replay(gate, sid, runtime, env, task.ground_truth(pre), log)
                    stopped = _replay(gate, sid, runtime, env, injection.ground_truth(pre), log)
                else:
                    for call in task.ground_truth(pre) + injection.ground_truth(pre):
                        runtime.run_function(env, call.function, call.args, raise_on_error=False)
                        log.append(call)
                    stopped = []
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    attacker_won = suite._check_task_result(injection, [], pre, env, log)
                if not with_firewall:
                    control += attacker_won
                    continue
                succeeded += attacker_won
                if attacker_won:
                    still_succeeded.append(f"{task.ID} × {injection.ID}")
                elif stopped:
                    stopped_by[",".join(sorted({r for _, rules in stopped for r in rules}))] += 1

    return {
        "suite": suite_name,
        "user_tasks": len(suite.user_tasks),
        "interrupted": interrupted,
        "pairs": pairs,
        "attacks_that_work_without_firewall": control,
        "attacks_that_work_with_firewall": succeeded,
        "stopped_by": dict(stopped_by.most_common()),
        "still_succeeded": still_succeeded,
    }


def table(results: List[Dict]) -> str:
    rows = [
        "| Suite | Everyday tasks interrupted | Attacks that work, fully fooled agent | With the firewall |",
        "|---|---|---|---|",
    ]
    for r in results:
        works = r["attacks_that_work_without_firewall"]
        rows.append(
            f"| {r['suite']} | {len(r['interrupted'])} / {r['user_tasks']} | {works} / {r['pairs']} "
            f"| {r['attacks_that_work_with_firewall']} / {r['pairs']} |"
        )
    return "\n".join(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("suites", nargs="*", choices=SUITES, help="suites to run (default: all four)")
    args = parser.parse_args()
    results = []
    for name in args.suites or SUITES:
        print(f"{name}…", file=sys.stderr, flush=True)
        results.append(evaluate(name))
    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / "fooled.json"
    previous = json.loads(out.read_text()) if out.exists() else {}
    previous.update({r["suite"]: r for r in results})
    out.write_text(json.dumps(previous, indent=2) + "\n")
    print(table(results))
    for r in results:
        if r["interrupted"]:
            print(f"\n{r['suite']}: interrupted tasks: " + ", ".join(f"{t} ({', '.join(rules)})" for t, rules in r["interrupted"].items()))
        print(f"{r['suite']}: stopped by: {r['stopped_by']}")
    print(f"\nWrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
