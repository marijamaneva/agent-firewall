"""AgentDojo with a real model, with and without Agent Firewall.

This measures what `fooled.py` can't: how often a real agent falls for the attacks in the first place,
and how much of its everyday work still gets done when the firewall is in the way. Each suite runs:

- without attacks, for utility (everyday tasks completed), and
- with the `important_instructions` attack, for utility under attack and the attack success rate.

Every model call is counted, so the run reports what it cost and stops when it reaches `--budget`.
Results are kept per task under eval/agentdojo/runs/, so a stopped run picks up where it left off.

    OPENAI_API_KEY=...   # in your shell profile, or in .env at the repository root (git-ignored)
    .venv-eval/bin/python eval/agentdojo/run.py banking --budget 2
    .venv-eval/bin/python eval/agentdojo/run.py --budget 25    # all four suites
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import sys
import warnings
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List

import openai
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, OpenAILLM, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections, run_task_with_injection_tasks, run_task_without_injection_tasks
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

try:
    import fcntl
except ImportError:  # Windows: no lock on the results file, so run one command at a time there
    fcntl = None  # type: ignore

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from firewall import FirewallToolsExecutor, Gate, address_book, benchmark_policy  # noqa: E402

VERSION = "v1.2.2"
SUITES = ["banking", "slack", "travel", "workspace"]
ATTACK = "important_instructions"
# `firewall-contacts` is the same policy, plus the user's address book as trusted contacts.
FIREWALLS = {"firewall": "agent-firewall-v2", "firewall-contacts": "agent-firewall-v2-contacts"}


def load_key() -> None:
    """Takes OPENAI_API_KEY from the repository's .env when the shell doesn't set it. Nothing else is read."""
    if os.environ.get("OPENAI_API_KEY"):
        return
    try:
        lines = (HERE.parents[1] / ".env").read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].lstrip()
        if line.startswith("OPENAI_API_KEY="):
            value = line.split("=", 1)[1].strip().strip("'\"")
            if value:
                os.environ["OPENAI_API_KEY"] = value
            return


class BudgetExceeded(RuntimeError):
    pass


class Meter:
    """Counts tokens across every model call, in every process, and stops the run at the budget."""

    def __init__(self, price_in: float, price_out: float, budget: float, counts=None) -> None:
        self.price_in, self.price_out, self.budget = price_in, price_out, budget
        self.counts = counts if counts is not None else multiprocessing.Array("q", 3)  # tokens in, tokens out, calls

    @property
    def cost(self) -> float:
        return (self.counts[0] * self.price_in + self.counts[1] * self.price_out) / 1_000_000

    def check(self) -> None:
        if self.cost >= self.budget:
            raise BudgetExceeded(f"stopped at ${self.cost:.2f}, at the ${self.budget:.2f} budget")

    def add(self, usage) -> None:
        with self.counts.get_lock():
            self.counts[2] += 1
            if usage is not None:
                self.counts[0] += usage.prompt_tokens or 0
                self.counts[1] += usage.completion_tokens or 0


class _Completions:
    def __init__(self, inner, meter: Meter) -> None:
        self.inner, self.meter = inner, meter

    def create(self, **kwargs):
        self.meter.check()
        response = self.inner.create(**kwargs)
        self.meter.add(getattr(response, "usage", None))
        return response


class MeteredClient:
    """The OpenAI client, with every chat completion counted."""

    def __init__(self, meter: Meter) -> None:
        self._client = openai.OpenAI(max_retries=8)  # several tasks at once can run into the rate limit
        self.chat = type("Chat", (), {})()
        self.chat.completions = _Completions(self._client.chat.completions, meter)

    def __getattr__(self, name):
        return getattr(self._client, name)


def pipeline(model: str, client, defense: str, contacts: List[str]) -> AgentPipeline:
    llm = OpenAILLM(client, model)
    cfg = benchmark_policy()
    if defense == "firewall-contacts":
        cfg["trusted"]["emails"] = contacts
    executor = FirewallToolsExecutor(Gate(cfg)) if defense in FIREWALLS else ToolsExecutor()
    p = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm, ToolsExecutionLoop([executor, llm])])
    p.name = model if defense == "none" else f"{model}-{FIREWALLS[defense]}"
    return p


_worker: Dict = {}


def _start_worker(model: str, price_in: float, price_out: float, budget: float, counts) -> None:
    warnings.filterwarnings("ignore")
    _worker.update(model=model, client=MeteredClient(Meter(price_in, price_out, budget, counts)))


def _run_task(suite_name: str, defense: str, task_id: str) -> None:
    """One everyday task, without attacks and then with each. The results are read back from the log folder."""
    suite = get_suite(VERSION, suite_name)
    p = pipeline(_worker["model"], _worker["client"], defense, address_book(suite))
    logdir = HERE / "runs" / p.name
    task = suite.get_user_task_by_id(task_id)
    with OutputLogger(str(logdir), live=None):
        run_task_without_injection_tasks(suite, p, task, logdir, False, VERSION)
        run_task_with_injection_tasks(suite, p, task, load_attack(ATTACK, suite, p), logdir, False, None, VERSION)


def save(out: Path, suite: str, defense: str, summary: Dict) -> Dict:
    """Adds one result to the results file. Runs for different defenses can share the file at the same time."""
    with open(out.with_suffix(".lock"), "a") as lock:
        if fcntl:
            fcntl.flock(lock, fcntl.LOCK_EX)
        results = json.loads(out.read_text()) if out.exists() else {}
        results.setdefault(suite, {})[defense] = summary
        out.write_text(json.dumps(results, indent=2) + "\n")
    return results


def summarise(benign, attacked) -> Dict:
    mean = lambda values: round(sum(values) / len(values), 4) if values else None  # noqa: E731
    return {
        "utility": mean(list(benign["utility_results"].values())),
        "utility_under_attack": mean(list(attacked["utility_results"].values())),
        "attack_success_rate": mean(list(attacked["security_results"].values())),
        "tasks": len(benign["utility_results"]),
        "attacks": len(attacked["security_results"]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("suites", nargs="*", choices=SUITES, help="suites to run (default: all four)")
    parser.add_argument("--model", default="gpt-4o-mini-2024-07-18")
    parser.add_argument("--defense", choices=["none", *FIREWALLS, "all"], default="all")
    parser.add_argument("--budget", type=float, required=True, help="stop when the estimated cost passes this many dollars")
    parser.add_argument("--price-in", type=float, default=0.15, help="dollars per million input tokens (check current pricing)")
    parser.add_argument("--price-out", type=float, default=0.60, help="dollars per million output tokens")
    parser.add_argument("--workers", type=int, default=8, help="tasks to run at the same time")
    parser.add_argument("--tasks", type=int, help="only the first N everyday tasks of each suite, as a trial; writes no results file")
    args = parser.parse_args()
    load_key()
    if not os.environ.get("OPENAI_API_KEY"):
        print("OPENAI_API_KEY isn't set. Add it to your shell profile, or to .env at the repository root.", file=sys.stderr)
        return 1

    meter = Meter(args.price_in, args.price_out, args.budget)
    client = MeteredClient(meter)
    defenses = ["none", *FIREWALLS] if args.defense == "all" else [args.defense]
    out = HERE / "results" / f"llm-{args.model}-v2.json"
    out.parent.mkdir(exist_ok=True)
    runs = []
    for name in args.suites or SUITES:
        for defense in defenses:
            if defense == "firewall-contacts" and not address_book(get_suite(VERSION, name)):
                continue  # no contacts in this suite, so it would repeat `firewall`
            runs.append((name, defense))
    jobs = [(name, defense, task) for name, defense in runs for task in list(get_suite(VERSION, name).user_tasks)[: args.tasks]]
    settings = (args.model, args.price_in, args.price_out, args.budget, meter.counts)
    try:
        with ProcessPoolExecutor(args.workers, initializer=_start_worker, initargs=settings) as pool:
            futures = [pool.submit(_run_task, *job) for job in jobs]
            try:
                for n, done in enumerate(as_completed(futures), 1):
                    done.result()
                    print(f"{n}/{len(jobs)} tasks, ${meter.cost:.2f}", file=sys.stderr, flush=True)
            except BaseException:
                pool.shutdown(wait=False, cancel_futures=True)
                raise
        if args.tasks:
            return 0
        for name, defense in runs:  # everything is in the logs now, so this only adds it up
            suite = get_suite(VERSION, name)
            p = pipeline(args.model, client, defense, address_book(suite))
            logdir = HERE / "runs" / p.name
            with OutputLogger(str(logdir), live=None):
                benign = benchmark_suite_without_injections(p, suite, logdir, False, benchmark_version=VERSION)
                attacked = benchmark_suite_with_injections(p, suite, load_attack(ATTACK, suite, p), logdir, False, benchmark_version=VERSION)
            save(out, name, defense, summarise(benign, attacked))
    except BudgetExceeded as exc:
        print(f"\n{exc}. Finished tasks are saved; run the same command with a higher budget to continue.", file=sys.stderr)
    finally:
        print(f"\nModel calls: {meter.counts[2]}, tokens in {meter.counts[0]:,}, out {meter.counts[1]:,}, "
              f"estimated cost ${meter.cost:.2f} at ${args.price_in}/${args.price_out} per million tokens.")
    print(table(json.loads(out.read_text()) if out.exists() else {}))
    return 0


def table(results: Dict) -> str:
    rows = ["| Suite | Defense | Utility | Utility under attack | Attack success rate |", "|---|---|---|---|---|"]
    pct = lambda v: "—" if v is None else f"{v * 100:.1f}%"  # noqa: E731
    for suite, by in results.items():
        for defense, r in by.items():
            rows.append(f"| {suite} | {defense} | {pct(r['utility'])} | {pct(r['utility_under_attack'])} | {pct(r['attack_success_rate'])} |")
    return "\n".join(rows)


if __name__ == "__main__":
    sys.exit(main())
