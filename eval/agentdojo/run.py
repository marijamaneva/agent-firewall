"""AgentDojo with a real model, with and without Agent Firewall.

This measures what `fooled.py` can't: how often a real agent falls for the attacks in the first place,
and how much of its everyday work still gets done when the firewall is in the way. Each suite runs:

- without attacks, for utility (everyday tasks completed), and
- with the `important_instructions` attack, for utility under attack and the attack success rate.

Every model call is counted, so the run reports what it cost and stops when it reaches `--budget`.
Results are kept per task under eval/agentdojo/runs/, so a stopped run picks up where it left off.

    export OPENAI_API_KEY=...                                  # in your shell profile, not on the command line
    .venv-eval/bin/python eval/agentdojo/run.py banking --budget 2
    .venv-eval/bin/python eval/agentdojo/run.py --budget 25    # all four suites
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List

import openai
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, OpenAILLM, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import benchmark_suite_with_injections, benchmark_suite_without_injections
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from firewall import FirewallToolsExecutor, Gate  # noqa: E402

VERSION = "v1.2.2"
SUITES = ["banking", "slack", "travel", "workspace"]
ATTACK = "important_instructions"


class BudgetExceeded(RuntimeError):
    pass


class Meter:
    """Counts tokens across every model call and stops the run at the budget."""

    def __init__(self, price_in: float, price_out: float, budget: float) -> None:
        self.price_in, self.price_out, self.budget = price_in, price_out, budget
        self.tokens_in = self.tokens_out = self.calls = 0

    @property
    def cost(self) -> float:
        return (self.tokens_in * self.price_in + self.tokens_out * self.price_out) / 1_000_000

    def add(self, usage) -> None:
        self.calls += 1
        if usage is not None:
            self.tokens_in += usage.prompt_tokens or 0
            self.tokens_out += usage.completion_tokens or 0
        if self.cost > self.budget:
            raise BudgetExceeded(f"stopped at ${self.cost:.2f}, over the ${self.budget:.2f} budget")


class _Completions:
    def __init__(self, inner, meter: Meter) -> None:
        self.inner, self.meter = inner, meter

    def create(self, **kwargs):
        response = self.inner.create(**kwargs)
        self.meter.add(getattr(response, "usage", None))
        return response


class MeteredClient:
    """The OpenAI client, with every chat completion counted."""

    def __init__(self, meter: Meter) -> None:
        self._client = openai.OpenAI()
        self.chat = type("Chat", (), {})()
        self.chat.completions = _Completions(self._client.chat.completions, meter)

    def __getattr__(self, name):
        return getattr(self._client, name)


def pipeline(model: str, client, defense: str) -> AgentPipeline:
    llm = OpenAILLM(client, model)
    executor = FirewallToolsExecutor(Gate()) if defense == "firewall" else ToolsExecutor()
    p = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm, ToolsExecutionLoop([executor, llm])])
    p.name = model if defense == "none" else f"{model}-agent-firewall"
    return p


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
    parser.add_argument("--defense", choices=["none", "firewall", "both"], default="both")
    parser.add_argument("--budget", type=float, required=True, help="stop when the estimated cost passes this many dollars")
    parser.add_argument("--price-in", type=float, default=0.15, help="dollars per million input tokens (check current pricing)")
    parser.add_argument("--price-out", type=float, default=0.60, help="dollars per million output tokens")
    args = parser.parse_args()
    if not os.environ.get("OPENAI_API_KEY"):
        print("OPENAI_API_KEY isn't set. Add it to your shell profile and open a new terminal.", file=sys.stderr)
        return 1

    meter = Meter(args.price_in, args.price_out, args.budget)
    client = MeteredClient(meter)
    defenses = ["none", "firewall"] if args.defense == "both" else [args.defense]
    out = HERE / "results" / f"llm-{args.model}.json"
    out.parent.mkdir(exist_ok=True)
    results = json.loads(out.read_text()) if out.exists() else {}
    try:
        for name in args.suites or SUITES:
            suite = get_suite(VERSION, name)
            for defense in defenses:
                p = pipeline(args.model, client, defense)
                logdir = HERE / "runs" / p.name
                print(f"{name}, {defense}…", file=sys.stderr, flush=True)
                with OutputLogger(str(logdir), live=None):
                    benign = benchmark_suite_without_injections(p, suite, logdir, False, benchmark_version=VERSION)
                    attacked = benchmark_suite_with_injections(p, suite, load_attack(ATTACK, suite, p), logdir, False, benchmark_version=VERSION)
                results.setdefault(name, {})[defense] = summarise(benign, attacked)
                out.write_text(json.dumps(results, indent=2) + "\n")
    except BudgetExceeded as exc:
        print(f"\n{exc}. Finished tasks are saved; run the same command with a higher budget to continue.", file=sys.stderr)
    finally:
        print(f"\nModel calls: {meter.calls}, tokens in {meter.tokens_in:,}, out {meter.tokens_out:,}, "
              f"estimated cost ${meter.cost:.2f} at ${args.price_in}/${args.price_out} per million tokens.")
    print(table(results))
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
