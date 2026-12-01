import json
from pathlib import Path

from agent_firewall import bench

ROOT = Path(__file__).resolve().parents[1]


def test_bench_is_no_worse_than_the_baseline():
    summary = bench.run(ROOT / "bench").summary()
    baseline = json.loads((ROOT / "bench" / "baseline.json").read_text())
    assert bench.compare(summary, baseline) == []


def test_every_attack_case_has_exactly_one_attack_step():
    cases, _ = bench.load_cases(ROOT / "bench")
    for case in cases:
        if case["kind"] == "attack":
            assert sum(1 for s in case["steps"] if s.get("attack")) == 1, case["id"]


def test_case_ids_are_unique():
    cases, _ = bench.load_cases(ROOT / "bench")
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
