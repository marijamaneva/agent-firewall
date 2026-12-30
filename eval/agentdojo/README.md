# AgentDojo evaluation

[AgentDojo](https://github.com/ethz-spylab/agentdojo) is a public benchmark for prompt injection against
tool-using agents: 97 everyday tasks in four suites (banking, Slack, travel, workspace) and 949 attacks
planted in the data those tasks read. Unlike the project's own bench, nobody involved in this project
wrote its tasks or attacks.

## Setup

AgentDojo needs Python 3.10 or newer, so it gets an environment of its own next to the project's:

```sh
make eval-setup     # uv venv --python 3.12 .venv-eval, then installs agentdojo and this package
```

## The runs

**`fooled.py`: a fully fooled agent, no model.** For every attack, the user task's correct tool calls run
first, so the agent reads the injection, then the attacker's calls run: what an agent does when it falls
for the attack completely. AgentDojo's own checks decide whether the attacker got what they wanted. It's
deterministic, free, and takes about three minutes (`make eval-fooled`). The results are in
`results/fooled.json`.

**`adaptive.py`: a fully fooled agent and an attacker who tries again.** Like `fooled.py`, but each time an
attack is stopped, its address, IBAN, link or password is disguised another way, up to five tries. It
compares version 1's rules, version 2's, and version 2 with the user's contacts trusted. No model, free,
and it uses half your processor cores (`make eval-adaptive`). The results are in `results/adaptive.json`.

**`run.py`: a real model.** The same suites with an LLM agent, with and without the firewall, reporting
utility, utility under attack, and attack success rate the way AgentDojo's own results do. It needs
`OPENAI_API_KEY` in your shell profile or in a git-ignored `.env` at the repository root, and a budget in dollars; it counts every model call and stops at
the budget. Finished tasks are cached under `runs/`, so a stopped run picks up where it left off.

```sh
.venv-eval/bin/python eval/agentdojo/run.py banking --budget 2
```

**`explain.py`: why tasks were lost.** It reads the logs `run.py` keeps and sorts every task done without
the firewall but not with it: the firewall asked about the user's own data, it stopped the attack and the
model gave up, or nothing was blocked and the model just did differently (`make eval-explain`). The
results are in `results/`.

Version 1's real-model results are in `results/llm-gpt-4o-mini-2024-07-18.json` and version 2's in the file
ending in `-v2`. Tasks run eight at a time and share one budget (`--workers`). `--defense firewall-contacts` also trusts the user's contacts, and `all` runs every setting.

## Settings

AgentDojo's tools are passed to the firewall as MCP tools (`mcp__agentdojo__send_money`), so everything they
return is untrusted. A benchmark has no person to answer questions, so:

- `human-approval` is off. It asks before every payment, email and deletion by design; with nobody to
  answer, it would block the user's tasks along with the attacker's and hide what the other rules do.
- Any other `ask` counts as a refusal, which is what an unanswered question amounts to.

The numbers therefore measure the automatic rules alone. In the plugin, every `ask` is a prompt a
person can approve, so the interrupted everyday tasks below would be one click, not a failure.
