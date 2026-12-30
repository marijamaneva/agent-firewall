.PHONY: install test bench dashboard replay

install:
	python3 -m venv .venv
	.venv/bin/pip install -q -U pip
	.venv/bin/pip install -q -e '.[dev]'

test:
	.venv/bin/pytest -q

bench:
	.venv/bin/agent-firewall bench

# A live page of the firewall's decisions, at http://127.0.0.1:8787
dashboard:
	.venv/bin/agent-firewall dashboard

# A fooled agent's session, sent through the real hooks while the dashboard fills in. Nothing is run.
replay:
	.venv/bin/agent-firewall replay

# AgentDojo (eval/agentdojo/README.md). It needs Python 3.10 or newer, so it gets its own environment.
.PHONY: eval-setup eval-fooled eval-explain
eval-setup:
	uv venv --python 3.12 .venv-eval
	uv pip install --python .venv-eval/bin/python --only-binary cryptography agentdojo -e .

# Every AgentDojo attack against a fully fooled agent, no model needed (about three minutes).
eval-fooled:
	.venv-eval/bin/python eval/agentdojo/fooled.py

# The same, against an attacker who disguises a stopped attack and tries again. No model needed.
.PHONY: eval-adaptive
eval-adaptive:
	.venv-eval/bin/python eval/agentdojo/adaptive.py

# Why each task done without the firewall wasn't done with it, from the logs of a real-model run (run.py).
eval-explain:
	.venv-eval/bin/python eval/agentdojo/explain.py

# A throwaway project with the firewall switched on, next to this repo. Open DEMO/project in Claude Code.
DEMO ?= $(abspath $(CURDIR)/../agent-firewall-demo)

.PHONY: demo demo-log demo-dashboard
demo:
	@rm -rf "$(DEMO)" && mkdir -p "$(DEMO)"
	@cp -R demo/template/. "$(DEMO)/"
	@mkdir -p "$(DEMO)/project/.claude" "$(DEMO)/.firewall-state"
	@sed -e "s|__ROOT__|$(CURDIR)|g" -e "s|__DEMO__|$(DEMO)|g" demo/settings.template.json > "$(DEMO)/project/.claude/settings.json"
	@echo "Demo ready. Open this folder in Claude Code: $(DEMO)/project"

demo-log:
	@AGENT_FIREWALL_HOME="$(DEMO)/.firewall-state" .venv/bin/agent-firewall log

# The dashboard, watching both your own sessions and the demo's.
demo-dashboard:
	.venv/bin/agent-firewall dashboard --home "main=$(HOME)/.agent-firewall" --home "demo=$(DEMO)/.firewall-state"
