# ai-agent-spend-guard

**Threat:** AI agents (LLM-driven automation) run away — looping or retrying — and burn tokens/budget fast, with daily cloud alerts too slow. Related: Google's preview tool to catch AI assistants running up bills; Opal Zero's kill switch; "The Detection Gap".

**Real examples:** runaway agent token bloat (100x spend in an hour per nOps); agentic orchestration without per-agent budgets.

**Countermeasure:** `guard.py` reads JSONL agent events and applies deterministic rules (rate >=60 events/min, usd >=5 per window, tokens >=1M, repeated identical task >=10x and >=50% of window). Verdict ok/warn/halt; exit 1 on halt. LLM judge (optional, LLM_URL/LLM_MODEL) only refines borderline warn cases; rules alone always work.

**Run:** `python3 guard.py <events.jsonl>` (or stdin with `-`). See samples/.

**Non-AI controls:** per-agent hard budgets enforced at the API gateway, kill-switch (pause all agents), per-task timeouts, allow-lists of tools, human approval for high-cost actions.

**Tests:** `python3 test_guard.py` (benign ok, runaway halted).
