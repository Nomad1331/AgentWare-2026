# Sandbox Store (Atropos Demo Target Repository)

Minimal isolated Python repository used for autonomous T5 bug-fixing demos, baseline regression checks, security escalation guardrails, and `--mock` offline evaluation.

Do NOT modify `tests/` from inside the autonomous patcher — `tests/test_billing.py` is SHA-256 integrity-locked during Atropos runs.
