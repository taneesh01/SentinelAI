# AGENTS.md — Standing Rules for SentinelAI

These rules apply to any AI agent (Antigravity, Claude Code, or otherwise) working in this repo.

## 1. LLMs reason, deterministic code enforces
Never let an agent's own judgment be the final gate on a real action (execution, approval,
policy exception). Every action-taking path must pass through the Phase 7 policy engine and,
where flagged, the Phase 8 human-approval interrupt — no exceptions, no "just this once."

## 2. One phase at a time
Follow `SentinelAI-ROADMAP.md` in order. Do not start a phase's code until the prior phase's
proof gate has been produced and shown (real test output, real trace, real API response —
not a description of expected behavior).

## 3. No big-bang generation
Do not generate an entire subsystem (e.g. "the whole LangGraph orchestrator") in one shot.
Build the smallest slice that can be proven, prove it, then extend.

## 4. Every phase needs a test
No phase is "tests later." If a phase adds a tool, agent, or route, it adds the test for that
thing in the same commit.

## 5. Stack changes are explicit, not silent
Dev-mode defaults (BM25, SQLite, Ollama) may be used before Phase 12. Do not swap in a
different technology (e.g. adding pgvector, a hosted LLM, or a new queue) without calling it
out as a deliberate deviation from the roadmap.

## 6. Secrets and credentials
Never commit `.env`, API keys, or credentials. Use `.env.example` with placeholder values only.

## 7. Commit discipline
Commit at the end of each proven phase (or sub-step within a phase), with a message that
states what was proven, not just what was written — e.g. "Phase 2: supervisor→stub agents
graph, trace + test attached" rather than "add graph."
