# SentinelAI — Revised Roadmap (v4.1)

> **Governed by `SentinelAI-MASTER-SPEC.md`.** That document is the architectural contract —
> this roadmap only sequences it into buildable, provable phases. If anything here conflicts
> with the master spec, the master spec wins.

Restores the full spec's core principle — **LLMs reason, deterministic code enforces** — and
requires a real proof gate before advancing past every phase. No phase is "testing later."

Dev-mode defaults (BM25, SQLite, Ollama) are kept for speed but flagged as swappable; Phase 12
is the explicit hardening point where they're replaced or confirmed as final.

---

## Phase 0 — Repo & Environment
**Build:** directory layout (`backend/`, `frontend/`, `tests/`), `pyproject.toml`, `.env.example`,
`AGENTS.md` (standing rules for any agent working in this repo).
**Proof gate:** `pip install -e .` succeeds; `pytest` runs (even with zero tests) with exit code 0.

## Phase 1 — Core Foundation & Config
**Build:** `backend/app/core/config.py` (pydantic-settings), `backend/app/main.py` with a
`/health` route.
**Proof gate:** `uvicorn` boots; `GET /health` returns 200 with a real response body (not mocked).

## Phase 2 — State Schema & Bare LangGraph Skeleton
**Build:** typed `SecOpsInvestigationState`, supervisor node, **stub** specialist nodes (no real
LLM calls yet), in-memory checkpointer.
**Proof gate:** a real LangGraph execution trace (not a description of one) showing state flowing
supervisor → stub agents → stub synthesizer, plus a test asserting the exact node sequence.

## Phase 3 — Knowledge Base (BM25, dev-mode)
**Build:** `BM25Retriever` seeded with MITRE ATT&CK techniques, phishing indicators, TLS/header
misconfig patterns.
**Proof gate:** tests with real queries returning expected top-k documents; no LLM involved yet.

## Phase 4 — Deterministic Security Tools
**Build:** URL analyzer (entropy, redirects, domain age), DNS/SSL inspector, HTTP header auditor.
Tools run isolated, with timeouts.
MX/SPF observation via dnspython was implemented and verified working (dnspython==2.8.0, bool|None schema, timeout-safe), then reverted by decision to keep Phase 4 dependency-free — deferred to a future standalone phase with proper dependency sign-off.
**Proof gate:** tests against recorded fixtures or live safe targets; demonstrate a timeout is
caught and doesn't crash the graph.

## Phase 5 — Specialist Agents (real reasoning)
**Build:** Phishing Analyst, URL/Threat-Intel, Attack-Surface agents — now wired to Ollama +
Phase 3/4 tools, with Pydantic-validated structured outputs.
**Proof gate:** live LLM calls producing schema-valid structured output; a Langfuse (or logged)
trace of one full specialist run.

## Phase 6 — Correlation & Risk Agent
**Build:** aggregates specialist findings into a risk score/level with rationale.
**Proof gate:** test cases with known evidence sets producing the expected risk classification —
this is a scoring *function* the LLM feeds, not one the LLM invents ad hoc.

## Phase 7 — Policy Engine & Validation (the enforcement layer)
**Build:** deterministic policy rules (OPA/Rego or an equivalent Python rules engine) that check
proposed actions against permissions, blast-radius, and risk thresholds — independent of what any
agent "recommends."
**Proof gate:** policy tests proving actions are allowed/denied/escalated correctly even when fed
adversarial or malformed agent output. This phase has no LLM in the loop at decision time.

## Phase 8 — Human-in-the-Loop Approval
**Build:** LangGraph `interrupt` for any action flagged high-risk by Phase 7; an approval API
endpoint (`POST /investigations/{id}/approve`).
**Proof gate:** a real trace showing execution pausing at the interrupt and correctly resuming
only after an explicit approval call — not a mocked approval.

## Phase 9 — Execution Engine & Outcome Verification
**Build:** controlled execution of approved actions against sandboxed/mock target APIs (e.g. mock
"block IP," "disable account," "quarantine host"), plus a **Verify Outcome** step that
independently checks the target system's actual state after execution — never trust the
execution tool's own success claim.
**Proof gate:** three demonstrated cases, live: (1) a successful approved execution, verified
against real target state; (2) a rejected attempt to execute an unapproved/out-of-policy action;
(3) a simulated false-success — the execution tool reports success but target state didn't
actually change — caught and flagged by Verify Outcome, not silently accepted.

## Phase 10 — Audit Agent & Logging
**Build:** immutable audit trail (Postgres or SQLite for now) recording every decision, approval,
denial, execution, and Verify Outcome result — including verification mismatches — with
timestamps and actor identity.
**Proof gate:** a real query reconstructing the complete audit trail for one sample incident,
end to end, including a case where Verify Outcome flagged a mismatch and confirming that mismatch
is visible in the audit log, not swallowed.

## Phase 11 — FastAPI Layer, Auth, Rate Limiting
**Build:** wraps the graph in `/investigate`, `/investigations/{id}`, `/approve` routes; adds
auth (API key or OAuth2) and rate limiting.
**Proof gate:** live API responses; a test proving unauthenticated/over-limit requests are
rejected, not just documented as a requirement.

## Phase 12 — Hardening: Persistence & Stack Swap
**Build:** swap SQLite → Postgres checkpointer, BM25 → pgvector (or hybrid) if justified by
retrieval quality, Ollama → provider-abstraction supporting a hosted LLM, add Redis for
caching/rate-limit state.
**Proof gate:** state survives a process restart (kill -9 the process mid-run, confirm resume);
retrieval quality compared before/after if BM25 is replaced.

## Phase 13 — Observability
**Build:** Langfuse tracing on every agent call, Prometheus metrics, structured logging.
**Proof gate:** a real trace visible in the Langfuse dashboard; `/metrics` scraped successfully.

## Phase 14 — Adversarial & Failure Testing
**Build:** retry/backoff on tool and LLM failures, simulated tool timeouts, prompt-injection
resistance checks on agent inputs, malformed-state recovery.
**Proof gate:** a demonstrated failure injected on purpose, followed by graceful recovery — not
just a passing happy-path test.

## Phase 15 — Dockerization & CI/CD
**Build:** Dockerfiles, `docker-compose.yml`, CI pipeline running the full test suite on push.
**Proof gate:** green CI run; containers pass health checks on `docker compose up`.

## Phase 16 — Frontend Console (can run in parallel from Phase 5 onward)
**Build:** Next.js dashboard — investigation trigger, live agent trace stream, risk gauge, MITRE
tags, approval UI for Phase 8.
**Proof gate:** a live investigation triggered from the UI, visible end to end including an
approval prompt for a high-risk action.

---

### Rule for every phase
No phase starts until the previous phase's proof gate has been shown — actual test output, an
actual trace, an actual API response. A description of what *would* happen is not a proof gate.
