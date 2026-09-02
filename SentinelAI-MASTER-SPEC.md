# SentinelAI — Master Specification (Architectural Contract)

This is the single source of truth for the system's architecture. Any AI agent (Antigravity,
Claude Code, or otherwise) working on this repo should treat this document as authoritative.
`SentinelAI-ROADMAP.md` breaks this into buildable phases with proof gates — this document
defines *what* is being built and *why* each piece exists, so no phase drifts from the contract.

---

## The Three Layers

**1. Security Intelligence** — the domain capability: phishing detection, URL intelligence,
website security analysis, attack surface mapping, risk scoring, RAG-based knowledge retrieval,
and explainability. This is *what the system knows about*.

**2. The Agentic Brain** — LangGraph-orchestrated specialist agents (Phishing, Threat Intel,
Attack Surface) feeding a Correlation → Risk → Response pipeline. This is *how the system
reasons*. LangGraph is central here because the workflow is stateful, branching, and
occasionally needs to pause for a human.

**3. The Production Control Plane** — auth, RBAC, permissions, the deterministic policy engine,
rate limits, human-in-the-loop approval, audit, and observability. This is *what keeps layer 2
from being trusted blindly*. This layer is what separates a SecOps platform from a SecOps demo,
and it is non-negotiable: no action from layer 2 reaches a real system without passing through it.

The governing rule across all three layers: **LLMs reason, deterministic code enforces.**

---

## Master Architecture

```
                         SENTINELAI
                            │
                    ┌───────▼────────┐
                    │   FastAPI API  │
                    │ Auth / RBAC    │
                    └───────┬────────┘
                            │
                    ┌───────▼────────┐
                    │    LangGraph   │
                    │   Supervisor   │
                    └───────┬────────┘
                            │
             ┌──────────────┼──────────────┐
             ▼              ▼              ▼
         Phishing       Threat Intel    Attack Surface
           Agent           Agent            Agent
             │              │              │
             └──────────────┼──────────────┘
                            ▼
                      Correlation
                            │
                            ▼
                     Risk Engine
                            │
                     ┌──────┴──────┐
                     ▼             ▼
                    RAG        Policy Engine
                     │             │
                     └──────┬──────┘
                            ▼
                    Response Planner
                            │
                     ┌──────┴──────┐
                     ▼             ▼
                Low Impact     High Impact
                     │             │
                     │        Human Approval
                     │             │
                     └──────┬──────┘
                            ▼
                    Tool Authorization
                            │
                            ▼
                    Execution Engine
                            │
                            ▼
                     Verify Outcome
                            │
                            ▼
                       Audit Log
                            │
                            ▼
                    Persistent State
                            │
                            ▼
                    Next.js SOC UI
```

---

## Node-by-Node Contract

| Node | Responsibility | Must NOT do |
|---|---|---|
| **Auth/RBAC** | Authenticates the caller, resolves their role/permissions before anything else runs. | Let any downstream node bypass it. |
| **LangGraph Supervisor** | Classifies the incoming event, routes to relevant specialist agents. | Make risk or action decisions itself. |
| **Phishing / Threat Intel / Attack Surface Agents** | Investigate their domain using tools + RAG, produce structured, schema-validated findings. | Call any execution tool directly. Agents only produce findings. |
| **Correlation** | Merges specialist findings into one evidence set. | Discard conflicting evidence silently — conflicts must surface, not be averaged away. |
| **Risk Engine** | Deterministic scoring function fed by correlated evidence; LLM can propose factors but the score computation itself is code, not a model guess. | Let an LLM directly assign the final risk number. |
| **RAG** | Retrieves relevant policies/runbooks/playbooks to inform *what* a good response looks like. | Decide whether an action is *allowed* — that's Policy Engine's job, kept separate on purpose. |
| **Policy Engine** | Deterministic rules (OPA/Rego or equivalent) that decide whether a proposed action is permitted, and at what impact tier. | Take the agent's self-assessment of risk/impact at face value. |
| **Response Planner** | Turns risk + RAG + policy constraints into a concrete proposed action. | Execute anything. |
| **Human Approval (HITL)** | LangGraph interrupt for any action Policy Engine tags high-impact. | Be skippable by an agent under any framing ("urgent," "obviously safe," etc). |
| **Tool Authorization** | Final permission check immediately before execution — confirms the approved action matches what's about to run (defends against a gap between what was approved and what gets executed). | Trust that "approved earlier" still matches "about to execute now" without re-checking. |
| **Execution Engine** | Runs the authorized action against the real (or sandboxed) target system. | Report success based on the tool call *returning*, rather than the target system's actual state. |
| **Verify Outcome** | Independently checks the target system's actual state after execution — did the session actually get revoked, is the IP actually blocked. | Accept the Execution Engine's own claim of success as sufficient. This is the node that turns "agent said it blocked the attacker" into "action executed, authorized, and confirmed." |
| **Audit Log** | Immutable record of: what was proposed, by which agent, what evidence supported it, who/what approved it, what was executed, and what Verify Outcome found. | Log only the happy path — failed/denied/reverted actions get audited too. |
| **Persistent State** | Durable checkpoint of the investigation, resumable across restarts. | — |
| **SOC UI** | Visualizes the above for a human operator, including pending approvals. | Be the only place approval can happen — the API must support approval headlessly too. |

---

## The Core Contract, Stated Plainly

We do not want:
> "Agent said it blocked the attacker."

We want:
> Agent requested action → policy authorized it → (if required) a human approved it → execution
> ran → the system state was independently verified → the outcome, success or failure, was
> recorded in the audit log.

If Verify Outcome ever finds the real state doesn't match what Execution Engine reported, that
mismatch itself must be audited as a first-class event — it's a signal something in the tool
layer or the target system is wrong, not something to quietly retry and forget.

---

## Cross-Cutting Concerns (apply to every layer, every phase)

Observability · Evaluation · Security/adversarial testing · Secrets management · Rate limiting ·
Error recovery & retries · Tracing · Metrics · CI/CD · Docker

---

## Relationship to the Roadmap

`SentinelAI-ROADMAP.md` phases 0–16 implement this contract incrementally. Notably:
- **Phase 9 (Execution Agent)** now explicitly includes the Verify Outcome step — its proof gate
  must demonstrate a case where verification catches a false-success (e.g. execution tool
  returns 200 but target state didn't actually change), not just the happy path.
- **Phase 7 (Policy Engine)** and **Phase 3 (RAG)** remain separate and must stay separate per
  the table above — RAG informs response content, Policy Engine gates permission. Do not merge
  them into a single "RAG/Policy" node even though the original draft spec grouped them.

No phase implementation should contradict this document. If a phase's proof gate can't be met
without cutting a corner described here, stop and flag it rather than quietly weakening the
contract.
