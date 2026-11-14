"""
In-memory checkpointer provider for Phase 2 LangGraph state persistence.

Scope limitation: Phase 2 strictly uses MemorySaver.
Database persistence (SQLite / Postgres) is deferred to later phases.
"""
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer


def get_in_memory_checkpointer() -> MemorySaver:
    """Return a fresh in-memory checkpointer for LangGraph state persistence."""
    serde = JsonPlusSerializer(
        allowed_msgpack_modules=[
            ("backend.app.state.schemas", "SpecialistFinding"),
            ("backend.app.state.schemas", "TriageDecision"),
            ("backend.app.state.schemas", "SynthesisReport"),
            ("backend.app.risk.schemas", "RiskAssessment"),
            ("backend.app.risk.schemas", "CorrelatedEvidence"),
            ("backend.app.risk.schemas", "IndicatorCorrelation"),
            ("backend.app.response.schemas", "ResponsePlan"),
            ("backend.app.response.schemas", "ValidationResult"),
            ("backend.app.response.schemas", "ValidatedAction"),
            ("backend.app.response.schemas", "ActionValidationResult"),
            ("backend.app.response.schemas", "RawPlannerOutputRef"),
            ("backend.app.approval.schemas", "ApprovalDecision"),
            ("backend.app.execution.schemas", "ExecutionResult"),
            ("backend.app.execution.schemas", "ActionExecutionResult"),
        ]
    )
    return MemorySaver(serde=serde)
