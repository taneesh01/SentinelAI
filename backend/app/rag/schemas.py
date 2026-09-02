"""
Schemas for the SentinelAI RAG / knowledge retrieval module.
"""
from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

DocumentCategory = Literal[
    "mitre_attack",
    "phishing_indicator",
    "security_header",
]


class KnowledgeDocument(BaseModel):
    """Inert security reference knowledge document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    doc_id: str = Field(description="Unique document identifier")
    category: DocumentCategory = Field(description="Knowledge category")
    title: str = Field(description="Document title or technique name")
    content: str = Field(description="Descriptive reference content")


class RetrievalResult(BaseModel):
    """Ranked retrieval result containing document and similarity score."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    document: KnowledgeDocument
    score: float = Field(description="BM25 ranking score")
