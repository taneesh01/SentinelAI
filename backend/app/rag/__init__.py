"""
RAG / Knowledge Retrieval package for SentinelAI.
"""
from backend.app.rag.corpus import SEED_CORPUS
from backend.app.rag.retriever import BM25Retriever, get_retriever
from backend.app.rag.schemas import (
    DocumentCategory,
    KnowledgeDocument,
    RetrievalResult,
)

__all__ = [
    "BM25Retriever",
    "DocumentCategory",
    "KnowledgeDocument",
    "RetrievalResult",
    "SEED_CORPUS",
    "get_retriever",
]
