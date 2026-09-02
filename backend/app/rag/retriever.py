"""
BM25 ranking retriever and factory for SentinelAI knowledge base.

Phase 3 Scope Contract:
- Pure text-matching ranking engine (Okapi BM25).
- Zero external dependencies or network operations.
- Zero executable constructs or policy enforcement logic.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from backend.app.rag.corpus import SEED_CORPUS
from backend.app.rag.schemas import KnowledgeDocument, RetrievalResult


def _tokenize(text: str) -> list[str]:
    """Tokenize text into lowercase alphanumeric words."""
    return re.findall(r"\w+", text.lower())


class BM25Retriever:
    """
    Okapi BM25 keyword-based ranking retriever for KnowledgeDocument corpora.
    """

    def __init__(
        self,
        documents: list[KnowledgeDocument],
        k1: float = 1.5,
        b: float = 0.75,
    ) -> None:
        self.documents = list(documents)
        self.k1 = k1
        self.b = b
        self.num_docs = len(self.documents)

        # Tokenize documents (title + content)
        self.doc_tokens: list[list[str]] = [
            _tokenize(f"{doc.title} {doc.content}") for doc in self.documents
        ]
        self.doc_lens: list[int] = [len(tokens) for tokens in self.doc_tokens]
        self.avg_doc_len = sum(self.doc_lens) / self.num_docs if self.num_docs > 0 else 1.0

        # Term frequencies per document
        self.doc_term_freqs: list[Counter[str]] = [
            Counter(tokens) for tokens in self.doc_tokens
        ]

        # Document frequency per term
        self.doc_freqs: Counter[str] = Counter()
        for tf in self.doc_term_freqs:
            for term in tf:
                self.doc_freqs[term] += 1

        # Precompute IDF for all observed terms
        self.idf: dict[str, float] = {}
        for term, df in self.doc_freqs.items():
            # Standard Okapi BM25 IDF formula with +1 smoothing to ensure non-negative weights
            self.idf[term] = math.log((self.num_docs - df + 0.5) / (df + 0.5) + 1.0)

    def query(self, text: str, top_k: int = 5) -> list[RetrievalResult]:
        """
        Rank documents against the query text and return top_k results.
        """
        if top_k <= 0 or self.num_docs == 0:
            return []

        query_tokens = _tokenize(text)
        scores: list[float] = [0.0] * self.num_docs

        if query_tokens:
            for i, doc_tf in enumerate(self.doc_term_freqs):
                doc_len = self.doc_lens[i]
                score = 0.0
                for token in query_tokens:
                    if token not in doc_tf:
                        continue
                    tf = doc_tf[token]
                    idf = self.idf.get(token, 0.0)
                    numerator = tf * (self.k1 + 1.0)
                    denominator = tf + self.k1 * (1.0 - self.b + self.b * (doc_len / self.avg_doc_len))
                    score += idf * (numerator / denominator)
                scores[i] = score

        # Create results sorted by score descending, with deterministic doc_id tie-breaking
        scored_pairs = list(zip(self.documents, scores, strict=True))
        scored_pairs.sort(key=lambda pair: (pair[1], pair[0].doc_id), reverse=True)

        selected = scored_pairs[: min(top_k, self.num_docs)]
        return [
            RetrievalResult(document=doc, score=float(score))
            for doc, score in selected
        ]


def get_retriever() -> BM25Retriever:
    """
    Factory function returning an initialized BM25Retriever loaded with the seed corpus.
    Mirrors the factory pattern of get_in_memory_checkpointer().
    """
    return BM25Retriever(SEED_CORPUS)
