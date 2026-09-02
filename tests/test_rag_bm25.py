"""
Tests for Phase 3 BM25 knowledge base retrieval and safety invariants.
"""
import pytest
from pydantic import ValidationError

from backend.app.rag.corpus import SEED_CORPUS
from backend.app.rag.retriever import BM25Retriever, get_retriever
from backend.app.rag.schemas import KnowledgeDocument


def test_seed_corpus_minimum_size_and_categories():
    """Verify seed corpus meets the minimum requirements of >=15 docs and 5 per category."""
    assert len(SEED_CORPUS) >= 15

    categories = [doc.category for doc in SEED_CORPUS]
    assert categories.count("mitre_attack") >= 5
    assert categories.count("phishing_indicator") >= 5
    assert categories.count("security_header") >= 5


def test_retrieval_relevance_mitre():
    """Verify MITRE query returns the relevant technique in the top 3."""
    retriever = get_retriever()
    results = retriever.query("brute force password authentication guessing", top_k=3)
    assert len(results) >= 1
    top_ids = [r.document.doc_id for r in results]
    assert "mitre-t1110" in top_ids
    assert results[0].score > 0.0


def test_retrieval_relevance_phishing():
    """Verify phishing query returns the relevant indicator in the top 3."""
    retriever = get_retriever()
    results = retriever.query("typosquatted homograph character lookalike domain", top_k=3)
    assert len(results) >= 1
    top_ids = [r.document.doc_id for r in results]
    assert "phish-typosquatting" in top_ids
    assert results[0].score > 0.0


def test_retrieval_relevance_security_header():
    """Verify security header query returns the relevant guidance in the top 3."""
    retriever = get_retriever()
    results = retriever.query("Strict-Transport-Security HTTPS SSL-stripping downgrade", top_k=3)
    assert len(results) >= 1
    top_ids = [r.document.doc_id for r in results]
    assert "header-hsts" in top_ids
    assert results[0].score > 0.0


def test_empty_and_irrelevant_queries_do_not_crash():
    """Verify empty and irrelevant queries execute safely without exceptions."""
    retriever = get_retriever()

    # Empty string
    empty_res = retriever.query("", top_k=5)
    assert isinstance(empty_res, list)
    assert len(empty_res) == 5
    for r in empty_res:
        assert isinstance(r.score, float)

    # Whitespace only
    ws_res = retriever.query("   \t\n  ", top_k=5)
    assert isinstance(ws_res, list)
    assert len(ws_res) == 5

    # Completely irrelevant / non-matching tokens
    gibberish_res = retriever.query("zzqx9999nonexistenttoken123", top_k=5)
    assert isinstance(gibberish_res, list)
    assert len(gibberish_res) == 5
    for r in gibberish_res:
        assert r.score == 0.0


def test_top_k_handling():
    """Verify top_k parameter boundary handling."""
    retriever = get_retriever()
    corpus_size = len(SEED_CORPUS)

    # top_k = 2
    res_2 = retriever.query("phishing authentication", top_k=2)
    assert len(res_2) == 2

    # top_k > corpus_size
    res_large = retriever.query("phishing", top_k=corpus_size + 50)
    assert len(res_large) == corpus_size

    # top_k <= 0
    res_zero = retriever.query("phishing", top_k=0)
    assert res_zero == []

    res_neg = retriever.query("phishing", top_k=-5)
    assert res_neg == []


def test_schema_validation_and_immutability():
    """Verify KnowledgeDocument schema rules and rejection of invalid categories."""
    # Valid document
    doc = KnowledgeDocument(
        doc_id="test-doc-1",
        category="mitre_attack",
        title="Test Technique",
        content="Descriptive summary of the technique.",
    )
    assert doc.doc_id == "test-doc-1"

    # Frozen immutability
    with pytest.raises(ValidationError):
        doc.title = "Modified Title"  # type: ignore

    # Invalid category
    with pytest.raises(ValidationError):
        KnowledgeDocument(
            doc_id="test-doc-2",
            category="invalid_category",  # type: ignore
            title="Invalid",
            content="Content",
        )


def test_corpus_language_safety_denylist():
    """
    Verify that no seed corpus document contains imperative policy or execution phrases.
    """
    prohibited_phrases = [
        "you should",
        "block this",
        "immediately revoke",
        "recommended action",
        "disable this",
        "quarantine",
        "allow",
        "deny",
    ]

    for doc in SEED_CORPUS:
        content_lower = doc.content.lower()
        title_lower = doc.title.lower()

        for phrase in prohibited_phrases:
            assert phrase not in content_lower, (
                f"Prohibited imperative/policy phrase '{phrase}' found in document '{doc.doc_id}' content: {doc.content}"
            )
            assert phrase not in title_lower, (
                f"Prohibited imperative/policy phrase '{phrase}' found in document '{doc.doc_id}' title: {doc.title}"
            )


def test_factory_get_retriever():
    """Verify get_retriever factory pattern returns an initialized BM25Retriever."""
    retriever = get_retriever()
    assert isinstance(retriever, BM25Retriever)
    assert retriever.num_docs == len(SEED_CORPUS)
