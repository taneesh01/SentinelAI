"""
Fixed, version-controlled seed corpus of inert cybersecurity knowledge.

CRITICAL SECURITY CONSTRAINT:
All entries in this corpus are strictly descriptive reference material.
They contain NO imperative action verbs, policy enforcement rules, or execution guidance.
"""
from __future__ import annotations

from backend.app.rag.schemas import KnowledgeDocument

SEED_CORPUS: list[KnowledgeDocument] = [
    # -----------------------------------------------------------------------
    # Category: mitre_attack (Minimum 5 required)
    # -----------------------------------------------------------------------
    KnowledgeDocument(
        doc_id="mitre-t1566",
        category="mitre_attack",
        title="T1566 - Phishing",
        content=(
            "T1566 describes an initial access technique where adversaries send "
            "deceptive communications to gain access to victim systems. Sub-techniques "
            "include spearphishing via malicious attachments, deceptive links, and "
            "third-party communication services."
        ),
    ),
    KnowledgeDocument(
        doc_id="mitre-t1110",
        category="mitre_attack",
        title="T1110 - Brute Force",
        content=(
            "T1110 describes credential access techniques where adversaries iterate "
            "through numerous password guesses or hashes to authenticate against "
            "accounts, services, or cryptographic systems."
        ),
    ),
    KnowledgeDocument(
        doc_id="mitre-t1190",
        category="mitre_attack",
        title="T1190 - Exploit Public-Facing Application",
        content=(
            "T1190 describes initial access where adversaries target software vulnerabilities, "
            "configuration flaws, or unpatched exposures in internet-facing web servers, "
            "application programming interfaces, and network gateways."
        ),
    ),
    KnowledgeDocument(
        doc_id="mitre-t1078",
        category="mitre_attack",
        title="T1078 - Valid Accounts",
        content=(
            "T1078 describes defense evasion and persistence techniques where adversaries "
            "leverage legitimate user, administrator, service, or domain credentials "
            "to maintain access and bypass anomaly detection mechanisms."
        ),
    ),
    KnowledgeDocument(
        doc_id="mitre-t1059",
        category="mitre_attack",
        title="T1059 - Command and Scripting Interpreter",
        content=(
            "T1059 describes execution techniques where adversaries run code through "
            "standard command-line interfaces, PowerShell, Unix shells, Python runtimes, "
            "or JavaScript execution environments."
        ),
    ),
    KnowledgeDocument(
        doc_id="mitre-t1584",
        category="mitre_attack",
        title="T1584 - Compromise Infrastructure",
        content=(
            "T1584 describes resource development techniques where adversaries acquire "
            "control over third-party domains, DNS infrastructure, virtual private servers, "
            "or botnet nodes to stage operational campaigns."
        ),
    ),
    # -----------------------------------------------------------------------
    # Category: phishing_indicator (Minimum 5 required)
    # -----------------------------------------------------------------------
    KnowledgeDocument(
        doc_id="phish-typosquatting",
        category="phishing_indicator",
        title="Lookalike and Typosquatted Domains",
        content=(
            "Typosquatting and homograph domain registrations use subtle character substitutions, "
            "adjacent keyboard characters, or Unicode lookalike glyphs to impersonate legitimate "
            "institutional brand domains."
        ),
    ),
    KnowledgeDocument(
        doc_id="phish-urgency-lures",
        category="phishing_indicator",
        title="Urgency Lures and Coercive Messaging",
        content=(
            "Social engineering communications often simulate artificial time constraints, "
            "account expiration warnings, or legal penalties to pressure recipients into "
            "hasty authentication attempts."
        ),
    ),
    KnowledgeDocument(
        doc_id="phish-sender-mismatch",
        category="phishing_indicator",
        title="Display Name Spoofing and Header Mismatches",
        content=(
            "Email header discrepancies occur when the friendly display name simulates an "
            "executive or trusted organization while the envelope sender address originates "
            "from an unrelated external domain."
        ),
    ),
    KnowledgeDocument(
        doc_id="phish-credential-harvesting",
        category="phishing_indicator",
        title="Credential Harvesting Landing Pages",
        content=(
            "Deceptive authentication interfaces replicate corporate single sign-on portals "
            "to capture usernames, passwords, session cookies, and multi-factor authentication tokens."
        ),
    ),
    KnowledgeDocument(
        doc_id="phish-attachment-obfuscation",
        category="phishing_indicator",
        title="Obfuscated and Multi-Extension Attachments",
        content=(
            "Malicious email payloads frequently utilize double file extensions, password-protected "
            "archive containers, or embedded macros to evade automated gateway static inspection."
        ),
    ),
    KnowledgeDocument(
        doc_id="phish-open-redirects",
        category="phishing_indicator",
        title="Open Redirect Exploitation in Phishing Links",
        content=(
            "Adversaries leverage unvalidated destination redirection parameters on trusted web "
            "applications to disguise the destination endpoint of malicious hyperlink targets."
        ),
    ),
    # -----------------------------------------------------------------------
    # Category: security_header (Minimum 5 required)
    # -----------------------------------------------------------------------
    KnowledgeDocument(
        doc_id="header-hsts",
        category="security_header",
        title="HTTP Strict Transport Security (HSTS)",
        content=(
            "The Strict-Transport-Security header informs user agents that all communications "
            "must occur exclusively over encrypted HTTPS connections, mitigating SSL-stripping "
            "and downgrade attacks."
        ),
    ),
    KnowledgeDocument(
        doc_id="header-csp",
        category="security_header",
        title="Content Security Policy (CSP)",
        content=(
            "The Content-Security-Policy response header restricts the sources from which "
            "scripts, styles, images, and other assets can load, mitigating cross-site scripting "
            "and data injection vulnerabilities."
        ),
    ),
    KnowledgeDocument(
        doc_id="header-x-frame-options",
        category="security_header",
        title="X-Frame-Options Clickjacking Protection",
        content=(
            "The X-Frame-Options response header specifies whether a web page can be rendered "
            "inside a frame, iframe, embed, or object tag, defending against clickjacking "
            "interface manipulation."
        ),
    ),
    KnowledgeDocument(
        doc_id="header-x-content-type-options",
        category="security_header",
        title="X-Content-Type-Options MIME Sniffing Prevention",
        content=(
            "The X-Content-Type-Options header with the nosniff directive instructs browsers "
            "not to override the declared Content-Type header, preventing MIME-type confusion exploitation."
        ),
    ),
    KnowledgeDocument(
        doc_id="header-referrer-policy",
        category="security_header",
        title="Referrer-Policy Header Configuration",
        content=(
            "The Referrer-Policy header governs how much referrer metadata is transmitted "
            "when users navigate away from a web document, preventing credential or sensitive "
            "URL path leakage."
        ),
    ),
    KnowledgeDocument(
        doc_id="header-permissions-policy",
        category="security_header",
        title="Permissions-Policy Feature Restriction",
        content=(
            "The Permissions-Policy header enables web servers to explicitly declare and restrict "
            "browser feature access, including geolocation, microphone, camera, and payment interfaces."
        ),
    ),
]
