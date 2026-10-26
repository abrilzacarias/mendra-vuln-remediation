"""Registry of hand-curated evaluation cases.

To add a case: create cases/<id>/ with metadata.yaml, src/, tests/, oracle/,
then append its id to CASE_IDS below. The harness discovers everything from
the metadata.yaml plus the directory layout.
"""

CASE_IDS = [
    "cwe_89_sql_injection",
    "cwe_22_path_traversal",
    "cwe_798_hardcoded_secret",
    "cwe_918_ssrf",
    "cwe_502_insecure_deserialization",
    # Generalization cases — present in RAG (cwe_context.json) but NOT in
    # few-shot examples (few_shot.py). They measure whether the LLM can
    # apply a canonical fix from a retrieved context block without having
    # seen a worked Before/After for that specific CWE.
    "cwe_78_os_command",
    "cwe_79_xss",
    "cwe_327_weak_crypto",
    "cwe_94_code_injection",
]
