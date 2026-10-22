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
]
