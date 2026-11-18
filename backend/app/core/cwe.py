"""Short, human-readable names for CWE identifiers.

Semgrep metadata usually carries the name inline ("CWE-78: OS Command
Injection"), but some rules — and every Trivy finding — leave it blank. This
map backfills a readable label so the UI never shows a bare "CWE-89". Names are
the common short aliases, not the verbose MITRE titles, because the label is a
scannable heading, not a definition.
"""

from __future__ import annotations

CWE_DISPLAY_NAMES: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-73": "External Control of File Name or Path",
    "CWE-74": "Injection",
    "CWE-77": "Command Injection",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-88": "Argument Injection",
    "CWE-89": "SQL Injection",
    "CWE-90": "LDAP Injection",
    "CWE-91": "XML Injection",
    "CWE-93": "CRLF Injection",
    "CWE-94": "Code Injection",
    "CWE-95": "Eval Injection",
    "CWE-98": "PHP Remote File Inclusion",
    "CWE-116": "Improper Encoding or Escaping of Output",
    "CWE-120": "Buffer Overflow",
    "CWE-125": "Out-of-bounds Read",
    "CWE-129": "Improper Validation of Array Index",
    "CWE-134": "Use of Externally-Controlled Format String",
    "CWE-190": "Integer Overflow",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-209": "Information Exposure Through an Error Message",
    "CWE-248": "Uncaught Exception",
    "CWE-269": "Improper Privilege Management",
    "CWE-276": "Incorrect Default Permissions",
    "CWE-285": "Improper Authorization",
    "CWE-287": "Improper Authentication",
    "CWE-290": "Authentication Bypass by Spoofing",
    "CWE-295": "Improper Certificate Validation",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-307": "Improper Restriction of Excessive Authentication Attempts",
    "CWE-311": "Missing Encryption of Sensitive Data",
    "CWE-312": "Cleartext Storage of Sensitive Information",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-328": "Use of Weak Hash",
    "CWE-330": "Use of Insufficiently Random Values",
    "CWE-338": "Use of Cryptographically Weak PRNG",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-346": "Origin Validation Error",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-384": "Session Fixation",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-409": "Data Amplification (Decompression Bomb)",
    "CWE-416": "Use After Free",
    "CWE-426": "Untrusted Search Path",
    "CWE-434": "Unrestricted File Upload",
    "CWE-444": "HTTP Request Smuggling",
    "CWE-476": "NULL Pointer Dereference",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-532": "Sensitive Information in Log File",
    "CWE-601": "Open Redirect",
    "CWE-611": "XML External Entity (XXE)",
    "CWE-613": "Insufficient Session Expiration",
    "CWE-614": "Sensitive Cookie Without Secure Attribute",
    "CWE-676": "Use of Potentially Dangerous Function",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-770": "Allocation of Resources Without Limits",
    "CWE-776": "XML Entity Expansion",
    "CWE-787": "Out-of-bounds Write",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-862": "Missing Authorization",
    "CWE-863": "Incorrect Authorization",
    "CWE-915": "Mass Assignment",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-1004": "Sensitive Cookie Without HttpOnly Flag",
    "CWE-1236": "Formula Injection (CSV Injection)",
    "CWE-1333": "Inefficient Regular Expression Complexity (ReDoS)",
}


def cwe_display_name(cwe_id: str | None) -> str | None:
    if not cwe_id:
        return None
    return CWE_DISPLAY_NAMES.get(cwe_id.upper())
