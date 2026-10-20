"""CWE → OWASP Top 10 (2021) category mapping.

Used to bucket SAST findings on the dashboard. The mapping is the standard
one published by OWASP; we only track the CWEs the project is realistically
going to see (OWASP's own enumerations have hundreds of entries, most of
which never appear in a Semgrep/Gitleaks output).

A CWE that is not mapped falls into "A00" — "Sin categoría" — which keeps
the UI honest about what we actually cover.
"""

from __future__ import annotations

OwaspCategory = tuple[str, str]  # (id, Spanish label)

OWASP_CATEGORIES: dict[str, OwaspCategory] = {
    "A01": ("A01:2021", "Control de acceso roto"),
    "A02": ("A02:2021", "Fallos criptográficos"),
    "A03": ("A03:2021", "Inyección"),
    "A04": ("A04:2021", "Diseño inseguro"),
    "A05": ("A05:2021", "Configuración de seguridad incorrecta"),
    "A06": ("A06:2021", "Componentes vulnerables y desactualizados"),
    "A07": ("A07:2021", "Fallos de identificación y autenticación"),
    "A08": ("A08:2021", "Fallos de integridad de software y datos"),
    "A09": ("A09:2021", "Fallos de registro y monitoreo de seguridad"),
    "A10": ("A10:2021", "Server-Side Request Forgery (SSRF)"),
    "A00": ("—", "Sin categoría OWASP"),
}

# CWE → OWASP bucket. Covers the CWEs that Semgrep's p/owasp-top-ten and
# Gitleaks commonly produce. Anything else falls through to A00.
_CWE_TO_BUCKET: dict[str, str] = {
    # A01 — Broken Access Control
    "CWE-22": "A01",   "CWE-23": "A01",  "CWE-35": "A01",  "CWE-59": "A01",
    "CWE-200": "A01",  "CWE-201": "A01", "CWE-219": "A01",
    "CWE-264": "A01",  "CWE-275": "A01", "CWE-276": "A01",
    "CWE-284": "A01",  "CWE-285": "A01", "CWE-352": "A01",
    "CWE-359": "A01",  "CWE-377": "A01", "CWE-402": "A01",
    "CWE-425": "A01",  "CWE-441": "A01", "CWE-497": "A01",
    "CWE-538": "A01",  "CWE-540": "A01", "CWE-552": "A01",
    "CWE-566": "A01",  "CWE-601": "A01", "CWE-639": "A01",
    "CWE-651": "A01",  "CWE-668": "A01", "CWE-706": "A01",
    "CWE-862": "A01",  "CWE-863": "A01", "CWE-913": "A01",
    "CWE-922": "A01",  "CWE-1275": "A01",

    # A02 — Cryptographic Failures
    "CWE-261": "A02", "CWE-296": "A02", "CWE-310": "A02", "CWE-311": "A02",
    "CWE-312": "A02", "CWE-319": "A02", "CWE-321": "A02", "CWE-322": "A02",
    "CWE-323": "A02", "CWE-324": "A02", "CWE-325": "A02", "CWE-326": "A02",
    "CWE-327": "A02", "CWE-328": "A02", "CWE-329": "A02", "CWE-330": "A02",
    "CWE-331": "A02", "CWE-335": "A02", "CWE-336": "A02", "CWE-337": "A02",
    "CWE-338": "A02", "CWE-340": "A02", "CWE-347": "A02", "CWE-523": "A02",
    "CWE-720": "A02", "CWE-757": "A02", "CWE-759": "A02", "CWE-760": "A02",
    "CWE-780": "A02", "CWE-818": "A02", "CWE-916": "A02",

    # A03 — Injection
    "CWE-20": "A03",  "CWE-74": "A03",  "CWE-75": "A03",  "CWE-77": "A03",
    "CWE-78": "A03",  "CWE-79": "A03",  "CWE-80": "A03",  "CWE-83": "A03",
    "CWE-87": "A03",  "CWE-88": "A03",  "CWE-89": "A03",  "CWE-90": "A03",
    "CWE-91": "A03",  "CWE-93": "A03",  "CWE-94": "A03",  "CWE-95": "A03",
    "CWE-96": "A03",  "CWE-97": "A03",  "CWE-98": "A03",  "CWE-99": "A03",
    "CWE-100": "A03", "CWE-113": "A03", "CWE-116": "A03", "CWE-138": "A03",
    "CWE-184": "A03", "CWE-470": "A03", "CWE-471": "A03", "CWE-564": "A03",
    "CWE-610": "A03", "CWE-643": "A03", "CWE-644": "A03", "CWE-652": "A03",
    "CWE-917": "A03",

    # A04 — Insecure Design (coarse — only the strongest signals)
    "CWE-73": "A04",  "CWE-183": "A04", "CWE-209": "A04", "CWE-213": "A04",
    "CWE-235": "A04", "CWE-256": "A04", "CWE-257": "A04", "CWE-266": "A04",
    "CWE-269": "A04", "CWE-280": "A04", "CWE-311": "A04", "CWE-312": "A04",
    "CWE-313": "A04", "CWE-316": "A04", "CWE-419": "A04", "CWE-430": "A04",
    "CWE-434": "A04", "CWE-444": "A04", "CWE-451": "A04", "CWE-472": "A04",
    "CWE-501": "A04", "CWE-522": "A04", "CWE-525": "A04", "CWE-539": "A04",
    "CWE-579": "A04", "CWE-598": "A04", "CWE-602": "A04", "CWE-642": "A04",
    "CWE-646": "A04", "CWE-650": "A04", "CWE-653": "A04", "CWE-656": "A04",
    "CWE-657": "A04", "CWE-799": "A04", "CWE-807": "A04", "CWE-840": "A04",
    "CWE-841": "A04", "CWE-927": "A04", "CWE-1021": "A04", "CWE-1173": "A04",

    # A05 — Security Misconfiguration
    "CWE-2": "A05",   "CWE-11": "A05",  "CWE-13": "A05",  "CWE-15": "A05",
    "CWE-16": "A05",  "CWE-260": "A05", "CWE-315": "A05", "CWE-520": "A05",
    "CWE-526": "A05", "CWE-537": "A05", "CWE-541": "A05", "CWE-547": "A05",
    "CWE-611": "A05", "CWE-614": "A05", "CWE-756": "A05", "CWE-776": "A05",
    "CWE-942": "A05", "CWE-1004": "A05", "CWE-1032": "A05", "CWE-1174": "A05",
    "CWE-1321": "A05",

    # A06 — Vulnerable and Outdated Components (mostly SCA, but keep for completeness)
    "CWE-937": "A06", "CWE-1035": "A06", "CWE-1104": "A06",

    # A07 — Identification & Authentication Failures
    "CWE-255": "A07", "CWE-259": "A07", "CWE-287": "A07", "CWE-288": "A07",
    "CWE-290": "A07", "CWE-294": "A07", "CWE-295": "A07", "CWE-297": "A07",
    "CWE-300": "A07", "CWE-302": "A07", "CWE-304": "A07", "CWE-306": "A07",
    "CWE-307": "A07", "CWE-346": "A07", "CWE-384": "A07", "CWE-521": "A07",
    "CWE-613": "A07", "CWE-620": "A07", "CWE-640": "A07", "CWE-798": "A07",
    "CWE-940": "A07", "CWE-1216": "A07",

    # A08 — Software and Data Integrity Failures
    "CWE-345": "A08", "CWE-353": "A08", "CWE-426": "A08", "CWE-494": "A08",
    "CWE-502": "A08", "CWE-565": "A08", "CWE-784": "A08", "CWE-829": "A08",
    "CWE-830": "A08", "CWE-915": "A08",

    # A09 — Security Logging & Monitoring Failures
    "CWE-117": "A09", "CWE-223": "A09", "CWE-532": "A09", "CWE-778": "A09",

    # A10 — SSRF
    "CWE-918": "A10",
}


def classify_cwe(cwe_id: str | None) -> str:
    """Return the OWASP bucket key ('A01'..'A10' or 'A00') for a CWE id."""
    if not cwe_id:
        return "A00"
    # Normalize common variants: "cwe-89", "CWE-089", "CWE 89"
    normalized = cwe_id.upper().replace(" ", "-").replace("CWE-0", "CWE-")
    if normalized.startswith("CWE-") and normalized[4:].lstrip("0"):
        normalized = "CWE-" + normalized[4:].lstrip("0")
    return _CWE_TO_BUCKET.get(normalized, "A00")


def category_label(key: str) -> str:
    """Return 'A03:2021 · Inyección' style label for a bucket key."""
    tag, name = OWASP_CATEGORIES.get(key, OWASP_CATEGORIES["A00"])
    return f"{tag} · {name}"
