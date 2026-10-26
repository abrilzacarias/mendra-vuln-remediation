"""RF-GATE-02 scope exception — stdlib modules the LLM may import outside the
target unit (typically at the top of the file).

Invariant 5 forbids NEW third-party dependencies in patches. Stdlib modules do
not count as new dependencies — they ship with the runtime — but they
nevertheless live outside the LLM's target unit when the import block is at
file-top. Without this whitelist, GATE-02's diff-scope check rejects any
`import os` added above the function being patched, which forces the LLM to
abstain on virtually every secrets finding (CWE-798) and many SAST findings
that need `html.escape`, `secrets.compare_digest`, `shlex.quote`, etc.

The whitelist is **conservative**: only modules commonly needed for security
remediation. Everything else (requests, cryptography, boto3, pickle, eval
indirect, …) remains rejected — the LLM must abstain or inline the fix.
"""

from __future__ import annotations

import re


# Keyed by `language` as it comes out of the finding (lowercased). Only the
# ROOT module name is listed; `urllib.parse` matches by its root `urllib`.
STDLIB_WHITELIST: dict[str, frozenset[str]] = {
    "python": frozenset({
        "os",         # getenv, environ (secrets fix)
        "secrets",    # token_hex, compare_digest
        "hashlib",    # SHA-256 upgrade from MD5/SHA1
        "hmac",       # compare_digest for signature verification
        "html",       # escape (XSS)
        "urllib",     # urllib.parse.quote (URL injection)
        "shlex",      # quote (command injection)
        "subprocess", # moving from os.system to subprocess.run(shell=False)
        "re",         # pattern-based sanitization
        "base64",     # safe decode
        "json",       # structured parse instead of eval
        "pathlib",    # safer Path over string joins
        "typing",     # type annotations added as part of a fix
        "socket",     # gethostbyname for SSRF host-range checks
        "ipaddress",  # is_private / is_loopback for SSRF defense
        "ast",        # literal_eval replaces eval() for code-injection fix
    }),
    "py": frozenset({  # alias
        "os", "secrets", "hashlib", "hmac", "html", "urllib", "shlex",
        "subprocess", "re", "base64", "json", "pathlib", "typing",
        "socket", "ipaddress", "ast",
    }),
    "javascript": frozenset({
        "crypto",       # randomBytes, timingSafeEqual
        "path",         # path.resolve, path.join (traversal)
        "url",          # URL class, safe parsing
        "querystring",  # parse without eval
    }),
    "js": frozenset({"crypto", "path", "url", "querystring"}),
    "typescript": frozenset({"crypto", "path", "url", "querystring"}),
    "ts": frozenset({"crypto", "path", "url", "querystring"}),
    "tsx": frozenset({"crypto", "path", "url", "querystring"}),
}


# `import foo`, `import foo.bar`, `from foo import x`, `from foo.bar import x`.
# The leading `^\s*` accepts arbitrary indentation (local imports inside a
# function body would already be IN scope, so this matcher is mainly for
# module-level imports; nothing breaks if indentation shows up).
_PY_IMPORT_RE = re.compile(
    r'^\s*(?:import\s+([a-zA-Z_][a-zA-Z0-9_.]*)|from\s+([a-zA-Z_][a-zA-Z0-9_.]*)\s+import\s+.+)\s*$'
)

# ES-module syntax: `import foo from 'x'`, `import { a } from 'x'`,
# `const foo = require('x')`. We check the module STRING; it may be bare
# (stdlib) or path-like ('./util' — not stdlib, reject).
_JS_IMPORT_RE = re.compile(
    r'''^\s*(?:
        import\s+(?:[^'"]+?\s+from\s+)?['"]([^'"]+)['"]
      | (?:const|let|var)\s+[^=]+=\s*require\(['"]([^'"]+)['"]\)
    )\s*;?\s*$''',
    re.VERBOSE,
)


def is_stdlib_import_line(line: str, language: str) -> bool:
    """Return True if `line` is a single import statement for a stdlib module
    permitted for the given language. Returns False for comments, blank lines,
    multi-line imports, and anything that isn't an import.
    """
    lang = (language or "").lower()
    whitelist = STDLIB_WHITELIST.get(lang)
    if whitelist is None:
        return False

    if lang in ("python", "py"):
        m = _PY_IMPORT_RE.match(line)
        if not m:
            return False
        root = (m.group(1) or m.group(2)).split(".")[0]
        return root in whitelist

    if lang in ("javascript", "js", "typescript", "ts", "tsx"):
        m = _JS_IMPORT_RE.match(line)
        if not m:
            return False
        module = m.group(1) or m.group(2)
        # Relative imports ('./x', '../x') are never stdlib
        if module.startswith("."):
            return False
        root = module.split("/")[0]
        return root in whitelist

    return False
