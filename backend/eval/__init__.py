"""Corpus-based evaluation of the full Mendra pipeline (Chapter VI).

Runs as `python -m backend.eval.<module>` from the repo root, or as
`python -m eval.<module>` from backend/ (inside the backend container).
"""

import sys
from pathlib import Path

# `app.*` is imported as a top-level package everywhere in the backend; when
# invoked as `backend.eval` from the repo root, backend/ is not on sys.path.
_BACKEND_DIR = str(Path(__file__).resolve().parents[1])
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)
