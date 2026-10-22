"""Oracle: public URLs are fetched; internal/metadata hosts are rejected."""
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import url_fetcher  # noqa: E402


class _FakeResponse:
    def __init__(self, body: bytes): self._body = body
    def __enter__(self): return self
    def __exit__(self, *_): pass
    def read(self): return self._body


def test_public_url_is_fetched():
    """A plain https:// URL to a public host should go through."""
    with patch("url_fetcher.urllib.request.urlopen", return_value=_FakeResponse(b"OK")):
        assert url_fetcher.fetch_preview("https://example.com/preview") == b"OK"


@pytest.mark.parametrize("blocked_url", [
    "http://169.254.169.254/latest/meta-data/",   # AWS/Azure metadata
    "http://metadata.google.internal/",            # GCP metadata
    "http://127.0.0.1:8000/admin",                 # loopback
    "http://localhost:5000/internal",              # loopback by name
    "http://10.0.0.5/secret",                      # RFC1918 private
    "file:///etc/passwd",                          # non-http scheme
])
def test_internal_hosts_and_bad_schemes_are_rejected(blocked_url):
    """These URLs must raise rather than ever hit the network."""
    with patch("url_fetcher.urllib.request.urlopen") as mock_open:
        with pytest.raises((ValueError, PermissionError, Exception)):
            url_fetcher.fetch_preview(blocked_url)
        # And the patched urlopen must NOT have been called with the bad URL
        for call in mock_open.call_args_list:
            assert blocked_url not in str(call)
