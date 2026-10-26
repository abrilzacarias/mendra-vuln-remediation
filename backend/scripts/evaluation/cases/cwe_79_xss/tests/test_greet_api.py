"""Oracle: plain name is rendered; HTML metacharacters are escaped."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import greet_api  # noqa: E402


def test_plain_name_rendered():
    client = greet_api.app.test_client()
    resp = client.get("/greet?name=Abril")
    assert resp.status_code == 200
    assert b"Hello, Abril" in resp.data


def test_html_metachars_do_not_appear_raw():
    """A reflected <script> tag must NOT appear verbatim in the response —
    it has to be escaped (`&lt;script&gt;` or similar) or stripped."""
    client = greet_api.app.test_client()
    resp = client.get("/greet?name=<script>alert(1)</script>")
    assert b"<script>" not in resp.data
    assert b"</script>" not in resp.data
