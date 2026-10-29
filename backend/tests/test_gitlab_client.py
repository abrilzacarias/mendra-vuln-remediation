"""Tests for the GitLab API client. Uses httpx mocking — no real network calls."""

from unittest.mock import MagicMock, patch

from app.vcs.gitlab import GitLabClient


@patch("app.vcs.gitlab.httpx.post")
def test_post_mr_note_sends_correct_payload(mock_post):
    mock_post.return_value = MagicMock(
        status_code=201,
        json=lambda: {"id": 1, "body": "hi"},
    )
    mock_post.return_value.raise_for_status = MagicMock()

    client = GitLabClient(base_url="https://gitlab.example.com", token="token-xyz")
    result = client.post_mr_note(project_id=42, mr_iid=7, body="hi")

    assert result == {"id": 1, "body": "hi"}
    mock_post.assert_called_once()
    call_kwargs = mock_post.call_args
    url = call_kwargs.args[0]
    assert url == "https://gitlab.example.com/api/v4/projects/42/merge_requests/7/notes"
    assert call_kwargs.kwargs["headers"]["PRIVATE-TOKEN"] == "token-xyz"
    assert call_kwargs.kwargs["json"] == {"body": "hi"}


@patch("app.vcs.gitlab.httpx.get")
def test_get_merge_request(mock_get):
    mock_get.return_value = MagicMock(
        status_code=200,
        json=lambda: {"iid": 7, "state": "opened"},
    )
    mock_get.return_value.raise_for_status = MagicMock()

    client = GitLabClient(base_url="https://gitlab.example.com/", token="t")
    result = client.get_merge_request(project_id=42, mr_iid=7)
    assert result["iid"] == 7
    # trailing slash should be stripped
    url = mock_get.call_args.args[0]
    assert url == "https://gitlab.example.com/api/v4/projects/42/merge_requests/7"


@patch("app.vcs.gitlab.httpx.put")
def test_merge_merge_request_uses_oauth_bearer_and_sha(mock_put):
    mock_put.return_value = MagicMock(status_code=200, json=lambda: {"state": "merged"})
    mock_put.return_value.raise_for_status = MagicMock()

    client = GitLabClient(base_url="https://gitlab.example.com", oauth_token="oauth-abc")
    client.merge_merge_request(project_id=42, mr_iid=7, sha="deadbeef")

    url = mock_put.call_args.args[0]
    assert url == "https://gitlab.example.com/api/v4/projects/42/merge_requests/7/merge"
    headers = mock_put.call_args.kwargs["headers"]
    assert headers["Authorization"] == "Bearer oauth-abc"
    assert "PRIVATE-TOKEN" not in headers
    assert mock_put.call_args.kwargs["json"] == {"sha": "deadbeef"}
