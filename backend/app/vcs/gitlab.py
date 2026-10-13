import httpx
import structlog

from app.core.config import settings

log = structlog.get_logger()


class GitLabClient:
    """Minimal GitLab REST client (RF-PR-01 precursor): only what Increment 2 needs — MR comments."""

    def __init__(self, base_url: str | None = None, token: str | None = None, timeout: float = 15.0):
        self.base_url = (base_url or settings.gitlab_url).rstrip("/")
        self.token = token or settings.gitlab_token
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        return {"PRIVATE-TOKEN": self.token, "Content-Type": "application/json"}

    def post_mr_note(self, project_id: int | str, mr_iid: int, body: str) -> dict:
        url = f"{self.base_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"
        log.info("gitlab.post_mr_note", project_id=project_id, mr_iid=mr_iid)
        resp = httpx.post(url, headers=self._headers(), json={"body": body}, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def get_merge_request(self, project_id: int | str, mr_iid: int) -> dict:
        url = f"{self.base_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}"
        resp = httpx.get(url, headers=self._headers(), timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()
