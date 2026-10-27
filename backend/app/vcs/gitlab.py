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

    def create_commit_on_new_branch(
        self,
        project_id: int | str,
        branch: str,
        start_branch: str,
        commit_message: str,
        file_path: str,
        file_content: str,
    ) -> dict:
        """RF-PR-01: create a branch from start_branch and commit a single file update.
        GitLab's Commits API does branch creation + file write + commit atomically."""
        url = f"{self.base_url}/api/v4/projects/{project_id}/repository/commits"
        payload = {
            "branch": branch,
            "start_branch": start_branch,
            "commit_message": commit_message,
            "actions": [
                {"action": "update", "file_path": file_path, "content": file_content}
            ],
        }
        log.info("gitlab.create_commit", project_id=project_id, branch=branch)
        resp = httpx.post(url, headers=self._headers(), json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def open_merge_request(
        self,
        project_id: int | str,
        source_branch: str,
        target_branch: str,
        title: str,
        description: str,
        labels: list[str] | None = None,
    ) -> dict:
        """RF-PR-01: open an MR with an explicit description payload."""
        url = f"{self.base_url}/api/v4/projects/{project_id}/merge_requests"
        payload = {
            "source_branch": source_branch,
            "target_branch": target_branch,
            "title": title,
            "description": description,
        }
        if labels:
            # GitLab creates a missing label on the fly from this comma-separated list.
            payload["labels"] = ",".join(labels)
        log.info("gitlab.open_mr", project_id=project_id, source=source_branch)
        resp = httpx.post(url, headers=self._headers(), json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()
