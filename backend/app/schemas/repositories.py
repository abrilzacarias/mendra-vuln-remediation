"""Response + request shapes for the multi-repository management endpoints
introduced in RF-LOG-01 Phase C."""

from datetime import datetime

from pydantic import BaseModel


class GitLabAccessibleRepo(BaseModel):
    """A repository the authenticated user can see on their GitLab instance.
    Returned by GET /api/v1/gitlab/accessible-repos — we pass most GitLab
    fields through so the UI can filter by access level, visibility, etc."""
    gitlab_project_id: int
    name: str                       # path_with_namespace, e.g. "lumen-health/patient-api"
    description: str | None = None
    default_branch: str | None = None
    web_url: str
    http_url_to_repo: str
    visibility: str                 # public | internal | private
    last_activity_at: datetime | None = None
    already_connected: bool = False


class ConnectRepoRequest(BaseModel):
    gitlab_project_id: int


class ConnectedRepository(BaseModel):
    id: str                         # Mendra Repository.id (UUID)
    name: str
    url: str
    gitlab_project_id: int | None = None
    provider: str
    active: bool
    created_at: datetime
    added_by_username: str | None = None


class ConnectedRepositoriesResponse(BaseModel):
    items: list[ConnectedRepository]
