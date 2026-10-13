from datetime import datetime

from pydantic import BaseModel


class RepositoryCreate(BaseModel):
    name: str
    url: str
    gitlab_project_id: int | None = None


class RepositoryResponse(BaseModel):
    id: str
    name: str
    url: str
    active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanRequest(BaseModel):
    repository_id: str
    repo_url: str
    commit_sha: str
    branch: str


class ScanRunResponse(BaseModel):
    id: str
    status: str
    commit_sha: str
    branch: str
    started_at: datetime
    finished_at: datetime | None = None
    error_message: str | None = None

    model_config = {"from_attributes": True}


class FindingResponse(BaseModel):
    id: str
    engine: str
    rule_id: str
    cwe_id: str | None = None
    cwe_name: str | None = None
    severity: str
    message: str
    file_path: str
    start_line: int
    end_line: int
    language: str | None = None
    state: str

    model_config = {"from_attributes": True}
