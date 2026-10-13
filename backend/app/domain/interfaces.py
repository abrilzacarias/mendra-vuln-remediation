from datetime import datetime
from typing import Any, Protocol


class IEvent(Protocol):
    id: str
    entity_type: str
    entity_id: str
    event_type: str
    payload: dict[str, Any]
    created_at: datetime


class IFinding(Protocol):
    id: str
    scan_run_id: str
    repository_id: str
    engine: str
    rule_id: str
    cwe_id: str | None
    severity: str
    message: str
    file_path: str
    start_line: int
    end_line: int
    state: str
    raw_output: dict[str, Any]
    created_at: datetime


class IFilteredFinding(Protocol):
    """A finding that has passed RF-GATE-01 and is ready for LLM remediation (Increment 3)."""

    finding: IFinding
    target_unit: str  # RF-SAST-02: minimal logical unit extracted from the AST
    rag_context: str
    few_shot_examples: str


class IPatch(Protocol):
    """RF-LLM-01: the JSON object the remediation engine returns."""

    can_fix: bool
    cwe: str
    explanation: str
    fixed_code: str
    change_summary: str
    confidence: float
    residual_risk: str


class IValidationResult(Protocol):
    """RF-VAL-01: result of compile + test-pass check."""

    compiles: bool
    tests_pass: bool
    error_message: str | None


class IRegressionResult(Protocol):
    """RF-GATE-02: result of rule re-run + diff scope check."""

    rule_cleared: bool
    diff_in_scope: bool
    out_of_scope_paths: list[str]


class IPersistence(Protocol):
    def save(self, entity: Any) -> None: ...
    def get(self, entity_type: type, id: str) -> Any: ...


class IParameters(Protocol):
    """Per-repository configuration parameters (RF-CFG-01)."""

    severity_threshold: str
    confidence_threshold: float
    output_language: str
    exclusion_paths: list[str]
    excluded_rules: list[str]
