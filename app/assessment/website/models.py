from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import AnyUrl, BaseModel, Field


class AssessmentStatus(str, Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    ERROR = "error"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AssessmentEvidence(BaseModel):
    key: str
    value: str | list[str] | dict[str, str] | None = None


class AssessmentFinding(BaseModel):
    check_name: str
    finding_description: str
    severity: Severity
    evidence: list[AssessmentEvidence] = Field(default_factory=list)
    remediation_recommendation: str
    status: AssessmentStatus


class WebsiteAssessmentRequest(BaseModel):
    target_url: AnyUrl | str


class WebsiteAssessmentResult(BaseModel):
    target_url: str
    findings: list[AssessmentFinding] = Field(default_factory=list)
    summary: dict[str, int] = Field(default_factory=dict)
    completed_at: datetime
    request_id: str | None = None
