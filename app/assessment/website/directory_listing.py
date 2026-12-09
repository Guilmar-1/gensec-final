from __future__ import annotations

from app.assessment.website.models import (
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentStatus,
    Severity,
)


def analyze_directory_listing(path: str, body: str, status_code: int | None) -> list[AssessmentFinding]:
    if status_code != 200:
        return []

    lowered = body.lower()
    patterns = [
        "index of /",
        "parent directory",
        "directory listing for",
        "autoindex of",
    ]
    if not any(pattern in lowered for pattern in patterns):
        return []

    return [
        AssessmentFinding(
            check_name="directory_listing",
            finding_description="Directory listing appears to be enabled.",
            severity=Severity.MEDIUM,
            evidence=[
                AssessmentEvidence(key="path", value=path),
                AssessmentEvidence(key="body_snippet", value=body[:200]),
            ],
            remediation_recommendation="Disable directory indexing on web server directories.",
            status=AssessmentStatus.WARN,
        )
    ]
