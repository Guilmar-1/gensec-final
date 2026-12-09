from __future__ import annotations

from app.assessment.website.models import (
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentStatus,
    Severity,
)


def identify_technology(headers: dict[str, str], body: str, cookies: dict[str, str]) -> list[AssessmentFinding]:
    findings: list[AssessmentFinding] = []

    server = headers.get("Server")
    if server:
        findings.append(
            AssessmentFinding(
                check_name="server_banner",
                finding_description="Server header is disclosed.",
                severity=Severity.LOW,
                evidence=[AssessmentEvidence(key="server", value=server)],
                remediation_recommendation="Minimize or suppress server banner disclosure where practical.",
                status=AssessmentStatus.WARN,
            )
        )

    hints: list[str] = []
    body_lower = body.lower()
    if "wordpress" in body_lower or "wp-content" in body_lower:
        hints.append("WordPress")
    if "drupal" in body_lower:
        hints.append("Drupal")
    if "django" in body_lower:
        hints.append("Django")
    if "laravel" in body_lower:
        hints.append("Laravel")
    if "react" in body_lower:
        hints.append("React")
    if "vue" in body_lower:
        hints.append("Vue")
    if any(name.lower().startswith("wordpress") for name in cookies.keys()):
        hints.append("WordPress cookies")

    if hints:
        findings.append(
            AssessmentFinding(
                check_name="technology_hints",
                finding_description="Passive technology hints were detected from the response.",
                severity=Severity.INFO,
                evidence=[AssessmentEvidence(key="hints", value=hints)],
                remediation_recommendation="Treat technology disclosure as informational and review exposed metadata if needed.",
                status=AssessmentStatus.PASS,
            )
        )

    return findings
