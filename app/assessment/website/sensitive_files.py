from __future__ import annotations

from app.assessment.website.client import fetch
from app.assessment.website.models import (
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentStatus,
    Severity,
)

SAFE_SENSITIVE_PATHS = [
    "/.env",
    "/config.php",
    "/config.json",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/database.sql",
    "/robots.txt",
    "/.git/HEAD",
    "/.svn/entries",
    "/web.config",
    "/phpinfo.php",
]


def analyze_sensitive_files(base_url: str, *, limit: int = 12) -> list[AssessmentFinding]:
    findings: list[AssessmentFinding] = []
    for path in SAFE_SENSITIVE_PATHS[:limit]:
        full_url = base_url.rstrip("/") + path
        response = fetch(full_url, allow_redirects=False)
        if response.error or response.status_code != 200:
            continue
        body = (response.body_snippet or "").strip()
        if len(body) < 16:
            continue
        lowered = body.lower()
        indicators = [
            "password",
            "secret",
            "phpinfo()",
            "[database]",
            "autoindex of",
            "root:",
            "private key",
            "env",
            "xml version",
            "user-agent",
        ]
        if not any(marker in lowered for marker in indicators):
            if path not in {"/robots.txt", "/.git/HEAD"}:
                continue

        findings.append(
            AssessmentFinding(
                check_name="sensitive_file_exposure",
                finding_description="Potentially sensitive file or content is accessible.",
                severity=Severity.HIGH,
                evidence=[
                    AssessmentEvidence(key="path", value=path),
                    AssessmentEvidence(key="status_code", value=str(response.status_code)),
                    AssessmentEvidence(key="body_snippet", value=body[:200]),
                ],
                remediation_recommendation="Remove sensitive files from the web root and restrict access to them.",
                status=AssessmentStatus.FAIL,
            )
        )
    return findings
