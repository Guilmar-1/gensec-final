from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse

from app.assessment.website.client import fetch, normalize_url
from app.assessment.website.cookies import analyze_cookies
from app.assessment.website.directory_listing import analyze_directory_listing
from app.assessment.website.headers import analyze_headers
from app.assessment.website.models import (
    AssessmentFinding,
    AssessmentStatus,
    WebsiteAssessmentResult,
)
from app.assessment.website.sensitive_files import analyze_sensitive_files
from app.assessment.website.ssl_analysis import analyze_ssl
from app.assessment.website.technology import identify_technology


class WebsiteSecurityAssessmentService:
    def __init__(
        self,
        *,
        timeout_connect: float = 5.0,
        timeout_read: float = 10.0,
        max_redirects: int = 3,
        user_agent: str = "DefensiveSecurityIntelligence/1.0 (+passive-assessment)",
        max_response_size: int = 65536,
        expiry_warning_days: int = 30,
        sensitive_path_limit: int = 12,
    ):
        self.timeout = (timeout_connect, timeout_read)
        self.max_redirects = max_redirects
        self.user_agent = user_agent
        self.max_response_size = max_response_size
        self.expiry_warning_days = expiry_warning_days
        self.sensitive_path_limit = sensitive_path_limit

    def assess(self, target_url: str) -> WebsiteAssessmentResult:
        normalized = normalize_url(target_url)
        parsed = urlparse(normalized)
        is_https = parsed.scheme == "https"

        findings: list[AssessmentFinding] = []
        base_response = fetch(
            normalized,
            allow_redirects=False,
            timeout=self.timeout,
            user_agent=self.user_agent,
            max_response_size=self.max_response_size,
            max_redirects=self.max_redirects,
        )

        if base_response.error:
            findings.append(
                AssessmentFinding(
                    check_name="base_fetch",
                    finding_description="Failed to fetch the target URL.",
                    severity=AssessmentStatus.ERROR,  # type: ignore[arg-type]
                    evidence=[],
                    remediation_recommendation="Verify the target URL is reachable over HTTP or HTTPS.",
                    status=AssessmentStatus.ERROR,
                )
            )
            return self._build_result(normalized, findings)

        findings.extend(analyze_headers(base_response.headers, is_https))
        findings.extend(analyze_cookies(self._set_cookie_headers(base_response.headers), is_https))
        findings.extend(identify_technology(base_response.headers, base_response.body_snippet, base_response.cookies))
        findings.extend(analyze_directory_listing(parsed.path or "/", base_response.body_snippet, base_response.status_code))
        findings.extend(analyze_sensitive_files(normalized, limit=self.sensitive_path_limit))
        findings.extend(analyze_ssl(normalized, expiry_warning_days=self.expiry_warning_days))

        return self._build_result(normalized, findings)

    def _set_cookie_headers(self, headers: dict[str, str]) -> list[str]:
        raw = headers.get("Set-Cookie")
        if not raw:
            return []
        return [part.strip() for part in raw.split(",") if part.strip()]

    def _build_result(self, target_url: str, findings: list[AssessmentFinding]) -> WebsiteAssessmentResult:
        summary = {"pass": 0, "warn": 0, "fail": 0, "error": 0}
        for finding in findings:
            summary[finding.status.value] = summary.get(finding.status.value, 0) + 1
        return WebsiteAssessmentResult(
            target_url=target_url,
            findings=findings,
            summary=summary,
            completed_at=datetime.now(timezone.utc),
            request_id=None,
        )
