from __future__ import annotations

from http.cookies import SimpleCookie

from app.assessment.website.models import (
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentStatus,
    Severity,
)


def analyze_cookies(set_cookie_headers: list[str], is_https: bool) -> list[AssessmentFinding]:
    findings: list[AssessmentFinding] = []

    for header in set_cookie_headers:
        cookie = SimpleCookie()
        cookie.load(header)
        for name, morsel in cookie.items():
            attrs = {k.lower(): v for k, v in morsel.items()}
            evidence = [AssessmentEvidence(key="cookie_name", value=name)]
            if is_https and not attrs.get("secure"):
                findings.append(
                    AssessmentFinding(
                        check_name="cookie_secure_attribute",
                        finding_description="Cookie is missing the Secure attribute on HTTPS.",
                        severity=Severity.MEDIUM,
                        evidence=evidence,
                        remediation_recommendation="Set the Secure attribute for cookies served over HTTPS.",
                        status=AssessmentStatus.WARN,
                    )
                )
            if not attrs.get("httponly"):
                findings.append(
                    AssessmentFinding(
                        check_name="cookie_httponly_attribute",
                        finding_description="Cookie is missing the HttpOnly attribute.",
                        severity=Severity.MEDIUM,
                        evidence=evidence,
                        remediation_recommendation="Set the HttpOnly attribute for cookies that do not need JavaScript access.",
                        status=AssessmentStatus.WARN,
                    )
                )
            samesite = (attrs.get("samesite") or "").lower()
            if not samesite or (samesite == "none" and is_https and not attrs.get("secure")):
                findings.append(
                    AssessmentFinding(
                        check_name="cookie_samesite_attribute",
                        finding_description="Cookie SameSite attribute is missing or weak.",
                        severity=Severity.LOW,
                        evidence=evidence,
                        remediation_recommendation="Set SameSite=Lax or SameSite=Strict where possible.",
                        status=AssessmentStatus.WARN,
                    )
                )

    return findings
