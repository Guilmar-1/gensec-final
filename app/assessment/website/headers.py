from __future__ import annotations

from app.assessment.website.models import (
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentStatus,
    Severity,
)


def analyze_headers(headers: dict[str, str], is_https: bool) -> list[AssessmentFinding]:
    findings: list[AssessmentFinding] = []

    csp = headers.get("Content-Security-Policy")
    if not csp:
        findings.append(
            AssessmentFinding(
                check_name="security_header_csp",
                finding_description="Content-Security-Policy header is missing.",
                severity=Severity.MEDIUM,
                evidence=[AssessmentEvidence(key="header", value="Content-Security-Policy")],
                remediation_recommendation="Add a restrictive Content-Security-Policy header.",
                status=AssessmentStatus.WARN,
            )
        )
    else:
        lower_csp = csp.lower()
        if "unsafe-inline" in lower_csp or "unsafe-eval" in lower_csp:
            findings.append(
                AssessmentFinding(
                    check_name="security_header_csp",
                    finding_description="Content-Security-Policy contains weak directives.",
                    severity=Severity.MEDIUM,
                    evidence=[AssessmentEvidence(key="content-security-policy", value=csp)],
                    remediation_recommendation="Remove unsafe-inline and unsafe-eval unless strictly required.",
                    status=AssessmentStatus.WARN,
                )
            )

    hsts = headers.get("Strict-Transport-Security")
    if is_https:
        if not hsts:
            findings.append(
                AssessmentFinding(
                    check_name="security_header_hsts",
                    finding_description="Strict-Transport-Security header is missing on HTTPS.",
                    severity=Severity.MEDIUM,
                    evidence=[AssessmentEvidence(key="header", value="Strict-Transport-Security")],
                    remediation_recommendation="Enable HSTS with an appropriate max-age.",
                    status=AssessmentStatus.WARN,
                )
            )
        else:
            lower_hsts = hsts.lower()
            max_age_ok = False
            if "max-age=" in lower_hsts:
                try:
                    max_age_value = lower_hsts.split("max-age=", 1)[1].split(";", 1)[0]
                    max_age_ok = int(max_age_value.strip()) >= 15552000
                except (ValueError, IndexError):
                    max_age_ok = False
            if not max_age_ok:
                findings.append(
                    AssessmentFinding(
                        check_name="security_header_hsts",
                        finding_description="Strict-Transport-Security max-age appears too low or invalid.",
                        severity=Severity.MEDIUM,
                        evidence=[AssessmentEvidence(key="strict-transport-security", value=hsts)],
                        remediation_recommendation="Use a sufficiently large max-age, commonly 15552000 or higher.",
                        status=AssessmentStatus.WARN,
                    )
                )

    xfo = headers.get("X-Frame-Options")
    if not xfo:
        findings.append(
            AssessmentFinding(
                check_name="security_header_x_frame_options",
                finding_description="X-Frame-Options header is missing.",
                severity=Severity.LOW,
                evidence=[AssessmentEvidence(key="header", value="X-Frame-Options")],
                remediation_recommendation="Set X-Frame-Options to DENY or SAMEORIGIN.",
                status=AssessmentStatus.WARN,
            )
        )
    elif xfo.upper() not in {"DENY", "SAMEORIGIN"}:
        findings.append(
            AssessmentFinding(
                check_name="security_header_x_frame_options",
                finding_description="X-Frame-Options value is not a preferred restrictive value.",
                severity=Severity.LOW,
                evidence=[AssessmentEvidence(key="x-frame-options", value=xfo)],
                remediation_recommendation="Prefer DENY or SAMEORIGIN.",
                status=AssessmentStatus.WARN,
            )
        )

    xcto = headers.get("X-Content-Type-Options")
    if not xcto or xcto.lower() != "nosniff":
        findings.append(
            AssessmentFinding(
                check_name="security_header_x_content_type_options",
                finding_description="X-Content-Type-Options is missing or not set to nosniff.",
                severity=Severity.LOW,
                evidence=[AssessmentEvidence(key="x-content-type-options", value=xcto or "missing")],
                remediation_recommendation="Set X-Content-Type-Options to nosniff.",
                status=AssessmentStatus.WARN,
            )
        )

    return findings
