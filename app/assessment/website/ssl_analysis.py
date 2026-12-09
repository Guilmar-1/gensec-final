from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from urllib.parse import urlparse

from app.assessment.website.models import (
    AssessmentEvidence,
    AssessmentFinding,
    AssessmentStatus,
    Severity,
)


def analyze_ssl(target_url: str, expiry_warning_days: int = 30) -> list[AssessmentFinding]:
    parsed = urlparse(target_url)
    if parsed.scheme != "https":
        return []

    host = parsed.hostname
    port = parsed.port or 443
    if not host:
        return [
            AssessmentFinding(
                check_name="ssl_certificate",
                finding_description="Unable to analyze TLS certificate because the host is invalid.",
                severity=Severity.MEDIUM,
                evidence=[AssessmentEvidence(key="target_url", value=target_url)],
                remediation_recommendation="Provide a valid HTTPS URL with a hostname.",
                status=AssessmentStatus.ERROR,
            )
        ]

    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
    except Exception as exc:
        return [
            AssessmentFinding(
                check_name="ssl_certificate",
                finding_description="Failed to retrieve or validate the TLS certificate.",
                severity=Severity.MEDIUM,
                evidence=[AssessmentEvidence(key="error", value=str(exc))],
                remediation_recommendation="Ensure the target supports standard TLS handshake on port 443.",
                status=AssessmentStatus.ERROR,
            )
        ]

    if not cert:
        return [
            AssessmentFinding(
                check_name="ssl_certificate",
                finding_description="No certificate was presented by the server.",
                severity=Severity.MEDIUM,
                evidence=[AssessmentEvidence(key="host", value=host)],
                remediation_recommendation="Install a valid TLS certificate on the HTTPS service.",
                status=AssessmentStatus.FAIL,
            )
        ]

    findings: list[AssessmentFinding] = []
    not_after_raw = cert.get("notAfter")
    not_before_raw = cert.get("notBefore")
    issuer = dict(x[0] for x in cert.get("issuer", [])) if cert.get("issuer") else {}
    subject = dict(x[0] for x in cert.get("subject", [])) if cert.get("subject") else {}

    evidence = [
        AssessmentEvidence(key="issuer", value=issuer),
        AssessmentEvidence(key="subject", value=subject),
        AssessmentEvidence(key="not_before", value=not_before_raw),
        AssessmentEvidence(key="not_after", value=not_after_raw),
    ]

    if not_after_raw:
        expires_at = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        days_left = (expires_at - now).days
        if days_left < 0:
            findings.append(
                AssessmentFinding(
                    check_name="ssl_certificate_expiration",
                    finding_description="TLS certificate is expired.",
                    severity=Severity.HIGH,
                    evidence=evidence + [AssessmentEvidence(key="days_until_expiry", value=str(days_left))],
                    remediation_recommendation="Renew the TLS certificate immediately.",
                    status=AssessmentStatus.FAIL,
                )
            )
        elif days_left <= expiry_warning_days:
            findings.append(
                AssessmentFinding(
                    check_name="ssl_certificate_expiration",
                    finding_description="TLS certificate expires soon.",
                    severity=Severity.MEDIUM,
                    evidence=evidence + [AssessmentEvidence(key="days_until_expiry", value=str(days_left))],
                    remediation_recommendation="Plan certificate renewal before expiration.",
                    status=AssessmentStatus.WARN,
                )
            )

    if not findings:
        findings.append(
            AssessmentFinding(
                check_name="ssl_certificate",
                finding_description="TLS certificate retrieved successfully.",
                severity=Severity.INFO,
                evidence=evidence,
                remediation_recommendation="Maintain certificate monitoring and renewal processes.",
                status=AssessmentStatus.PASS,
            )
        )

    return findings
