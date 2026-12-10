from __future__ import annotations

from unittest.mock import MagicMock

from app.assessment.website.models import AssessmentStatus, Severity, WebsiteAssessmentResult
from easm_mcp.servers.website_security_server import SERVER_NAME, get_server_info, assess_website_security


def test_get_server_info():
    info = get_server_info()

    assert info["server_name"] == SERVER_NAME
    assert info["active_scanning"] is False
    assert info["owasp_zap_integration"] is False
    assert "passive website security assessment" in info["description"]


def test_assess_website_security_returns_json_compatible_result(monkeypatch):
    mock_result = WebsiteAssessmentResult(
        target_url="https://example.com",
        findings=[],
        summary={"pass": 0, "warn": 0, "fail": 0, "error": 0},
        completed_at=__import__("datetime").datetime(2026, 1, 1, tzinfo=__import__("datetime").timezone.utc),
        request_id=None,
    )

    assess_mock = MagicMock(return_value=mock_result)
    service_mock = MagicMock()
    service_mock.assess = assess_mock
    monkeypatch.setattr(
        "easm_mcp.servers.website_security_server.WebsiteSecurityAssessmentService",
        MagicMock(return_value=service_mock),
    )

    response = assess_website_security("https://example.com")

    assert response["ok"] is True
    assert response["result"]["target_url"] == "https://example.com"
    assert response["result"]["completed_at"] == "2026-01-01T00:00:00Z"
    assert response["result"]["summary"] == {"pass": 0, "warn": 0, "fail": 0, "error": 0}
    assess_mock.assert_called_once_with("https://example.com")


def test_assess_website_security_rejects_blank_url():
    response = assess_website_security("   ")

    assert response["ok"] is False
    assert response["error"]["type"] == "invalid_request"


def test_assess_website_security_handles_value_error(monkeypatch):
    service_mock = MagicMock()
    service_mock.assess.side_effect = ValueError("invalid url")
    monkeypatch.setattr(
        "easm_mcp.servers.website_security_server.WebsiteSecurityAssessmentService",
        MagicMock(return_value=service_mock),
    )

    response = assess_website_security("not-a-url")

    assert response["ok"] is False
    assert response["error"]["type"] == "invalid_url"
    assert "invalid url" in response["error"]["message"]


def test_assess_website_security_handles_unexpected_error(monkeypatch):
    service_mock = MagicMock()
    service_mock.assess.side_effect = RuntimeError("boom")
    monkeypatch.setattr(
        "easm_mcp.servers.website_security_server.WebsiteSecurityAssessmentService",
        MagicMock(return_value=service_mock),
    )

    response = assess_website_security("https://example.com")

    assert response["ok"] is False
    assert response["error"]["type"] == "assessment_error"
    assert response["error"]["message"] == "The website assessment failed unexpectedly."
    assert response["details"] == "boom"
