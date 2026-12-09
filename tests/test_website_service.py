from app.assessment.website.service import WebsiteSecurityAssessmentService


def test_service_orchestration(monkeypatch):
    service = WebsiteSecurityAssessmentService()

    class DummyResponse:
        error = None
        status_code = 200
        headers = {}
        cookies = {}
        body_snippet = "<html><title>Home</title></html>"

    monkeypatch.setattr("app.assessment.website.service.fetch", lambda *a, **k: DummyResponse())
    monkeypatch.setattr("app.assessment.website.service.analyze_sensitive_files", lambda *a, **k: [])
    monkeypatch.setattr("app.assessment.website.service.analyze_ssl", lambda *a, **k: [])

    result = service.assess("https://example.com")
    assert result.target_url == "https://example.com"
    assert "warn" in result.summary or "pass" in result.summary
