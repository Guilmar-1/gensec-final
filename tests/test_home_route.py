from app import create_app


def test_home_route_returns_html():
    app = create_app()
    client = app.test_client()

    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.content_type
    assert b"Start an Assessment" in response.data
    assert b"Website URL" in response.data


def test_dashboard_submission_and_history(monkeypatch):
    app = create_app()
    client = app.test_client()

    class DummyFinding:
        finding_name = "Test Finding"
        description = "Example finding"
        severity = type("S", (), {"value": "medium"})()
        remediation_recommendation = "Fix it"

    class DummyResult:
        target_url = "https://example.com"
        completed_at = "2026-01-01T00:00:00Z"
        summary = {"pass": 1, "warn": 1, "fail": 0, "error": 0}
        findings = [DummyFinding()]

        def model_dump(self):
            return {
                "target_url": self.target_url,
                "completed_at": self.completed_at,
                "summary": self.summary,
                "findings": [
                    {
                        "finding_name": "Test Finding",
                        "description": "Example finding",
                        "severity": {"value": "medium"},
                        "remediation_recommendation": "Fix it",
                    }
                ],
            }

    class DummyService:
        def __init__(self, **kwargs):
            pass

        def assess(self, target_url):
            return DummyResult()

    monkeypatch.setattr("app.routes.home.WebsiteSecurityAssessmentService", DummyService)

    response = client.post("/assessment", data={"target_url": "https://example.com", "assessment_type": "website"})
    assert response.status_code == 200
    assert b"https://example.com" in response.data
    assert b"Assessment History" in response.data
