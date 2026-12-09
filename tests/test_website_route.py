from app import create_app


def test_website_assessment_route_validation():
    app = create_app()
    client = app.test_client()

    response = client.post("/assessment/website", json={"target_url": "ftp://example.com"})
    assert response.status_code == 400


def test_website_assessment_route_success(monkeypatch):
    app = create_app()
    client = app.test_client()

    class DummyResult:
        def __init__(self):
            self._data = {
                "target_url": "https://example.com",
                "findings": [],
                "summary": {"pass": 1, "warn": 0, "fail": 0, "error": 0},
                "completed_at": "2026-01-01T00:00:00Z",
                "request_id": None,
            }

        def model_dump(self):
            return self._data

    class DummyService:
        def __init__(self, **kwargs):
            pass

        def assess(self, target_url):
            return DummyResult()

    monkeypatch.setattr("app.routes.website_assessment.WebsiteSecurityAssessmentService", DummyService)

    response = client.post("/assessment/website", json={"target_url": "https://example.com"})
    assert response.status_code == 200
    data = response.get_json()
    assert data["target_url"] == "https://example.com"
