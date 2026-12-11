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


def test_dashboard_vulnerability_assessment_uses_local_target_setting(monkeypatch):
    app = create_app()
    client = app.test_client()

    class DummyRequest:
        target_url = "http://127.0.0.1:3000"
        authorize_active_scan = False

    class DummyResult:
        target_url = "http://127.0.0.1:3000"
        findings = []
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        scan_status = "Completed"
        error_message = None
        duration_seconds = 0.1
        templates_loaded = 1

        def model_dump(self):
            return {
                "target_url": self.target_url,
                "findings": [],
                "summary": self.summary,
                "scan_status": self.scan_status,
                "error_message": self.error_message,
                "duration_seconds": self.duration_seconds,
                "templates_loaded": self.templates_loaded,
            }

    class DummyService:
        def __init__(self, **kwargs):
            assert kwargs["allow_local_targets"] is True

        def assess(self, request):
            assert str(request.target_url) == "http://127.0.0.1:3000"
            return DummyResult()

    class DummySettings:
        allow_local_targets = True
        zap_api_base_url = "http://zap.local"
        zap_api_key = ""
        nuclei_templates = ["template.yaml"]
        nuclei_timeout = 30.0
        nvd_api_key = ""
        allow_active_scan = False
        website_request_timeout_connect = 5.0
        website_request_timeout_read = 10.0
        website_max_redirects = 3
        website_user_agent = "DefensiveSecurityIntelligence/1.0 (+passive-assessment)"
        website_max_response_size = 65536
        website_expiry_warning_days = 30
        website_sensitive_path_limit = 12

    class DummyDBResult:
        def fetchall(self):
            return []

        def fetchone(self):
            return None

    class DummyDB:
        def execute(self, *args, **kwargs):
            return DummyDBResult()

        def commit(self):
            return None

    monkeypatch.setattr("app.routes.home.Settings", DummySettings)
    monkeypatch.setattr("app.routes.home.VulnerabilityAssessmentService", DummyService)
    monkeypatch.setattr("app.routes.home.get_db", lambda: DummyDB())

    response = client.post(
        "/assessment",
        data={"target_url": "http://127.0.0.1:3000", "assessment_type": "vulnerability"},
    )
    assert response.status_code == 200
