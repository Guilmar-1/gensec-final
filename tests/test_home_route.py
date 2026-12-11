from __future__ import annotations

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


def test_vulnerability_history_entry_links_to_saved_report(monkeypatch):
    app = create_app()
    client = app.test_client()

    class DummyFinding:
        finding_name = "Example Vulnerability"
        description = "Example description"
        severity = type("S", (), {"value": "high"})()
        remediation_recommendation = "Apply a fix"

    class DummyResult:
        target_url = "https://example.com"
        completed_at = "2026-01-01T00:00:00Z"
        summary = {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}
        findings = [DummyFinding()]

        def model_dump(self):
            return {
                "target_url": self.target_url,
                "completed_at": self.completed_at,
                "summary": self.summary,
                "findings": [
                    {
                        "finding_name": "Example Vulnerability",
                        "description": "Example description",
                        "severity": {"value": "high"},
                        "remediation_recommendation": "Apply a fix",
                    }
                ],
            }

    class DummyService:
        def __init__(self, **kwargs):
            pass

        def assess(self, request):
            return DummyResult()

    monkeypatch.setattr("app.routes.home.VulnerabilityAssessmentService", DummyService)

    response = client.post("/assessment", data={"target_url": "https://example.com", "assessment_type": "vulnerability"})
    assert response.status_code == 200
    assert b"View report" in response.data

    with app.app_context():
        from app.db.connection import get_db

        db = get_db()
        row = db.execute(
            "SELECT id, assessment_type, target_url, report_json FROM assessments ORDER BY id DESC LIMIT 1"
        ).fetchone()

    assert row["assessment_type"] == "vulnerability"
    assert row["target_url"] == "https://example.com"
    assert b'href="/assessment/' + str(row["id"]).encode() + b'"' in response.data

    report_response = client.get(f"/assessment/{row['id']}")
    assert report_response.status_code == 200
    assert b"Assessment Report" in report_response.data
    assert b"Example Vulnerability" in report_response.data
    assert b"Apply a fix" in report_response.data


def test_ai_assessment_submission_saves_and_displays_report(monkeypatch):
    app = create_app()
    client = app.test_client()

    monkeypatch.setattr("app.routes.home._run_ai_assessment", lambda target_url: f"AI report text for {target_url}")

    response = client.post("/assessment", data={"target_url": "https://example.com", "assessment_type": "ai"})
    assert response.status_code == 200
    assert b"AI report text for https://example.com" in response.data
    assert b"Assessment History" in response.data

    with app.app_context():
        from app.db.connection import get_db

        db = get_db()
        row = db.execute(
            "SELECT assessment_type, target_url, report_json FROM assessments ORDER BY id DESC LIMIT 1"
        ).fetchone()

    assert row["assessment_type"] == "ai"
    assert row["target_url"] == "https://example.com"
    assert "AI report text for https://example.com" in row["report_json"]


def test_ai_assessment_error_handled_gracefully(monkeypatch):
    app = create_app()
    client = app.test_client()

    def fail_ai(_target_url):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.routes.home._run_ai_assessment", fail_ai)

    response = client.post("/assessment", data={"target_url": "https://example.com", "assessment_type": "ai"})
    assert response.status_code == 500
    assert b"AI assessment failed" in response.data


def test_vulnerability_saved_report_status_matches_scan_status(monkeypatch):
    app = create_app()
    client = app.test_client()

    class DummyNucleiResult:
        error = None
        findings = []
        started_at = None
        duration_seconds = 1.0
        templates_loaded = 1
        stderr = ""
        exit_code = 0

    class DummyAssessmentResult:
        target_url = "https://example.com"
        completed_at = "2026-01-01T00:00:00Z"
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        findings = []
        scan_status = "Completed"

        def model_dump(self):
            return {
                "target_url": self.target_url,
                "completed_at": self.completed_at,
                "summary": self.summary,
                "findings": [],
                "scan_status": self.scan_status,
            }

    class DummyService:
        def __init__(self, **kwargs):
            pass

        def assess(self, request):
            return DummyAssessmentResult()

    monkeypatch.setattr("app.routes.home.VulnerabilityAssessmentService", DummyService)

    response = client.post("/assessment", data={"target_url": "https://example.com", "assessment_type": "vulnerability"})
    assert response.status_code == 200

    with app.app_context():
        from app.db.connection import get_db

        db = get_db()
        row = db.execute(
            "SELECT id FROM assessments ORDER BY id DESC LIMIT 1"
        ).fetchone()

    report_response = client.get(f"/assessment/{row['id']}")
    assert report_response.status_code == 200
    assert b"Status:</strong> completed" in report_response.data.lower() or b"Status: completed" in report_response.data
