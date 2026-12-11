from __future__ import annotations

import ast
from datetime import datetime

from flask import Blueprint, render_template, request

from agent.easm_website_security_agent import run_agent
from app.assessment.website.models import WebsiteAssessmentRequest
from app.assessment.website.service import WebsiteSecurityAssessmentService
from app.assessment.vulnerability.models import VulnerabilityAssessmentRequest
from app.assessment.vulnerability.service import VulnerabilityAssessmentService
from app.config import Settings
from app.db.connection import get_db

home_bp = Blueprint("home", __name__)


@home_bp.get("/")
def home():
    """Render the main dashboard."""
    history = _load_assessment_history()
    return render_template("dashboard.html", history=history)


@home_bp.post("/assessment")
def start_assessment():
    """Start the website assessment from the dashboard form."""
    target_url = (request.form.get("target_url") or "").strip()
    assessment_type = (request.form.get("assessment_type") or "website").strip().lower()

    if not target_url:
        history = _load_assessment_history()
        return (
            render_template(
                "dashboard.html",
                history=history,
                error_message="Please enter a website URL to assess.",
            ),
            400,
        )

    settings = Settings()
    if assessment_type == "vulnerability":
        service = VulnerabilityAssessmentService(
            zap_api_base_url=settings.zap_api_base_url,
            zap_api_key=settings.zap_api_key,
            nuclei_templates=settings.nuclei_templates,
            nuclei_timeout=settings.nuclei_timeout,
            nvd_api_key=settings.nvd_api_key,
            allow_active_scan=settings.allow_active_scan,
            allow_local_targets=settings.allow_local_targets,
        )
        result = service.assess(VulnerabilityAssessmentRequest(target_url=target_url))
        report_data = result.model_dump()
        summary = result.summary
    elif assessment_type == "ai":
        try:
            report_text = _run_ai_assessment(target_url)
            result = None
            report_data = {
                "target_url": target_url,
                "report": report_text,
                "assessment_type": "ai",
            }
            summary = {"pass": 0, "warn": 0, "fail": 0, "error": 0}
        except Exception:
            history = _load_assessment_history()
            return (
                render_template(
                    "dashboard.html",
                    history=history,
                    error_message=(
                        "AI assessment failed. Please try again later or use a standard "
                        "website assessment."
                    ),
                ),
                500,
            )
    else:
        service = WebsiteSecurityAssessmentService(
            timeout_connect=settings.website_request_timeout_connect,
            timeout_read=settings.website_request_timeout_read,
            max_redirects=settings.website_max_redirects,
            user_agent=settings.website_user_agent,
            max_response_size=settings.website_max_response_size,
            expiry_warning_days=settings.website_expiry_warning_days,
            sensitive_path_limit=settings.website_sensitive_path_limit,
        )
        result = service.assess(target_url)
        report_data = result.model_dump()
        summary = result.summary

    _store_assessment_history(
        assessment_type=assessment_type,
        target_url=target_url,
        status="completed",
        summary=summary,
        report_data=report_data,
    )

    history = _load_assessment_history()
    return render_template(
        "dashboard.html",
        result=result,
        ai_report=report_data["report"] if assessment_type == "ai" else None,
        history=history,
        completed=True,
    )


@home_bp.get("/assessment/<int:assessment_id>")
def view_assessment(assessment_id: int):
    row = _get_assessment_row(assessment_id)
    if row is None:
        return render_template("assessment_report.html", report=None, error_message="Report not found."), 404

    display_report = _prepare_display_report(row)
    return render_template("assessment_report.html", report=display_report)


def _run_ai_assessment(target_url: str) -> str:
    import asyncio

    return asyncio.run(run_agent(target_url))


def _load_assessment_history() -> list[dict]:
    db = get_db()
    rows = db.execute(
        """
        SELECT id, assessment_type, target_url, status, summary, created_at, report_json
        FROM assessments
        ORDER BY id DESC
        LIMIT 25
        """
    ).fetchall()

    history: list[dict] = []
    for row in rows:
        history.append(
            {
                "id": row["id"],
                "assessment_type": row["assessment_type"],
                "target_url": row["target_url"],
                "status": row["status"],
                "summary": _safe_parse_literal(row["summary"]),
                "created_at": row["created_at"],
            }
        )
    return history


def _get_assessment_row(assessment_id: int):
    db = get_db()
    row = db.execute(
        """
        SELECT id, assessment_type, target_url, status, summary, created_at, report_json
        FROM assessments
        WHERE id = ?
        """,
        (assessment_id,),
    ).fetchone()
    if row is None:
        return None
    return {
        "id": row["id"],
        "assessment_type": row["assessment_type"],
        "target_url": row["target_url"],
        "status": row["status"],
        "summary": _safe_parse_literal(row["summary"]),
        "created_at": row["created_at"],
        "report_json": _safe_parse_literal(row["report_json"]),
    }


def _prepare_display_report(row: dict) -> dict:
    report_json = row.get("report_json")

    if row.get("assessment_type") == "ai":
        report_text = ""
        if isinstance(report_json, dict):
            report_text = str(report_json.get("report", ""))
        elif isinstance(report_json, str):
            report_text = report_json
        return {**row, "report_text": report_text}

    return row


def _safe_parse_literal(value):
    if value is None:
        return None
    if isinstance(value, (dict, list, int, float, bool)):
        return value
    if not isinstance(value, str):
        return value

    try:
        return ast.literal_eval(value)
    except (ValueError, SyntaxError):
        return value


def _store_assessment_history(
    *,
    assessment_type: str,
    target_url: str,
    status: str,
    summary: dict[str, int],
    report_data: dict,
) -> None:
    db = get_db()
    db.execute(
        """
        INSERT INTO assessments (assessment_type, target_url, status, summary, report_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            assessment_type,
            target_url,
            status,
            str(summary),
            str(report_data),
            datetime.utcnow().isoformat(),
        ),
    )
    db.commit()
