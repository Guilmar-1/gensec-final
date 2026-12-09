from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.assessment.website import WebsiteAssessmentRequest, WebsiteSecurityAssessmentService
from app.config import Settings

website_assessment_bp = Blueprint("website_assessment", __name__)


@website_assessment_bp.post("/assessment/website")
def assess_website():
    payload = request.get_json(silent=True) or {}
    try:
        req = WebsiteAssessmentRequest.model_validate(payload)
    except Exception:
        return jsonify({"error": "Invalid request body"}), 400

    settings = Settings()
    service = WebsiteSecurityAssessmentService(
        timeout_connect=settings.website_request_timeout_connect,
        timeout_read=settings.website_request_timeout_read,
        max_redirects=settings.website_max_redirects,
        user_agent=settings.website_user_agent,
        max_response_size=settings.website_max_response_size,
        expiry_warning_days=settings.website_expiry_warning_days,
        sensitive_path_limit=settings.website_sensitive_path_limit,
    )
    try:
        result = service.assess(str(req.target_url))
    except ValueError:
        return jsonify({"error": "Invalid target_url"}), 400

    return jsonify(result.model_dump()), 200
