from __future__ import annotations

from typing import Any

from fastmcp import FastMCP

from app.assessment.website.service import WebsiteSecurityAssessmentService

SERVER_NAME = "EASM Website Security Server"

mcp = FastMCP(SERVER_NAME)


def _serialize_error(message: str, *, error_type: str = "error") -> dict[str, Any]:
    return {
        "ok": False,
        "error": {
            "type": error_type,
            "message": message,
        },
    }


@mcp.tool(name="assess_website_security")
def assess_website_security(target_url: str) -> dict[str, Any]:
    """
    Perform a passive website security assessment for the supplied URL.

    This tool only uses the existing passive website assessment service and does
    not perform active scanning, exploitation, or OWASP ZAP integration.
    """
    if not isinstance(target_url, str) or not target_url.strip():
        return _serialize_error("target_url must be a non-empty string.", error_type="invalid_request")

    try:
        result = WebsiteSecurityAssessmentService().assess(target_url.strip())
        return {
            "ok": True,
            "result": result.model_dump(mode="json"),
        }
    except ValueError as exc:
        return _serialize_error(str(exc), error_type="invalid_url")
    except Exception as exc:
        return _serialize_error(
            "The website assessment failed unexpectedly.",
            error_type="assessment_error",
        ) | {
            "details": str(exc),
        }


@mcp.tool(name="get_server_info")
def get_server_info() -> dict[str, Any]:
    return {
        "server_name": SERVER_NAME,
        "description": (
            "This server provides passive website security assessment capabilities for defensive EASM. "
            "It assesses headers, cookies, technology hints, directory listing exposure, sensitive files, "
            "and SSL posture using the existing website assessment service."
        ),
        "capabilities": [
            "passive website security assessment",
            "security header analysis",
            "cookie attribute analysis",
            "technology identification",
            "directory listing detection",
            "sensitive file exposure checks",
            "SSL analysis",
        ],
        "active_scanning": False,
        "owasp_zap_integration": False,
    }


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
