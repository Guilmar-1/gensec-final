from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse, urlunparse

import requests
from requests import Response
from requests.exceptions import RequestException

DEFAULT_TIMEOUT = (5, 10)
DEFAULT_USER_AGENT = "DefensiveSecurityIntelligence/1.0 (+passive-assessment)"
MAX_BODY_PREVIEW = 65536


@dataclass
class ResponseData:
    url: str
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    body_snippet: str = ""
    error: str | None = None
    response: Response | None = None


def normalize_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are allowed")
    if not parsed.netloc:
        raise ValueError("Target URL must include a host")
    normalized = parsed._replace(fragment="")
    return urlunparse(normalized)


def _safe_headers(user_agent: str) -> dict[str, str]:
    return {"User-Agent": user_agent}


def fetch(
    url: str,
    *,
    allow_redirects: bool = False,
    timeout: tuple[float, float] = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    max_response_size: int = MAX_BODY_PREVIEW,
    max_redirects: int = 3,
) -> ResponseData:
    normalized_url = normalize_url(url)
    try:
        session = requests.Session()
        session.max_redirects = max_redirects
        response = session.get(
            normalized_url,
            allow_redirects=allow_redirects,
            timeout=timeout,
            headers=_safe_headers(user_agent),
        )
        body = response.text[:max_response_size]
        return ResponseData(
            url=response.url,
            status_code=response.status_code,
            headers={k: v for k, v in response.headers.items()},
            cookies={k: v for k, v in response.cookies.items()},
            body_snippet=body,
            response=response,
        )
    except RequestException as exc:
        return ResponseData(url=normalized_url, error=str(exc))
