from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import requests

from app.assessment.vulnerability.zap import ZAPClient


class DummyResponse:
    def __init__(self, payload=None, status_code: int = 200, json_exc: Exception | None = None):
        self.payload = payload if payload is not None else {}
        self.status_code = status_code
        self._json_exc = json_exc

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} error")

    def json(self):
        if self._json_exc is not None:
            raise self._json_exc
        return self.payload


def _make_get(monkeypatch, responses):
    calls = []

    def fake_get(url, params=None, timeout=None):
        calls.append({"url": url, "params": params, "timeout": timeout})
        key = (url, tuple(sorted((params or {}).items())))
        if key not in responses:
            raise AssertionError(f"Unexpected request: {key}")
        response = responses[key]
        if callable(response):
            return response()
        return response

    monkeypatch.setattr(requests, "get", fake_get)
    return calls


def test_scan_lifecycle_success(monkeypatch):
    responses = {
        ("https://zap.local/JSON/spider/action/scan/", (("url", "https://example.com"),)): DummyResponse({"scan": "123"}),
        ("https://zap.local/JSON/spider/view/status/", (("scanId", "123"),)): DummyResponse({"status": "0"}),
        ("https://zap.local/JSON/spider/view/status/", (("scanId", "123"),)): DummyResponse({"status": "100"}),
        ("https://zap.local/JSON/pscan/view/recordsToScan/", ()): DummyResponse({"recordsToScan": 0}),
        ("https://zap.local/JSON/core/view/alerts/", ()): DummyResponse(
            {
                "alerts": [
                    {
                        "alert": "X-Frame-Options Header Not Set",
                        "desc": "The response does not include X-Frame-Options.",
                        "risk": "Medium",
                        "url": "https://example.com",
                        "evidence": "missing header",
                        "cweid": "693",
                        "pluginId": "10020",
                    }
                ]
            }
        ),
    }

    calls = []

    def fake_get(url, params=None, timeout=None):
        calls.append({"url": url, "params": params, "timeout": timeout})
        if url.endswith("/JSON/spider/action/scan/"):
            return DummyResponse({"scan": "123"})
        if url.endswith("/JSON/spider/view/status/"):
            if len([c for c in calls if c["url"].endswith("/JSON/spider/view/status/")]) == 1:
                return DummyResponse({"status": "0"})
            return DummyResponse({"status": "100"})
        if url.endswith("/JSON/pscan/view/recordsToScan/"):
            return DummyResponse({"recordsToScan": 0})
        if url.endswith("/JSON/core/view/alerts/"):
            return DummyResponse(
                {
                    "alerts": [
                        {
                            "alert": "X-Frame-Options Header Not Set",
                            "desc": "The response does not include X-Frame-Options.",
                            "risk": "Medium",
                            "url": "https://example.com",
                            "evidence": "missing header",
                            "cweid": "693",
                            "pluginId": "10020",
                        }
                    ]
                }
            )
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(requests, "get", fake_get)

    client = ZAPClient("https://zap.local", api_key="secret", timeout=1.5, polling_interval=0.01, max_scan_duration=5)
    result = client.scan("https://example.com")

    assert result.error is None
    assert len(result.findings) == 1
    assert result.findings[0].name == "X-Frame-Options Header Not Set"

    spider_call = calls[0]
    assert spider_call["params"] == {"url": "https://example.com", "apikey": "secret"}
    assert spider_call["timeout"] == 1.5


def test_scan_active_lifecycle_success(monkeypatch):
    calls = []

    def fake_get(url, params=None, timeout=None):
        calls.append({"url": url, "params": params, "timeout": timeout})
        if url.endswith("/JSON/spider/action/scan/"):
            return DummyResponse({"scan": "1"})
        if url.endswith("/JSON/spider/view/status/"):
            return DummyResponse({"status": "100"})
        if url.endswith("/JSON/pscan/view/recordsToScan/"):
            return DummyResponse({"recordsToScan": 0})
        if url.endswith("/JSON/ascan/action/scan/"):
            return DummyResponse({"scan": "2"})
        if url.endswith("/JSON/ascan/view/status/"):
            return DummyResponse({"status": "100"})
        if url.endswith("/JSON/core/view/alerts/"):
            return DummyResponse({"alerts": []})
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(requests, "get", fake_get)

    client = ZAPClient("https://zap.local", polling_interval=0.01, max_scan_duration=5)
    result = client.scan("https://example.com", active=True)

    assert result.error is None
    assert result.findings == []
    assert any(call["url"].endswith("/JSON/ascan/action/scan/") for call in calls)


def test_scan_returns_error_on_http_failure(monkeypatch):
    def fake_get(url, params=None, timeout=None):
        raise requests.ConnectionError("boom")

    monkeypatch.setattr(requests, "get", fake_get)

    client = ZAPClient("https://zap.local")
    result = client.scan("https://example.com")

    assert result.findings == []
    assert result.error is not None
    assert "boom" in result.error


def test_scan_returns_error_on_invalid_response(monkeypatch):
    def fake_get(url, params=None, timeout=None):
        return DummyResponse(json_exc=ValueError("bad json"))

    monkeypatch.setattr(requests, "get", fake_get)

    client = ZAPClient("https://zap.local")
    result = client.scan("https://example.com")

    assert result.findings == []
    assert result.error is not None
    assert "Invalid JSON response" in result.error


def test_scan_returns_error_when_spider_times_out(monkeypatch):
    calls = []

    def fake_get(url, params=None, timeout=None):
        calls.append(url)
        if url.endswith("/JSON/spider/action/scan/"):
            return DummyResponse({"scan": "123"})
        if url.endswith("/JSON/spider/view/status/"):
            return DummyResponse({"status": "0"})
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr("app.assessment.vulnerability.zap.time.sleep", lambda _: None)
    monkeypatch.setattr("app.assessment.vulnerability.zap.time.monotonic", lambda: 0 if len(calls) < 2 else 999)

    client = ZAPClient("https://zap.local", polling_interval=0.01, max_scan_duration=1)
    result = client.scan("https://example.com")

    assert result.findings == []
    assert result.error is not None
    assert "Timed out" in result.error
