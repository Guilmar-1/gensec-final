from app.assessment.website import sensitive_files


def test_sensitive_files_uses_fixed_allowlist(monkeypatch):
    calls = []

    class DummyResponse:
        def __init__(self, url):
            self.error = None
            self.status_code = 200
            self.body_snippet = "phpinfo()"
            self.url = url
            self.headers = {}
            self.cookies = {}

    def fake_fetch(url, allow_redirects=False):
        calls.append(url)
        return DummyResponse(url)

    monkeypatch.setattr(sensitive_files, "fetch", fake_fetch)
    findings = sensitive_files.analyze_sensitive_files("https://example.com", limit=2)
    assert len(calls) == 2
    assert findings
