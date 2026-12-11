from app.config import Settings


def test_settings_defaults(monkeypatch):
    monkeypatch.delenv("APP_NAME", raising=False)
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.delenv("DATABASE_PATH", raising=False)
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    monkeypatch.delenv("FLASK_DEBUG", raising=False)
    monkeypatch.delenv("WEBSITE_REQUEST_TIMEOUT_CONNECT", raising=False)
    monkeypatch.delenv("WEBSITE_REQUEST_TIMEOUT_READ", raising=False)
    monkeypatch.delenv("WEBSITE_MAX_REDIRECTS", raising=False)
    monkeypatch.delenv("WEBSITE_EXPIRY_WARNING_DAYS", raising=False)
    monkeypatch.delenv("WEBSITE_USER_AGENT", raising=False)
    monkeypatch.delenv("WEBSITE_MAX_RESPONSE_SIZE", raising=False)
    monkeypatch.delenv("WEBSITE_SENSITIVE_PATH_LIMIT", raising=False)
    monkeypatch.delenv("ZAP_API_BASE_URL", raising=False)
    monkeypatch.delenv("ZAP_API_KEY", raising=False)
    monkeypatch.delenv("NUCLEI_TEMPLATES", raising=False)
    monkeypatch.delenv("NUCLEI_TIMEOUT", raising=False)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delenv("ALLOW_ACTIVE_SCAN", raising=False)
    monkeypatch.delenv("ALLOW_LOCAL_TARGETS", raising=False)

    settings = Settings(_env_file=None)
    assert settings.app_name == "defensive-security-intelligence"
    assert settings.database_path == "instance/app.db"
    assert settings.zap_api_base_url == "http://127.0.0.1:8080"
    assert settings.zap_api_key == ""
    assert settings.nuclei_templates == []
    assert settings.nuclei_timeout == 420.0
    assert settings.nvd_api_key == ""
    assert settings.allow_active_scan is False
    assert settings.allow_local_targets is False


def test_settings_env_overrides(monkeypatch):
    monkeypatch.setenv("ZAP_API_BASE_URL", "http://zap.example.com:8080")
    monkeypatch.setenv("ZAP_API_KEY", "secret-key")
    monkeypatch.setenv("NUCLEI_TEMPLATES", "cves/,misconfig/")
    monkeypatch.setenv("NUCLEI_TIMEOUT", "45")
    monkeypatch.setenv("NVD_API_KEY", "nvd-secret")
    monkeypatch.setenv("ALLOW_ACTIVE_SCAN", "true")
    monkeypatch.setenv("ALLOW_LOCAL_TARGETS", "true")

    settings = Settings(_env_file=None)
    assert settings.zap_api_base_url == "http://zap.example.com:8080"
    assert settings.zap_api_key == "secret-key"
    assert settings.nuclei_templates == ["cves/", "misconfig/"]
    assert settings.nuclei_timeout == 45.0
    assert settings.nvd_api_key == "nvd-secret"
    assert settings.allow_active_scan is True
    assert settings.allow_local_targets is True
