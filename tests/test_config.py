from app.config import Settings


def test_settings_defaults():
    settings = Settings(_env_file=None)
    assert settings.app_name == "defensive-security-intelligence"
    assert settings.database_path == "instance/app.db"
    assert settings.zap_api_base_url == "http://127.0.0.1:8080"
    assert settings.zap_api_key == ""
    assert settings.nuclei_templates == []
    assert settings.nuclei_timeout == 30.0
    assert settings.nvd_api_key == ""
    assert settings.allow_active_scan is False


def test_settings_env_overrides(monkeypatch):
    monkeypatch.setenv("ZAP_API_BASE_URL", "http://zap.example.com:8080")
    monkeypatch.setenv("ZAP_API_KEY", "secret-key")
    monkeypatch.setenv("NUCLEI_TEMPLATES", "cves/,misconfig/")
    monkeypatch.setenv("NUCLEI_TIMEOUT", "45")
    monkeypatch.setenv("NVD_API_KEY", "nvd-secret")
    monkeypatch.setenv("ALLOW_ACTIVE_SCAN", "true")

    settings = Settings(_env_file=None)
    assert settings.zap_api_base_url == "http://zap.example.com:8080"
    assert settings.zap_api_key == "secret-key"
    assert settings.nuclei_templates == ["cves/", "misconfig/"]
    assert settings.nuclei_timeout == 45.0
    assert settings.nvd_api_key == "nvd-secret"
    assert settings.allow_active_scan is True
