from app.config import Settings


def test_settings_defaults():
    settings = Settings(_env_file=None)
    assert settings.app_name == "defensive-security-intelligence"
    assert settings.database_path == "instance/app.db"
    assert settings.zap_api_base_url == "http://127.0.0.1:8080"
    assert settings.zap_api_key == ""


def test_settings_env_overrides(monkeypatch):
    monkeypatch.setenv("ZAP_API_BASE_URL", "http://zap.example.com:8080")
    monkeypatch.setenv("ZAP_API_KEY", "secret-key")

    settings = Settings(_env_file=None)
    assert settings.zap_api_base_url == "http://zap.example.com:8080"
    assert settings.zap_api_key == "secret-key"
