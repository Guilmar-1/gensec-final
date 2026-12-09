from app.config import Settings


def test_settings_defaults():
    settings = Settings(_env_file=None)
    assert settings.app_name == "defensive-security-intelligence"
    assert settings.database_path == "instance/app.db"
