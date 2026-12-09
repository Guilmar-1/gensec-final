from pathlib import Path

from app import create_app


def test_app_creates_database(tmp_path, monkeypatch):
    db_file = tmp_path / "test.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("SECRET_KEY", "test-secret")

    app = create_app()

    with app.app_context():
        # The database file should exist after initialization.
        assert Path(app.config["DATABASE_PATH"]).exists()
