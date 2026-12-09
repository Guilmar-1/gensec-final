from flask import Flask

from app.config import Settings
from app.db.connection import init_db
from app.routes.home import home_bp
from app.routes.website_assessment import website_assessment_bp
from app.routes.vulnerability_assessment import vulnerability_assessment_bp


def create_app() -> Flask:
    """Application factory for the Flask app."""
    settings = Settings()

    app = Flask(__name__)
    app.config["SECRET_KEY"] = settings.secret_key
    app.config["APP_NAME"] = settings.app_name
    app.config["DATABASE_PATH"] = settings.database_path
    app.config["LOG_LEVEL"] = settings.log_level

    init_db(app)

    app.register_blueprint(home_bp)
    app.register_blueprint(website_assessment_bp)
    app.register_blueprint(vulnerability_assessment_bp)

    return app
