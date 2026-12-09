from flask import Blueprint, jsonify

home_bp = Blueprint("home", __name__)


@home_bp.get("/")
def home():
    """Basic health-style welcome route."""
    return jsonify(
        {
            "message": "Defensive Security Intelligence & Asset Assessment Foundation",
            "status": "running",
        }
    )
