"""
REWS - Flask Application Factory
Initializes web application with security headers, template paths, and blueprint routing.
"""

import os
import yaml
from flask import Flask
from rews.database.db import get_db_path
from rews.database.migrations import init_db

DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "config.yaml"
)


def create_app(config_path: str = DEFAULT_CONFIG_PATH) -> Flask:
    """Create and configure the Flask web dashboard instance."""
    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates"),
        static_folder=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static"),
    )

    # Load configuration
    rews_cfg = {}
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                rews_cfg = yaml.safe_load(f) or {}
        except Exception:
            pass

    app.config["REWS_CONFIG"] = rews_cfg
    web_cfg = rews_cfg.get("web", {})
    app.config["SECRET_KEY"] = web_cfg.get("session_secret", "rews-default-secret-change-in-prod")

    db_rel = rews_cfg.get("storage", {}).get("database_path", "data/rews.db")
    db_abs = get_db_path(db_rel)
    app.config["DATABASE_PATH"] = db_abs
    init_db(db_abs)

    # Security HTTP headers
    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
        )
        return response

    # Register blueprints
    from rews.app.routes import routes_bp
    from rews.app.api import api_bp

    app.register_blueprint(routes_bp)
    app.register_blueprint(api_bp)

    return app
