from datetime import timedelta
import os
import secrets
from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for
from modules.auth_manager import AuthManager
from modules.database.db_filler import Upsert
from modules.database.db_pool import DatabasePool
from modules.database.db_reader import DBReader
from modules.database.user_db_pool import UserDatabasePool
from modules.logger import log_manager
from modules.project_root import get_project_root
from orchestrators.graph_orchestrator import Graph_Manager
from ui.blueprints.admin_sync import admin_sync_bp
from ui.blueprints.auth import auth_bp
from ui.blueprints.dashboard import build_visualizations_catalog, dashboard_bp
from ui.config import VALID_GRAPH_TYPES, VALID_WINDOWS, get_allowed_hosts, get_ui_config
from ui.security import extract_bearer_token, is_valid_request_origin, safe_log


def create_app() -> Flask:
    root_dir = get_project_root(__file__, fallback_parents=1)
    ui_dir = root_dir / "ui"

    flask_app = Flask(
        __name__,
        template_folder=str(ui_dir / "templates"),
        static_folder=str(ui_dir / "static"),
    )

    flask_app.secret_key = (os.environ.get("FLASK_SECRET_KEY") or "").strip() or secrets.token_hex(32)
    flask_app.config["SESSION_COOKIE_HTTPONLY"] = True
    flask_app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    flask_app.config["SESSION_COOKIE_SECURE"] = (
        os.environ.get("NEXUSV_SESSION_COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes")
    )
    flask_app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)

    logger = log_manager()
    db_pool = DatabasePool()
    user_db_pool = UserDatabasePool()
    db_reader = DBReader(db_pool=db_pool)
    auth_manager = AuthManager(db_pool=user_db_pool)
    upsert_manager = Upsert(db_pool=db_pool)
    graph_manager = Graph_Manager()

    flask_app.extensions["nexusv"] = {
        "logger": logger,
        "db_pool": db_pool,
        "user_db_pool": user_db_pool,
        "db_reader": db_reader,
        "auth_manager": auth_manager,
        "upsert_manager": upsert_manager,
        "graph_manager": graph_manager,
    }

    with flask_app.app_context():
        auth_manager.ensure_tables()

    ui_cfg = get_ui_config()
    allowed_hosts = get_allowed_hosts(ui_cfg)

    @flask_app.before_request
    def enforce_initial_admin_and_load_user():
        g.current_user = None
        g.active_token = None
        if not is_valid_request_origin(request, allowed_hosts):
            logger.log_warning(
                f"Rejected invalid Host/Origin on '{safe_log(request.method)} {safe_log(request.path)}' "
                f"(Host={safe_log(request.headers.get('Host'))}, "
                f"Origin={safe_log(request.headers.get('Origin'))}, ip={safe_log(request.remote_addr)})."
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"ok": False, "error": "Invalid request origin or host."}), 403
            return "Forbidden: invalid request origin or host.", 403

        if request.endpoint == "static":
            return None

        if auth_manager.needs_initial_admin():
            if request.endpoint in ("auth.setup_admin", "auth.api_setup_admin"):
                return None
            logger.log_warning(
                f"Blocked uninitialized access to '{safe_log(request.path)}'; initial admin setup required."
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify(
                    {
                        "ok": False,
                        "error": "Initial admin account must be created before using the application.",
                        "setup_required": True,
                    }
                ), 428
            return redirect(url_for("auth.setup_admin"))

        bearer = extract_bearer_token()
        if bearer:
            token_user = auth_manager.validate_token(bearer)
            if token_user:
                g.current_user = token_user
                g.active_token = bearer
                return None
            logger.log_warning(
                f"Invalid bearer token presented on '{safe_log(request.path)}' from {safe_log(request.remote_addr)}."
            )

        session_token = session.get("auth_token")
        if session_token:
            token_user = auth_manager.validate_token(session_token)
            if token_user:
                g.current_user = token_user
                g.active_token = session_token
            else:
                logger.log_warning(
                    f"Invalid or expired session token on '{safe_log(request.path)}'; clearing session."
                )
                session.clear()
        return None

    @flask_app.errorhandler(Exception)
    def handle_unhandled_exception(exc: Exception):
        logger.log_critical(
            f"Unhandled exception on '{safe_log(request.method)} {safe_log(request.path)}': {safe_log(exc)}"
        )
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"ok": False, "error": "Internal server error."}), 500
        return render_template(
            "settings.html",
            active_page="settings",
            current_user=getattr(g, "current_user", None),
            auth_token=getattr(g, "active_token", None),
            error_message="An unexpected error occurred while processing your request.",
            db_stats={},
            visualizations=build_visualizations_catalog(graph_manager),
            valid_windows=VALID_WINDOWS,
            valid_graph_types=VALID_GRAPH_TYPES,
        ), 500

    flask_app.register_blueprint(auth_bp)
    flask_app.register_blueprint(dashboard_bp)
    flask_app.register_blueprint(admin_sync_bp)

    return flask_app


if __name__ == "__main__":
    app = create_app()
    cfg = get_ui_config()
    app.run(
        host=cfg["host"],
        port=cfg["port"],
        ssl_context=cfg["ssl_context"],
        debug=cfg["debug"],
    )