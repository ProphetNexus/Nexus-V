from datetime import date, datetime, timedelta, timezone
from functools import wraps
import json
import math
import os
import re
import secrets
import threading
from typing import Any, Optional, cast
from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
    send_from_directory,
)
from modules.auth_manager import AuthManager
from modules.database.db_filler import Upsert
from modules.database.db_pool import DatabasePool
from modules.database.db_reader import DBReader
from modules.database.user_db_pool import UserDatabasePool
from modules.logger import log_manager
from modules.project_root import get_project_root
from orchestrators.api_orchestrator import APIManager
from orchestrators.db_orchestrator import DatabaseManager
from orchestrators.graph_orchestrator import Graph_Manager, WINDOW_TIMEDELTAS


VALID_WINDOWS = ("1-week", "2-week", "3-week", "1-month", "3-month", "6-month", "1-year")
VALID_GRAPH_TYPES = ("bar", "line", "area", "scatter", "histogram")
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

_SYNC_LOCK = threading.Lock()
_ACTIVE_SYNC_THREADS: dict[str, threading.Thread] = {}
_MODULE_LOGGER: Optional[log_manager] = None


def _get_module_logger() -> log_manager:
    global _MODULE_LOGGER
    if _MODULE_LOGGER is None:
        _MODULE_LOGGER = log_manager()
    return _MODULE_LOGGER


def _sanitize_for_json(obj: Any) -> Any:
    """Recursively convert numpy ndarrays/scalars, timestamps, sets, and tuples into JSON-safe types."""
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        return None if (math.isnan(obj) or math.isinf(obj)) else obj
    if isinstance(obj, str):
        return _CONTROL_CHARS_RE.sub("", obj)
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_sanitize_for_json(item) for item in obj]

    tolist_fn = getattr(obj, "tolist", None)
    if callable(tolist_fn):
        return _sanitize_for_json(tolist_fn())

    item_fn = getattr(obj, "item", None)
    if callable(item_fn):
        try:
            return _sanitize_for_json(item_fn())
        except Exception as exc:
            _get_module_logger().log_error(f"Failed calling .item() during JSON sanitization: {exc}")

    isoformat_fn = getattr(obj, "isoformat", None)
    if callable(isoformat_fn):
        try:
            return _sanitize_for_json(isoformat_fn())
        except Exception as exc:
            _get_module_logger().log_error(f"Failed calling .isoformat() during JSON sanitization: {exc}")

    return _CONTROL_CHARS_RE.sub("", str(obj))


def _figure_to_dict(fig_obj: Any) -> Optional[dict[str, Any]]:
    if fig_obj is None:
        return None
    if isinstance(fig_obj, str):
        try:
            parsed = json.loads(fig_obj)
            if isinstance(parsed, dict):
                return _sanitize_for_json(parsed)
        except Exception as exc:
            _get_module_logger().log_error(f"Failed parsing Plotly figure JSON string: {exc}")
            return None
    to_plotly_json_fn = getattr(fig_obj, "to_plotly_json", None)
    if callable(to_plotly_json_fn):
        return _sanitize_for_json(to_plotly_json_fn())
    to_json_method = getattr(fig_obj, "to_json", None)
    if callable(to_json_method):
        raw = to_json_method()
        if isinstance(raw, str):
            try:
                return _sanitize_for_json(json.loads(raw))
            except Exception as exc:
                _get_module_logger().log_error(f"Failed parsing Plotly figure .to_json() output: {exc}")
                return {"raw_json": _sanitize_for_json(raw)}
        return _sanitize_for_json(raw)
    return None


def _get_summary_stats(db_reader: DBReader) -> dict:
    for q_name in ("summary_stats", "dashboard_stats", "cve_summary"):
        if q_name in db_reader.premade_queries:
            df = db_reader.run_query(q_name)
            if not df.empty:
                return _sanitize_for_json(df.iloc[0].to_dict())
    return {}


def _get_recent_cves(db_reader: DBReader, limit: int = 25) -> list:
    for q_name in ("recent_cves", "latest_cves", "cves_recent"):
        if q_name in db_reader.premade_queries:
            df = db_reader.run_query(q_name, params=(int(limit),))
            return _sanitize_for_json(df.to_dict(orient="records"))
    return []


def _resolve_window_bounds(window_type: str) -> tuple[str, str]:
    delta = WINDOW_TIMEDELTAS.get(window_type, timedelta(days=30))
    end_dt = datetime.now(timezone.utc).replace(tzinfo=None)
    start_dt = end_dt - delta
    return start_dt.strftime("%Y-%m-%d %H:%M:%S"), end_dt.strftime("%Y-%m-%d %H:%M:%S")


def get_ui_config() -> dict:
    root_dir = get_project_root(__file__, fallback_parents=1)
    ui_conf_path = root_dir / "configs" / "ui.conf"
    cfg: dict[str, Any] = {
        "host": os.environ.get("NEXUSV_UI_HOST", "127.0.0.1"),
        "port": int(os.environ.get("NEXUSV_UI_PORT", "5000")),
        "ssl_context": None,
        "debug": os.environ.get("NEXUSV_UI_DEBUG", "false").lower() == "true",
    }
    if ui_conf_path.exists():
        try:
            import yaml
            with open(ui_conf_path, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f) or {}
            ui_section = loaded.get("ui", loaded) if isinstance(loaded, dict) else {}
            if isinstance(ui_section, dict):
                if ui_section.get("host") is not None:
                    cfg["host"] = str(ui_section["host"])
                if ui_section.get("port") is not None:
                    cfg["port"] = int(ui_section["port"])
                if "ssl_context" in ui_section:
                    cfg["ssl_context"] = ui_section["ssl_context"]
                if "debug" in ui_section:
                    cfg["debug"] = bool(ui_section["debug"])
        except Exception as exc:
            _get_module_logger().log_error(f"Failed loading UI config from '{ui_conf_path}': {exc}")
    return cfg


def _build_visualizations_catalog(gm: Graph_Manager) -> list[dict[str, Any]]:
    raw_cfg = getattr(getattr(gm, "grapher", None), "config", {}) or {}
    return [
        {
            "key": str(key),
            "title": str((cfg or {}).get("title") or key),
            "default_type": str((cfg or {}).get("graph_type") or "line"),
            "description": str((cfg or {}).get("description") or ""),
        }
        for key, cfg in raw_cfg.items()
    ]


def _invoke_source_sync(db_pool: DatabasePool, source: str, sync_mode: str) -> int:
    db_manager = DatabaseManager(db_pool=db_pool)
    api_manager = APIManager(db_manager=db_manager)
    try:
        if source == "nvd":
            nvd_mode = "full" if sync_mode == "full" else "lastmod"
            return int(api_manager.run_nvd_sync(mode=nvd_mode) or 0)
        if source == "mitre":
            return int(api_manager.run_mitre_sync() or 0)
        raise ValueError(f"Unsupported sync source: {source}")
    finally:
        api_manager.close()
        db_manager.close()


def _run_sync_worker(
    db_pool: DatabasePool,
    upsert_manager: Upsert,
    logger: log_manager,
    source: str,
    sync_mode: str,
    triggered_by: str,
) -> None:
    sync_key = "nvd_cves" if source == "nvd" else ("mitre_attack" if source == "mitre" else source)
    mode_label = f"{sync_mode}:{source}"
    try:
        processed = _invoke_source_sync(db_pool=db_pool, source=source, sync_mode=sync_mode)
        upsert_manager.record_sync(sync_key=sync_key, mode=mode_label, status="completed", records_processed=processed)
        upsert_manager.record_sync(sync_key="ui_sync_request", mode=mode_label, status="completed", records_processed=processed)
        logger.log_info(
            f"Sync completed (source={source}, mode={sync_mode}, records_processed={processed}, triggered_by='{triggered_by}')."
        )
    except Exception as exc:
        for key in (sync_key, "ui_sync_request"):
            try:
                upsert_manager.record_sync(sync_key=key, mode=mode_label, status="failed", records_processed=0)
            except Exception as record_exc:
                logger.log_error(f"Failed recording failure sync state for '{key}': {record_exc}")
        logger.log_error(f"Sync failed (source={source}, mode={sync_mode}, triggered_by='{triggered_by}'): {exc}")
    finally:
        with _SYNC_LOCK:
            _ACTIVE_SYNC_THREADS.pop(source, None)


def _extract_graph_payload(result: Any, fallback_title: str) -> dict[str, Any]:
    if isinstance(result, dict):
        payload = _sanitize_for_json(dict(result))
        for fig_key in ("figure", "chart", "plotly"):
            if fig_key in payload and payload[fig_key] is not None:
                converted = _figure_to_dict(payload[fig_key])
                if converted is not None:
                    payload[fig_key] = converted
        payload.setdefault("title", fallback_title)
        return payload

    fig_dict = _figure_to_dict(cast(Any, result))
    if fig_dict is not None:
        return {"title": fallback_title, "figure": fig_dict}

    if isinstance(result, str):
        stripped = result.strip()
        if stripped.startswith("<"):
            return {"title": fallback_title, "html": result}
        return {"title": fallback_title, "image_url": result}

    return {"title": fallback_title, "value": _sanitize_for_json(result)}


def _build_graphed_cve_query(
    query_type: str,
    start_date: str,
    end_date: str,
    severity: Optional[str] = None,
    score_bucket: Optional[str] = None,
    kev_only: bool = False,
) -> tuple[str, list[Any]]:
    """Return parameterized SQL and params matching the CVE records represented by `query_type`."""
    where_clauses = [
        "c.published > '1970-01-01 00:00:00'",
        "c.published BETWEEN %s AND %s",
        "c.vuln_status <> 'Rejected'",
    ]
    params: list[Any] = [start_date, end_date]

    requires_primary_metric = query_type in {
        "cve_score_distribution",
        "severity_distribution",
        "volume_over_time",
        "exploitability_vs_impact",
        "high_risk_matrix",
        "cisa_kev_trend",
    }
    joins = [
        """
        LEFT JOIN cve_metrics m
          ON m.cve_id = c.cve_id
         AND m.is_primary = 1
        """
    ]

    if requires_primary_metric:
        where_clauses.append("m.base_score > 0.0")
        where_clauses.append("m.severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')")

    if query_type in {"exploitability_vs_impact", "high_risk_matrix"}:
        where_clauses.append("m.exploitability_score >= 7.0" if query_type == "high_risk_matrix" else "m.exploitability_score > 0.0")
        where_clauses.append("m.impact_score >= 7.0" if query_type == "high_risk_matrix" else "m.impact_score > 0.0")

    if query_type in {"cisa_kev_active", "cisa_kev_trend"} or kev_only:
        where_clauses.append("c.cisa_kev_date > '1970-01-01'")

    if query_type == "ssvc_exploitation_breakdown":
        where_clauses.append("m.ssvc_exploitation NOT IN ('', 'NONE', 'UNKNOWN')")

    if severity and severity.upper() in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        where_clauses.append("m.severity = %s")
        params.append(severity.upper())

    if score_bucket:
        m_range = re.match(r"^(\d+\.\d+)\s*-\s*(\d+\.\d+)$", score_bucket.strip())
        if m_range:
            low_val = float(m_range.group(1))
            high_val = float(m_range.group(2))
            where_clauses.append("m.base_score >= %s AND m.base_score <= %s")
            params.extend([low_val, high_val])

    order_by = "ORDER BY c.published DESC, c.cve_id DESC"
    if query_type in {"cve_score_distribution", "high_risk_matrix"}:
        order_by = "ORDER BY m.base_score DESC, c.published DESC"

    sql = (
        "SELECT DISTINCT "
        "c.cve_id, "
        "c.vuln_status, "
        "NULLIF(c.published, '1970-01-01 00:00:00') AS published, "
        "NULLIF(m.base_score, 0.0) AS score, "
        "NULLIF(m.severity, 'NONE') AS severity, "
        "NULLIF(c.description, 'NONE') AS description "
        "FROM cves c "
        + " ".join(joins)
        + " WHERE "
        + " AND ".join(where_clauses)
        + " "
        + order_by
    )
    return sql, params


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

    logger = log_manager()
    db_pool = DatabasePool()
    user_db_pool = UserDatabasePool()
    db_reader = DBReader(db_pool=db_pool)
    auth_manager = AuthManager(db_pool=user_db_pool)
    upsert_manager = Upsert(db_pool=db_pool)
    graph_manager = Graph_Manager()

    with flask_app.app_context():
        auth_manager.ensure_tables()

    def _extract_bearer_token() -> str:
        auth_header = (request.headers.get("Authorization") or "").strip()
        return auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""

    @flask_app.before_request
    def enforce_initial_admin_and_load_user():
        g.current_user = None
        g.active_token = None
        if request.endpoint == "static":
            return None

        if auth_manager.needs_initial_admin():
            if request.endpoint in ("setup_admin", "api_setup_admin"):
                return None
            logger.log_warning(f"Blocked uninitialized access to '{request.path}'; initial admin setup required.")
            if request.path.startswith("/api/") or request.is_json:
                return jsonify(
                    {
                        "ok": False,
                        "error": "Initial admin account must be created before using the application.",
                        "setup_required": True,
                    }
                ), 428
            return redirect(url_for("setup_admin"))

        bearer = _extract_bearer_token()
        if bearer:
            token_user = auth_manager.validate_token(bearer)
            if token_user:
                g.current_user = token_user
                g.active_token = bearer
                return None
            logger.log_warning(f"Invalid bearer token presented on '{request.path}' from {request.remote_addr}.")

        session_token = session.get("auth_token")
        if session_token:
            token_user = auth_manager.validate_token(session_token)
            if token_user:
                g.current_user = token_user
                g.active_token = session_token
            else:
                logger.log_warning(f"Invalid or expired session token on '{request.path}'; clearing session.")
                session.clear()
        return None

    def login_required(fn: Any) -> Any:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not getattr(g, "current_user", None):
                logger.log_warning(f"Unauthenticated access attempt to '{request.path}' from {request.remote_addr}.")
                if request.path.startswith("/api/") or request.is_json:
                    return jsonify({"ok": False, "error": "Authentication required."}), 401
                return redirect(url_for("login", next=request.path))
            return fn(*args, **kwargs)
        return wrapper

    def admin_required(fn: Any) -> Any:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = getattr(g, "current_user", None)
            if not user:
                logger.log_warning(f"Unauthenticated admin route access to '{request.path}' from {request.remote_addr}.")
                if request.path.startswith("/api/") or request.is_json:
                    return jsonify({"ok": False, "error": "Authentication required."}), 401
                return redirect(url_for("login", next=request.path))
            if user.get("role") != "admin":
                logger.log_error(
                    f"Forbidden admin route access to '{request.path}' by user '{user.get('username')}' (role={user.get('role')})."
                )
                if request.path.startswith("/api/") or request.is_json:
                    return jsonify({"ok": False, "error": "Admin privileges required."}), 403
                return render_template(
                    "settings.html",
                    active_page="settings",
                    current_user=user,
                    auth_token=g.active_token,
                    error_message="Admin privileges are required to perform this action.",
                    db_stats=_get_summary_stats(db_reader),
                    visualizations=_build_visualizations_catalog(graph_manager),
                    valid_windows=VALID_WINDOWS,
                    valid_graph_types=VALID_GRAPH_TYPES,
                ), 403
            return fn(*args, **kwargs)
        return wrapper

    @flask_app.errorhandler(Exception)
    def handle_unhandled_exception(exc: Exception):
        logger.log_critical(f"Unhandled exception on '{request.method} {request.path}': {exc}")
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"ok": False, "error": "Internal server error."}), 500
        return render_template(
            "settings.html",
            active_page="settings",
            current_user=getattr(g, "current_user", None),
            auth_token=getattr(g, "active_token", None),
            error_message="An unexpected error occurred while processing your request.",
            db_stats={},
            visualizations=_build_visualizations_catalog(graph_manager),
            valid_windows=VALID_WINDOWS,
            valid_graph_types=VALID_GRAPH_TYPES,
        ), 500

    @flask_app.route("/favicon.ico")
    def favicon():
        return send_from_directory(
            str(flask_app.static_folder),
            "favicon.png",
            mimetype="image/png",
        )

    @flask_app.route("/setup", methods=["GET", "POST"])
    def setup_admin():
        if not auth_manager.needs_initial_admin():
            return redirect(url_for("login"))

        error_msg = None
        submitted_username = ""
        if request.method == "POST":
            submitted_username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""
            if password != confirm_password:
                error_msg = "Passwords do not match."
                logger.log_error(f"Initial admin setup failed for '{submitted_username}': passwords do not match.")
            else:
                try:
                    auth_manager.create_initial_admin(submitted_username, password)
                    auth_result = auth_manager.authenticate_and_issue_token(submitted_username, password)
                    if auth_result:
                        session.clear()
                        session["auth_token"] = auth_result["token"]
                        session["username"] = auth_result["username"]
                        session["role"] = auth_result["role"]
                    logger.log_info(f"Initial admin account '{submitted_username}' created.")
                    return redirect(url_for("index"))
                except ValueError as exc:
                    error_msg = "Unable to create admin account with the provided details."
                    logger.log_error(f"Initial admin setup validation error for '{submitted_username}': {exc}")
                except Exception as exc:
                    error_msg = "Failed to create initial admin account due to an internal error."
                    logger.log_error(f"Initial admin setup failed for '{submitted_username}': {exc}")

        return render_template("setup_admin.html", error_message=error_msg, username=submitted_username)

    @flask_app.route("/api/setup-admin", methods=["POST"])
    def api_setup_admin():
        if not auth_manager.needs_initial_admin():
            logger.log_error("API initial admin setup rejected: initial admin already exists.")
            return jsonify({"ok": False, "error": "Initial admin already exists."}), 409

        payload = request.get_json(silent=True) or {}
        username = (payload.get("username") or "").strip()
        password = payload.get("password") or ""
        confirm_password = payload.get("confirm_password")
        if confirm_password is not None and password != confirm_password:
            logger.log_error(f"API initial admin setup failed for '{username}': passwords do not match.")
            return jsonify({"ok": False, "error": "Passwords do not match."}), 400

        try:
            user_id = auth_manager.create_initial_admin(username, password)
            auth_result = auth_manager.authenticate_and_issue_token(username, password)
            if auth_result:
                session.clear()
                session["auth_token"] = auth_result["token"]
                session["username"] = auth_result["username"]
                session["role"] = auth_result["role"]
            logger.log_info(f"Initial admin account '{username}' created via API.")
            return jsonify(
                {
                    "ok": True,
                    "user_id": user_id,
                    "username": username,
                    "role": "admin",
                    "token": auth_result["token"] if auth_result else None,
                }
            ), 201
        except ValueError as exc:
            logger.log_error(f"API initial admin setup validation error for '{username}': {exc}")
            return jsonify({"ok": False, "error": "Invalid admin account parameters."}), 400
        except Exception as exc:
            logger.log_error(f"API initial admin setup failed for '{username}': {exc}")
            return jsonify({"ok": False, "error": "Failed to create initial admin account."}), 500

    @flask_app.route("/login", methods=["GET", "POST"])
    def login():
        if auth_manager.needs_initial_admin():
            return redirect(url_for("setup_admin"))
        if getattr(g, "current_user", None):
            return redirect(url_for("index"))

        error_msg = None
        next_url = request.args.get("next") or url_for("index")
        if not next_url.startswith("/"):
            next_url = url_for("index")

        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            try:
                auth_result = auth_manager.authenticate_and_issue_token(username, password)
            except Exception as exc:
                logger.log_error(f"Authentication error for user '{username}': {exc}")
                auth_result = None

            if auth_result:
                session.clear()
                session["auth_token"] = auth_result["token"]
                session["username"] = auth_result["username"]
                session["role"] = auth_result["role"]
                logger.log_info(f"User '{auth_result['username']}' (role={auth_result['role']}) logged in.")
                return redirect(next_url)

            error_msg = "Invalid username or password."
            logger.log_error(f"Failed login attempt for username '{username}' from {request.remote_addr}.")

        return render_template("login.html", error_message=error_msg, next_url=next_url)

    @flask_app.route("/logout", methods=["POST", "GET"])
    def logout():
        token_to_revoke = getattr(g, "active_token", None) or session.get("auth_token")
        username_for_log = session.get("username") or (getattr(g, "current_user", None) or {}).get("username") or "unknown"
        if token_to_revoke:
            try:
                auth_manager.revoke_token(token_to_revoke)
            except Exception as exc:
                logger.log_error(f"Failed revoking token on logout for '{username_for_log}': {exc}")
        session.clear()
        logger.log_info(f"User '{username_for_log}' logged out.")
        return redirect(url_for("login"))

    @flask_app.route("/")
    @login_required
    def index():
        visualizations = _build_visualizations_catalog(graph_manager)
        return render_template(
            "index.html",
            active_page="dashboard",
            current_user=g.current_user,
            auth_token=g.active_token,
            stats=_get_summary_stats(db_reader),
            recent_cves=_get_recent_cves(db_reader, limit=25),
            visualizations=visualizations,
            default_visualization=visualizations[0]["key"] if visualizations else "",
            valid_windows=VALID_WINDOWS,
            valid_graph_types=VALID_GRAPH_TYPES,
        )

    @flask_app.route("/api/visualizations", methods=["GET"])
    @login_required
    def api_visualizations():
        return jsonify(
            {
                "ok": True,
                "visualizations": _build_visualizations_catalog(graph_manager),
                "windows": list(VALID_WINDOWS),
                "graph_types": list(VALID_GRAPH_TYPES),
            }
        )

    @flask_app.route("/api/graph", methods=["GET", "POST"])
    @login_required
    def api_graph():
        src = (request.get_json(silent=True) if request.method == "POST" else request.args) or {}
        query_type = str(src.get("query_type") or src.get("visualization") or src.get("graph_key") or "").strip()
        catalog = _build_visualizations_catalog(graph_manager)
        valid_keys = {item["key"] for item in catalog}
        if not query_type and catalog:
            query_type = catalog[0]["key"]
        if query_type not in valid_keys:
            logger.log_error(f"Invalid visualization requested in /api/graph: '{query_type}'.")
            return jsonify({"ok": False, "error": f"Unknown visualization '{query_type}'."}), 400

        window_type = str(src.get("window_type") or src.get("window") or "1-month").strip()
        if window_type not in VALID_WINDOWS:
            logger.log_error(f"Invalid window_type requested in /api/graph: '{window_type}'.")
            return jsonify({"ok": False, "error": f"Invalid window_type '{window_type}'."}), 400

        raw_override = src.get("graph_type")
        graph_type: Optional[str] = None
        if raw_override not in (None, "", "default", "config"):
            graph_type = str(raw_override).strip().lower()
            if graph_type not in VALID_GRAPH_TYPES:
                logger.log_error(f"Invalid graph_type override requested in /api/graph: '{graph_type}'.")
                return jsonify({"ok": False, "error": f"Invalid graph_type '{graph_type}'."}), 400

        raw_smooth = src.get("smooth")
        smooth_val: Optional[int] = None
        if raw_smooth not in (None, "", "default"):
            try:
                smooth_val = int(raw_smooth)
                if smooth_val <= 1:
                    smooth_val = None
            except (TypeError, ValueError) as exc:
                logger.log_error(f"Invalid smoothing window '{raw_smooth}' in /api/graph: {exc}")
                return jsonify({"ok": False, "error": "Smoothing window must be an integer."}), 400

        try:
            raw_result = graph_manager.make_graph(
                query_type=query_type,
                window_type=window_type,
                graph_type=graph_type,
                smooth=smooth_val,
                return_fig=True,
            )
            title = next((item["title"] for item in catalog if item["key"] == query_type), query_type)
            payload = _extract_graph_payload(raw_result, title)
            return jsonify(
                {
                    "ok": True,
                    "query_type": query_type,
                    "window_type": window_type,
                    "graph_type": graph_type,
                    "smooth": smooth_val,
                    "graph": payload,
                }
            )
        except Exception as exc:
            logger.log_error(f"Graph generation failed for '{query_type}': {exc}")
            return jsonify({"ok": False, "error": "Failed to generate graph."}), 500

    @flask_app.route("/api/graph/cves", methods=["GET"])
    @login_required
    def api_graph_cves():
        query_type = str(request.args.get("query_type") or "").strip()
        catalog = _build_visualizations_catalog(graph_manager)
        valid_keys = {item["key"] for item in catalog}
        if not query_type and catalog:
            query_type = catalog[0]["key"]
        if query_type not in valid_keys:
            logger.log_error(f"Invalid visualization requested in /api/graph/cves: '{query_type}'.")
            return jsonify({"ok": False, "error": f"Unknown visualization '{query_type}'."}), 400

        window_type = str(request.args.get("window_type") or "1-month").strip()
        if window_type not in VALID_WINDOWS:
            logger.log_error(f"Invalid window_type requested in /api/graph/cves: '{window_type}'.")
            return jsonify({"ok": False, "error": f"Invalid window_type '{window_type}'."}), 400

        try:
            page = max(1, int(request.args.get("page", 1)))
        except (TypeError, ValueError):
            page = 1
        try:
            page_size = min(100, max(5, int(request.args.get("page_size", 25))))
        except (TypeError, ValueError):
            page_size = 25

        severity = (request.args.get("severity") or "").strip().upper() or None
        score_bucket = (request.args.get("score_bucket") or "").strip() or None
        kev_only = str(request.args.get("kev_only") or "").strip().lower() in ("1", "true", "yes")

        start_date, end_date = _resolve_window_bounds(window_type)
        base_sql, base_params = _build_graphed_cve_query(
            query_type=query_type,
            start_date=start_date,
            end_date=end_date,
            severity=severity,
            score_bucket=score_bucket,
            kev_only=kev_only,
        )

        offset = (page - 1) * page_size
        count_sql = f"SELECT COUNT(*) FROM ({base_sql}) AS matched_cves"
        paged_sql = f"{base_sql} LIMIT %s OFFSET %s"

        try:
            with db_pool.get_connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(count_sql, tuple(base_params))
                    count_row = cursor.fetchone()
                    total = int(count_row[0]) if count_row and count_row[0] is not None else 0

                    cursor.execute(paged_sql, tuple(base_params + [page_size, offset]))
                    cols = [d[0] for d in (cursor.description or [])]
                    rows = [dict(zip(cols, r)) for r in cursor.fetchall()]

            total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
            if page > total_pages:
                page = total_pages

            return jsonify(
                {
                    "ok": True,
                    "query_type": query_type,
                    "window_type": window_type,
                    "page": page,
                    "page_size": page_size,
                    "total": total,
                    "total_pages": total_pages,
                    "items": _sanitize_for_json(rows),
                }
            )
        except Exception as exc:
            logger.log_error(f"Failed loading paged CVE records for '{query_type}': {exc}")
            return jsonify({"ok": False, "error": "Failed to query matching CVE records."}), 500

    @flask_app.route("/api/cve/<cve_id>/overview", methods=["GET"])
    @login_required
    def api_cve_overview(cve_id: str):
        cleaned_id = (cve_id or "").strip().upper()
        if not _CVE_ID_RE.match(cleaned_id):
            logger.log_error(f"Invalid CVE identifier format requested: '{cve_id}'.")
            return jsonify({"ok": False, "error": "Invalid CVE identifier format."}), 400

        try:
            overview = None
            products: list[dict[str, Any]] = []
            metrics: list[dict[str, Any]] = []
            kev_advisory = None
            related_by_cwe: list[dict[str, Any]] = []

            def _run_named(q_name: str, q_params: tuple[Any, ...]) -> list[dict[str, Any]]:
                if q_name not in db_reader.premade_queries:
                    return []
                df = db_reader.run_query(q_name, params=q_params)
                if df.empty:
                    return []
                return cast(list[dict[str, Any]], _sanitize_for_json(df.to_dict(orient="records")))

            ov_rows = _run_named("cve_popup_overview", (cleaned_id,))
            if not ov_rows:
                logger.log_error(f"CVE overview lookup miss for '{cleaned_id}'.")
                return jsonify({"ok": False, "error": f"CVE '{cleaned_id}' not found."}), 404
            overview = ov_rows[0]

            products = _run_named("cve_popup_affected_products", (cleaned_id,))
            metrics = _run_named("cve_popup_metrics", (cleaned_id,))
            kev_rows = _run_named("cve_popup_kev_advisory", (cleaned_id,))
            if kev_rows:
                kev_advisory = kev_rows[0]
            related_by_cwe = _run_named("cve_popup_related_by_cwe", (cleaned_id,))

            return jsonify(
                {
                    "ok": True,
                    "cve_id": cleaned_id,
                    "overview": overview,
                    "affected_products": products,
                    "metrics": metrics,
                    "kev_advisory": kev_advisory,
                    "related_by_cwe": related_by_cwe,
                }
            )
        except Exception as exc:
            logger.log_error(f"Failed loading CVE overview for '{cleaned_id}': {exc}")
            return jsonify({"ok": False, "error": "Failed to retrieve CVE overview."}), 500

    @flask_app.route("/settings")
    @login_required
    def settings():
        return render_template(
            "settings.html",
            active_page="settings",
            current_user=g.current_user,
            auth_token=g.active_token,
            error_message=None,
            db_stats=_get_summary_stats(db_reader),
            visualizations=_build_visualizations_catalog(graph_manager),
            valid_windows=VALID_WINDOWS,
            valid_graph_types=VALID_GRAPH_TYPES,
        )

    @flask_app.route("/api/sync", methods=["POST"])
    @admin_required
    def api_sync():
        payload = request.get_json(silent=True) or {}
        sync_mode = str(payload.get("mode") or "incremental").strip().lower()
        if sync_mode not in ("incremental", "full"):
            sync_mode = "incremental"

        raw_sources = payload.get("sources")
        if isinstance(raw_sources, list) and raw_sources:
            sources = [str(s).strip().lower() for s in raw_sources if str(s).strip()]
        else:
            single = str(payload.get("source") or "all").strip().lower()
            sources = ["nvd", "mitre"] if single == "all" else [single]

        source_label = ",".join(sources) if sources else "all"
        admin_username = g.current_user["username"]
        try:
            last_nvd_sync = upsert_manager.get_last_sync("nvd_cves")
            last_mitre_sync = upsert_manager.get_last_sync("mitre_attack")
            upsert_manager.record_sync(
                sync_key="ui_sync_request",
                mode=f"{sync_mode}:{source_label}",
                status="queued",
                records_processed=0,
            )
            logger.log_info(f"Sync requested (mode={sync_mode}, sources={sources}) by admin '{admin_username}'.")

            started_sources: list[str] = []
            already_running: list[str] = []
            with _SYNC_LOCK:
                for src_name in sources:
                    existing = _ACTIVE_SYNC_THREADS.get(src_name)
                    if existing and existing.is_alive():
                        already_running.append(src_name)
                        logger.log_warning(f"Sync skipped for '{src_name}': already running.")
                        continue
                    t = threading.Thread(
                        target=_run_sync_worker,
                        kwargs={
                            "db_pool": db_pool,
                            "upsert_manager": upsert_manager,
                            "logger": logger,
                            "source": src_name,
                            "sync_mode": sync_mode,
                            "triggered_by": admin_username,
                        },
                        name=f"nexusv-sync-{src_name}",
                        daemon=True,
                    )
                    _ACTIVE_SYNC_THREADS[src_name] = t
                    t.start()
                    started_sources.append(src_name)

            return jsonify(
                {
                    "ok": True,
                    "triggered_by": admin_username,
                    "mode": sync_mode,
                    "sources": sources,
                    "started_sources": started_sources,
                    "already_running": already_running,
                    "source": source_label,
                    "last_nvd_sync": last_nvd_sync.isoformat() if last_nvd_sync else None,
                    "last_mitre_sync": last_mitre_sync.isoformat() if last_mitre_sync else None,
                }
            )
        except Exception as exc:
            logger.log_error(f"Sync failed for admin '{admin_username}': {exc}")
            return jsonify({"ok": False, "error": "Failed to start sync job."}), 500

    @flask_app.route("/api/sync/status", methods=["GET"])
    @login_required
    def api_sync_status():
        with _SYNC_LOCK:
            running_sources = [k for k, t in _ACTIVE_SYNC_THREADS.items() if t.is_alive()]

        latest_ui_sync = None
        try:
            with db_pool.get_connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        """
                        SELECT `sync_key`, `last_mode`, `status`, `records_processed`, `updated_at`
                        FROM `sync_state`
                        WHERE `sync_key` = %s
                        LIMIT 1
                        """,
                        ("ui_sync_request",),
                    )
                    row = cursor.fetchone()
                    if row:
                        latest_ui_sync = _sanitize_for_json(
                            {
                                "sync_key": row[0],
                                "mode": row[1],
                                "status": row[2],
                                "records_processed": row[3],
                                "updated_at": row[4],
                            }
                        )
        except Exception as exc:
            logger.log_error(f"Failed querying sync_state in /api/sync/status: {exc}")
            latest_ui_sync = None

        return jsonify(
            {
                "ok": True,
                "running": len(running_sources) > 0,
                "running_sources": running_sources,
                "latest": latest_ui_sync,
            }
        )

    return flask_app


if __name__ == "__main__":
    app = create_app()
    ui_cfg = get_ui_config()
    app.run(
        host=ui_cfg["host"],
        port=ui_cfg["port"],
        ssl_context=ui_cfg["ssl_context"],
        debug=ui_cfg["debug"],
    )