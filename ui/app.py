from contextlib import contextmanager
from datetime import date, datetime
from functools import wraps
import json
import os
import secrets
import threading
from typing import Any, Iterator, Optional, cast
from flask import (
    Flask,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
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
from orchestrators.graph_orchestrator import Graph_Manager


VALID_WINDOWS = ("1-week", "2-week", "3-week", "1-month", "3-month", "6-month", "1-year")
VALID_GRAPH_TYPES = ("bar", "line", "area", "scatter", "histogram")

_SYNC_LOCK = threading.Lock()
_ACTIVE_SYNC_THREADS: dict[str, threading.Thread] = {}


def _log_info(logger: Any, msg: str) -> None:
    if hasattr(logger, "log_info"):
        logger.log_info(msg)
    elif hasattr(logger, "info"):
        logger.info(msg)


def _log_error(logger: Any, msg: str) -> None:
    if hasattr(logger, "log_error"):
        logger.log_error(msg)
    elif hasattr(logger, "error"):
        logger.error(msg)


def _sanitize_for_json(obj: Any) -> Any:
    """Recursively convert numpy ndarrays/scalars, timestamps, sets, and tuples into JSON-safe types."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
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
        except Exception:
            pass

    isoformat_fn = getattr(obj, "isoformat", None)
    if callable(isoformat_fn):
        try:
            return isoformat_fn()
        except Exception:
            pass

    return str(obj)


def _figure_to_dict(fig_obj: Any) -> Optional[dict[str, Any]]:
    """Serialize a Plotly Figure (or figure-like object) cleanly into a JSON-ready dict."""
    if fig_obj is None:
        return None
    try:
        import plotly.io as pio

        to_json_fn = getattr(pio, "to_json", None)
        if callable(to_json_fn):
            raw_json = to_json_fn(fig_obj)
            if isinstance(raw_json, str):
                parsed = json.loads(raw_json)
                if isinstance(parsed, dict):
                    return _sanitize_for_json(parsed)
    except Exception:
        pass

    to_plotly_json_fn = getattr(fig_obj, "to_plotly_json", None)
    if callable(to_plotly_json_fn):
        return _sanitize_for_json(to_plotly_json_fn())

    to_json_method = getattr(fig_obj, "to_json", None)
    if callable(to_json_method):
        raw = to_json_method()
        if isinstance(raw, str):
            try:
                return _sanitize_for_json(json.loads(raw))
            except Exception:
                return {"raw_json": raw}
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


def get_ui_config() -> dict:
    root_dir = get_project_root(__file__, fallback_parents=2)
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
                if "host" in ui_section and ui_section["host"] is not None:
                    cfg["host"] = str(ui_section["host"])
                if "port" in ui_section and ui_section["port"] is not None:
                    cfg["port"] = int(ui_section["port"])
                if "ssl_context" in ui_section:
                    cfg["ssl_context"] = ui_section["ssl_context"]
                if "debug" in ui_section:
                    cfg["debug"] = bool(ui_section["debug"])
        except Exception:
            pass
    return cfg


def _build_visualizations_catalog(gm: Graph_Manager) -> list[dict[str, Any]]:
    catalog: list[dict[str, Any]] = []
    raw_cfg = getattr(getattr(gm, "grapher", None), "config", {}) or {}
    for key, cfg in raw_cfg.items():
        if not isinstance(cfg, dict):
            cfg = {}
        catalog.append(
            {
                "key": str(key),
                "title": str(cfg.get("title") or key),
                "default_type": str(cfg.get("graph_type") or "line"),
                "description": str(cfg.get("description") or ""),
            }
        )
    return catalog


def _invoke_source_sync(db_pool: DatabasePool, source: str, sync_mode: str) -> int:
    """Execute real NVD or MITRE sync via APIManager."""
    db_manager = DatabaseManager(db_pool=db_pool)
    api_manager = APIManager(db_manager=db_manager)
    try:
        if source == "nvd":
            nvd_mode = "full" if sync_mode == "full" else "lastmod"
            processed = api_manager.run_nvd_sync(mode=nvd_mode)
            return int(processed or 0)
        if source == "mitre":
            matrices_synced = api_manager.run_mitre_sync()
            return int(matrices_synced or 0)
        raise ValueError(f"Unsupported sync source: {source}")
    finally:
        api_manager.close()
        db_manager.close()


def _run_sync_worker(
    db_pool: DatabasePool,
    upsert_manager: Upsert,
    logger: Any,
    source: str,
    sync_mode: str,
    triggered_by: str,
) -> None:
    sync_key = "nvd_cves" if source == "nvd" else ("mitre_attack" if source == "mitre" else source)
    mode_label = f"{sync_mode}:{source}"
    try:
        processed = _invoke_source_sync(db_pool=db_pool, source=source, sync_mode=sync_mode)
        upsert_manager.record_sync(
            sync_key=sync_key,
            mode=mode_label,
            status="completed",
            records_processed=processed,
        )
        upsert_manager.record_sync(
            sync_key="ui_sync_request",
            mode=mode_label,
            status="completed",
            records_processed=processed,
        )
        _log_info(
            logger,
            f"Sync completed (source={source}, mode={sync_mode}, records_processed={processed}, triggered_by='{triggered_by}').",
        )
    except Exception as exc:
        try:
            upsert_manager.record_sync(
                sync_key=sync_key,
                mode=mode_label,
                status="failed",
                records_processed=0,
            )
            upsert_manager.record_sync(
                sync_key="ui_sync_request",
                mode=mode_label,
                status="failed",
                records_processed=0,
            )
        except Exception:
            pass
        _log_error(
            logger,
            f"Sync failed (source={source}, mode={sync_mode}, triggered_by='{triggered_by}'): {exc}",
        )
    finally:
        with _SYNC_LOCK:
            _ACTIVE_SYNC_THREADS.pop(source, None)


@contextmanager
def _capture_plotly_figures() -> Iterator[list[Any]]:
    captured: list[Any] = []
    orig_show = None
    fig_cls: Any = None
    try:
        import plotly.graph_objects as go

        fig_cls = go.Figure
        orig_show = fig_cls.show

        def _non_opening_show(self: Any, *args: Any, **kwargs: Any) -> Any:
            captured.append(self)
            return self

        fig_cls.show = _non_opening_show
    except Exception:
        pass

    try:
        yield captured
    finally:
        if fig_cls is not None and orig_show is not None:
            fig_cls.show = orig_show


def _extract_graph_payload(result: Any, captured_figs: list[Any], fallback_title: str) -> dict[str, Any]:
    raw_target: Any = result
    if raw_target is None and captured_figs:
        raw_target = captured_figs[-1]

    if isinstance(raw_target, dict):
        payload = _sanitize_for_json(dict(raw_target))
        for fig_key in ("figure", "chart", "plotly"):
            if fig_key in payload and payload[fig_key] is not None:
                converted = _figure_to_dict(payload[fig_key])
                if converted is not None:
                    payload[fig_key] = converted
        payload.setdefault("title", fallback_title)
        return payload

    fig_dict = _figure_to_dict(cast(Any, raw_target))
    if fig_dict is not None:
        return {"title": fallback_title, "figure": fig_dict}

    if isinstance(raw_target, str):
        stripped = raw_target.strip()
        if stripped.startswith("<"):
            return {"title": fallback_title, "html": raw_target}
        return {"title": fallback_title, "image_url": raw_target}

    return {"title": fallback_title, "value": _sanitize_for_json(raw_target)}


def create_app() -> Flask:
    root_dir = get_project_root(__file__, fallback_parents=2)
    ui_dir = root_dir / "ui"

    flask_app = Flask(
        __name__,
        template_folder=str(ui_dir / "templates"),
        static_folder=str(ui_dir / "static"),
    )

    secret_key = (os.environ.get("FLASK_SECRET_KEY") or "").strip()
    if not secret_key:
        secret_key = secrets.token_hex(32)
    flask_app.secret_key = secret_key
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
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
        return ""

    @flask_app.before_request
    def enforce_initial_admin_and_load_user():
        g.current_user = None
        g.active_token = None

        if request.endpoint == "static":
            return None

        if auth_manager.needs_initial_admin():
            if request.endpoint in ("setup_admin", "api_setup_admin"):
                return None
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

        session_token = session.get("auth_token")
        if session_token:
            token_user = auth_manager.validate_token(session_token)
            if token_user:
                g.current_user = token_user
                g.active_token = session_token
            else:
                session.clear()
        return None

    def login_required(fn: Any) -> Any:
        @wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not getattr(g, "current_user", None):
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
                if request.path.startswith("/api/") or request.is_json:
                    return jsonify({"ok": False, "error": "Authentication required."}), 401
                return redirect(url_for("login", next=request.path))
            if user.get("role") != "admin":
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
            else:
                try:
                    auth_manager.create_initial_admin(submitted_username, password)
                    auth_result = auth_manager.authenticate_and_issue_token(submitted_username, password)
                    if auth_result:
                        session.clear()
                        session["auth_token"] = auth_result["token"]
                        session["username"] = auth_result["username"]
                        session["role"] = auth_result["role"]
                    _log_info(logger, f"Initial admin account '{submitted_username}' created.")
                    return redirect(url_for("index"))
                except ValueError as exc:
                    error_msg = str(exc)

        return render_template(
            "setup_admin.html",
            error_message=error_msg,
            username=submitted_username,
        )

    @flask_app.route("/api/setup-admin", methods=["POST"])
    def api_setup_admin():
        if not auth_manager.needs_initial_admin():
            return jsonify({"ok": False, "error": "Initial admin already exists."}), 409

        payload = request.get_json(silent=True) or {}
        username = (payload.get("username") or "").strip()
        password = payload.get("password") or ""
        confirm_password = payload.get("confirm_password")
        if confirm_password is not None and password != confirm_password:
            return jsonify({"ok": False, "error": "Passwords do not match."}), 400

        try:
            user_id = auth_manager.create_initial_admin(username, password)
            auth_result = auth_manager.authenticate_and_issue_token(username, password)
            if auth_result:
                session.clear()
                session["auth_token"] = auth_result["token"]
                session["username"] = auth_result["username"]
                session["role"] = auth_result["role"]
            _log_info(logger, f"Initial admin account '{username}' created via API.")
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
            return jsonify({"ok": False, "error": str(exc)}), 400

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
            auth_result = auth_manager.authenticate_and_issue_token(username, password)
            if auth_result:
                session.clear()
                session["auth_token"] = auth_result["token"]
                session["username"] = auth_result["username"]
                session["role"] = auth_result["role"]
                _log_info(
                    logger,
                    f"User '{auth_result['username']}' (role={auth_result['role']}) logged in.",
                )
                return redirect(next_url)
            error_msg = "Invalid username or password."

        return render_template("login.html", error_message=error_msg, next_url=next_url)

    @flask_app.route("/logout", methods=["POST", "GET"])
    def logout():
        token_to_revoke = getattr(g, "active_token", None) or session.get("auth_token")
        if token_to_revoke:
            auth_manager.revoke_token(token_to_revoke)
        session.clear()
        return redirect(url_for("login"))

    @flask_app.route("/")
    @login_required
    def index():
        stats = _get_summary_stats(db_reader)
        recent_cves = _get_recent_cves(db_reader, limit=25)
        visualizations = _build_visualizations_catalog(graph_manager)
        default_viz = visualizations[0]["key"] if visualizations else ""
        return render_template(
            "index.html",
            active_page="dashboard",
            current_user=g.current_user,
            auth_token=g.active_token,
            stats=stats,
            recent_cves=recent_cves,
            visualizations=visualizations,
            default_visualization=default_viz,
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
        src = request.get_json(silent=True) if request.method == "POST" else request.args
        src = src or {}

        query_type = str(
            src.get("query_type")
            or src.get("visualization")
            or src.get("graph_key")
            or ""
        ).strip()
        catalog = _build_visualizations_catalog(graph_manager)
        valid_keys = {item["key"] for item in catalog}
        if not query_type and catalog:
            query_type = catalog[0]["key"]
        if query_type not in valid_keys:
            return jsonify({"ok": False, "error": f"Unknown visualization '{query_type}'."}), 400

        window_type = str(src.get("window_type") or src.get("window") or "1-month").strip()
        if window_type not in VALID_WINDOWS:
            return jsonify({"ok": False, "error": f"Invalid window_type '{window_type}'."}), 400

        raw_override = src.get("graph_type")
        graph_type: Optional[str] = None
        if raw_override not in (None, "", "default", "config"):
            graph_type = str(raw_override).strip().lower()
            if graph_type not in VALID_GRAPH_TYPES:
                return jsonify({"ok": False, "error": f"Invalid graph_type '{graph_type}'."}), 400

        raw_smooth = src.get("smooth")
        smooth_val: Optional[int] = None
        if raw_smooth not in (None, "", "default"):
            try:
                smooth_val = int(raw_smooth)
                if smooth_val <= 1:
                    smooth_val = None
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "Smoothing window must be an integer."}), 400

        try:
            with _capture_plotly_figures() as captured_figs:
                raw_result = graph_manager.make_graph(
                    query_type=query_type,
                    window_type=window_type,
                    graph_type=graph_type,
                    smooth=smooth_val,
                )
            title = next((item["title"] for item in catalog if item["key"] == query_type), query_type)
            payload = _extract_graph_payload(raw_result, captured_figs, title)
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
            _log_error(logger, f"Graph generation failed for '{query_type}': {exc}")
            return jsonify({"ok": False, "error": str(exc)}), 500

    @flask_app.route("/settings")
    @login_required
    def settings():
        stats = _get_summary_stats(db_reader)
        return render_template(
            "settings.html",
            active_page="settings",
            current_user=g.current_user,
            auth_token=g.active_token,
            error_message=None,
            db_stats=stats,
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
            _log_info(
                logger,
                f"Sync requested (mode={sync_mode}, sources={sources}) by admin '{admin_username}'.",
            )

            started_sources: list[str] = []
            already_running: list[str] = []
            with _SYNC_LOCK:
                for src_name in sources:
                    existing = _ACTIVE_SYNC_THREADS.get(src_name)
                    if existing and existing.is_alive():
                        already_running.append(src_name)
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
            _log_error(logger, f"Sync failed for admin '{admin_username}': {exc}")
            return jsonify({"ok": False, "error": str(exc)}), 500

    @flask_app.route("/api/sync/status", methods=["GET"])
    @login_required
    def api_sync_status():
        with _SYNC_LOCK:
            running_sources = [k for k, t in _ACTIVE_SYNC_THREADS.items() if t.is_alive()]

        latest_ui_sync = None
        try:
            df = db_reader.run_query(
                "SELECT sync_key, mode, status, records_processed, updated_at FROM sync_status WHERE sync_key = %s ORDER BY id DESC LIMIT 1",
                params=("ui_sync_request",),
            )
            if not df.empty:
                latest_ui_sync = _sanitize_for_json(df.iloc[0].to_dict())
        except Exception:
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


app = create_app()


if __name__ == "__main__":
    ui_cfg = get_ui_config()
    app.run(
        host=ui_cfg["host"],
        port=ui_cfg["port"],
        ssl_context=ui_cfg["ssl_context"],
        debug=ui_cfg["debug"],
    )