import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
import yaml
from flask import Flask, jsonify, render_template, request

UI_DIR = Path(__file__).resolve().parent
if str(UI_DIR.parent) not in sys.path:
    sys.path.insert(0, str(UI_DIR.parent))

from modules.project_root import get_project_root

ROOT_DIR = get_project_root(__file__, fallback_parents=1)
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from modules.logger import log_manager
from orchestrators.api_orchestrator import APIManager
from orchestrators.graph_orchestrator import Graph_Manager

VALID_GRAPH_TYPES = ("bar", "line", "area", "scatter", "histogram")
DEFAULT_UI_HOST = "127.0.0.1"
DEFAULT_UI_PORT = 5000
DEFAULT_UI_DEBUG = False

app = Flask(
    __name__,
    template_folder=str(UI_DIR / "templates"),
    static_folder=str(UI_DIR / "static"),
)

_sync_lock = threading.Lock()
_sync_state: Dict[str, Any] = {
    "running": False,
    "status": "idle",
    "message": "No sync job has run yet during this session.",
    "mode": None,
    "sync_nvd": False,
    "sync_mitre": False,
    "records_processed": 0,
    "started_at": None,
    "finished_at": None,
    "error": None,
}


def _parse_bool(raw_val: Any, default: bool = False) -> bool:
    if isinstance(raw_val, bool):
        return raw_val
    if isinstance(raw_val, (int, float)):
        return bool(raw_val)
    if isinstance(raw_val, str):
        normalized = raw_val.strip().lower()
        if normalized in ("1", "true", "yes", "on"):
            return True
        if normalized in ("0", "false", "no", "off", ""):
            return False
    return default


def _resolve_cert_path(raw_path: Any, root: Path) -> Optional[Path]:
    if not isinstance(raw_path, str):
        return None
    cleaned = raw_path.strip()
    if not cleaned:
        return None
    candidate = Path(cleaned)
    if not candidate.is_absolute():
        candidate = root / candidate
    return candidate.resolve()


def get_ui_config(
    config_path: Optional[Path] = None,
) -> Tuple[str, int, Optional[Tuple[str, str]], bool]:
    logger = log_manager()
    root = get_project_root(__file__, fallback_parents=1)
    target_path = Path(config_path) if config_path else root / "configs" / "ui.conf"

    host = DEFAULT_UI_HOST
    port = DEFAULT_UI_PORT
    debug = DEFAULT_UI_DEBUG
    ssl_context: Optional[Tuple[str, str]] = None

    if target_path.exists():
        try:
            with open(target_path, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f) or {}
            ui_cfg = loaded.get("ui", {}) if isinstance(loaded, dict) else {}
            if isinstance(ui_cfg, dict):
                raw_host = ui_cfg.get("host")
                if isinstance(raw_host, str) and raw_host.strip():
                    host = raw_host.strip()

                raw_port = ui_cfg.get("port")
                if raw_port is not None and str(raw_port).strip() != "":
                    parsed_port = int(raw_port)
                    if 1 <= parsed_port <= 65535:
                        port = parsed_port

                debug = _parse_bool(ui_cfg.get("debug"), default=DEFAULT_UI_DEBUG)

                cert_path = _resolve_cert_path(ui_cfg.get("ssl_cert"), root)
                key_path = _resolve_cert_path(ui_cfg.get("ssl_key"), root)

                if cert_path or key_path:
                    if not cert_path or not key_path:
                        logger.log_warning(
                            "Incomplete TLS configuration in ui.conf: both ssl_cert and ssl_key are required. Falling back to HTTP."
                        )
                    elif not cert_path.exists() or not key_path.exists():
                        logger.log_warning(
                            f"TLS cert or key file not found (cert={cert_path}, key={key_path}). Falling back to HTTP."
                        )
                    else:
                        ssl_context = (str(cert_path), str(key_path))
        except Exception as e:
            logger.log_warning(f"Failed to load UI config from {target_path}: {e}")
            debug = DEFAULT_UI_DEBUG

    return host, port, ssl_context, debug


def _update_sync_state(**kwargs: Any) -> None:
    with _sync_lock:
        _sync_state.update(kwargs)


def _get_sync_state() -> Dict[str, Any]:
    with _sync_lock:
        return dict(_sync_state)


def _execute_sync_job(
    sync_nvd: bool,
    sync_mitre: bool,
    mode: str,
    days: Optional[int],
    use_last_sync: bool,
) -> None:
    logger = log_manager()
    manager: Optional[APIManager] = None
    processed = 0
    try:
        manager = APIManager()

        if sync_mitre:
            _update_sync_state(message="Syncing MITRE ATT&CK matrices...")
            manager.run_mitre_sync()

        if sync_nvd:
            _update_sync_state(message=f"Syncing NVD CVEs (mode={mode})...")
            processed = manager.run_nvd_sync(
                mode=mode,
                days=days,
                use_last_sync=use_last_sync,
            )

        finished = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        _update_sync_state(
            running=False,
            status="completed",
            message=f"Sync completed. CVE records processed: {processed}.",
            records_processed=processed,
            finished_at=finished,
            error=None,
        )
    except Exception as e:
        finished = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        current_count = getattr(manager, "last_nvd_processed", processed) if manager else processed
        logger.log_error(f"UI Sync Job Failed: {e}")
        _update_sync_state(
            running=False,
            status="failed",
            message="Database sync failed. Check server logs for details.",
            records_processed=max(processed, current_count),
            finished_at=finished,
            error="Database sync failed.",
        )
    finally:
        if manager is not None:
            manager.close()


@app.route("/")
def index():
    gm = Graph_Manager()
    graphs = [
        {
            "key": key,
            "title": cfg.get("title", key),
            "default_type": cfg.get("graph_type", "line"),
        }
        for key, cfg in gm.grapher.config.items()
    ]
    return render_template(
        "index.html",
        active_page="dashboard",
        graphs=graphs,
        graph_types=VALID_GRAPH_TYPES,
    )


@app.route("/settings")
def settings():
    return render_template(
        "settings.html",
        active_page="settings",
        sync_state=_get_sync_state(),
    )


@app.route("/api/graph")
def api_graph():
    logger = log_manager()
    query_type = request.args.get("query_type", "cve_score_distribution")
    window_type = request.args.get("window_type", "1-month")
    raw_graph_type = (request.args.get("graph_type") or "").strip().lower()
    graph_type = raw_graph_type if raw_graph_type in VALID_GRAPH_TYPES else None

    smooth_raw = (request.args.get("smooth") or "").strip()
    smooth: Optional[int] = None
    if smooth_raw:
        try:
            parsed_smooth = int(smooth_raw)
            if parsed_smooth > 0:
                smooth = parsed_smooth
        except ValueError:
            return jsonify({"error": "Smoothing window must be a positive integer."}), 400

    try:
        gm = Graph_Manager()
        fig_json = gm.make_graph(
            query_type=query_type,
            window_type=window_type,
            graph_type=graph_type,
            smooth=smooth,
            return_fig=True,
        )
        return jsonify({"fig": fig_json})
    except Exception as e:
        logger.log_error(f"Graph API error for query_type='{query_type}': {e}")
        return jsonify({"error": "Failed to generate chart."}), 500


@app.route("/api/sync", methods=["POST"])
def api_sync():
    data = request.get_json(silent=True) or {}
    sync_nvd = bool(data.get("sync_nvd", True))
    sync_mitre = bool(data.get("sync_mitre", False))
    mode = str(data.get("mode", "lastmod")).strip().lower()
    if mode not in ("lastmod", "full"):
        return jsonify({"error": "Invalid sync mode. Use 'lastmod' or 'full'."}), 400

    if not sync_nvd and not sync_mitre:
        return jsonify({"error": "Select at least one data source (NVD CVEs or MITRE ATT&CK)."}), 400

    days_raw = data.get("days")
    days: Optional[int] = None
    if days_raw not in (None, "", False):
        try:
            days_val = int(days_raw)
            if days_val <= 0:
                return jsonify({"error": "Lookback days must be greater than 0."}), 400
            days = days_val
        except (TypeError, ValueError):
            return jsonify({"error": "Lookback days must be a valid number."}), 400

    use_last_sync = (mode == "lastmod") and (days is None)

    with _sync_lock:
        if _sync_state["running"]:
            return jsonify({"error": "A database sync is already running.", "state": dict(_sync_state)}), 409

        started = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        _sync_state.update(
            {
                "running": True,
                "status": "running",
                "message": "Starting sync job...",
                "mode": mode,
                "sync_nvd": sync_nvd,
                "sync_mitre": sync_mitre,
                "records_processed": 0,
                "started_at": started,
                "finished_at": None,
                "error": None,
            }
        )

    worker = threading.Thread(
        target=_execute_sync_job,
        args=(sync_nvd, sync_mitre, mode, days, use_last_sync),
        daemon=True,
    )
    worker.start()

    return jsonify({"status": "started", "state": _get_sync_state()}), 202


@app.route("/api/sync/status")
def api_sync_status():
    return jsonify(_get_sync_state())


if __name__ == "__main__":
    ui_host, ui_port, ui_ssl_context, ui_debug = get_ui_config()
    app.run(
        host=ui_host,
        port=ui_port,
        ssl_context=ui_ssl_context,
        debug=ui_debug,
        use_reloader=ui_debug,
    )