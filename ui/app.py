import hmac
import os
import ipaddress
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Set, Tuple
from urllib.parse import urlparse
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
DEFAULT_ALLOWED_HOSTS: Tuple[str, ...] = ("localhost", "127.0.0.1", "::1")

_allowed_hosts: Set[str] = set(DEFAULT_ALLOWED_HOSTS)
_allowed_hosts_lock = threading.Lock()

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


def _sanitize_log_value(raw_val: Any, max_len: int = 160) -> str:
    text = str(raw_val) if raw_val is not None else ""
    cleaned = "".join(ch if (ch.isprintable() and ch not in "\r\n") else " " for ch in text)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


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


def _normalize_host_token(raw_host: Any) -> Optional[str]:
    if not isinstance(raw_host, str):
        return None
    token = raw_host.strip().lower()
    if not token:
        return None
    if token.startswith("[") and "]" in token:
        token = token[1 : token.index("]")]
    elif ":" in token and token.count(":") == 1:
        token = token.split(":", 1)[0]
    return token.strip(".") or None


def _configure_allowed_hosts(bind_host: str, raw_allowed_hosts: Any = None) -> None:
    hosts: Set[str] = set(DEFAULT_ALLOWED_HOSTS)
    normalized_bind = _normalize_host_token(bind_host)
    if normalized_bind and normalized_bind not in ("0.0.0.0", "::"):
        hosts.add(normalized_bind)

    if isinstance(raw_allowed_hosts, (list, tuple, set)):
        for entry in raw_allowed_hosts:
            norm = _normalize_host_token(entry)
            if norm:
                hosts.add(norm)
    elif isinstance(raw_allowed_hosts, str):
        for part in raw_allowed_hosts.split(","):
            norm = _normalize_host_token(part)
            if norm:
                hosts.add(norm)

    with _allowed_hosts_lock:
        _allowed_hosts.clear()
        _allowed_hosts.update(hosts)


def _get_allowed_hosts() -> Set[str]:
    with _allowed_hosts_lock:
        return set(_allowed_hosts)


def _is_host_allowed(request_host_header: Optional[str]) -> bool:
    allowed = _get_allowed_hosts()
    if not allowed:
        return False
    req_host = _normalize_host_token(request_host_header)
    if not req_host:
        return False
    if req_host in allowed:
        return True
    try:
        ip_obj = ipaddress.ip_address(req_host)
        for candidate in allowed:
            try:
                if ipaddress.ip_address(candidate) == ip_obj:
                    return True
            except ValueError:
                continue
    except ValueError:
        pass
    return False


def _is_origin_allowed(origin_header: Optional[str]) -> bool:
    if not origin_header:
        return True
    parsed = urlparse(origin_header.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    return _is_host_allowed(parsed.hostname)


_configure_allowed_hosts(DEFAULT_UI_HOST)

_sync_auth_token: Optional[str] = None
_sync_auth_lock = threading.Lock()


def _configure_sync_auth(raw_token: Any = None) -> None:
    token: Optional[str] = None
    if isinstance(raw_token, str) and raw_token.strip():
        token = raw_token.strip()
    elif isinstance(raw_token, (int, float)) and not isinstance(raw_token, bool):
        token = str(raw_token).strip() or None

    if not token:
        env_token = os.environ.get("NEXUSV_SYNC_TOKEN", "").strip()
        if env_token:
            token = env_token

    with _sync_auth_lock:
        _sync_auth_token = token


def _extract_request_token() -> Optional[str]:
    header_token = request.headers.get("X-NexusV-Sync-Token")
    if isinstance(header_token, str) and header_token.strip():
        return header_token.strip()

    auth_header = request.headers.get("Authorization")
    if isinstance(auth_header, str) and auth_header.strip():
        parts = auth_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()

    return None


def _authorize_sync_request() -> Tuple[bool, int, str]:
    with _sync_auth_lock:
        expected = _sync_auth_token

    if not expected:
        return False, 503, "Sync authentication token is not configured."

    provided = _extract_request_token()
    if not provided:
        return False, 401, "Authentication required for sync endpoint."

    if not hmac.compare_digest(provided, expected):
        return False, 403, "Invalid sync authentication credentials."

    return True, 200, ""


_configure_sync_auth()

app = Flask(
    __name__,
    template_folder=str(UI_DIR / "templates"),
    static_folder=str(UI_DIR / "static"),
)


@app.before_request  # type: ignore[misc]
def _enforce_host_and_origin():
    if not _is_host_allowed(request.headers.get("Host") or request.host):
        return jsonify({"error": "Invalid Host header."}), 400
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("Origin")
        if origin and not _is_origin_allowed(origin):
            return jsonify({"error": "Cross-origin request rejected."}), 403
    return None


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
    raw_allowed_hosts: Any = None
    raw_sync_token: Any = None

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
                raw_allowed_hosts = ui_cfg.get("allowed_hosts")
                raw_sync_token = ui_cfg.get("sync_api_token")

                cert_path = _resolve_cert_path(ui_cfg.get("ssl_cert"), root)
                key_path = _resolve_cert_path(ui_cfg.get("ssl_key"), root)

                if cert_path or key_path:
                    if not cert_path or not key_path:
                        raise ValueError(
                            "Incomplete TLS configuration in ui.conf: both ssl_cert and ssl_key are required when TLS is configured."
                        )
                    if not cert_path.exists() or not key_path.exists():
                        raise ValueError(
                            f"TLS cert or key file not found (cert={cert_path}, key={key_path}). Cannot start without TLS."
                        )
                    ssl_context = (str(cert_path), str(key_path))
        except ValueError:
            raise
        except Exception as e:
            logger.log_error(f"Failed to load UI config from {target_path}: {e}")
            raise ValueError(f"Invalid UI configuration in {target_path}.") from e

    _configure_allowed_hosts(host, raw_allowed_hosts=raw_allowed_hosts)
    _configure_sync_auth(raw_sync_token)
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
        safe_query = _sanitize_log_value(query_type)
        safe_window = _sanitize_log_value(window_type)
        safe_err = _sanitize_log_value(e)
        logger.log_error(
            f"Graph API error for query_type={safe_query!r} window={safe_window!r}: {safe_err}"
        )
        return jsonify({"error": "Failed to generate chart."}), 500


@app.route("/api/sync", methods=["POST"])
def api_sync():
    authorized, status_code, auth_error = _authorize_sync_request()
    if not authorized:
        return jsonify({"error": auth_error}), status_code

    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json."}), 415

    origin = request.headers.get("Origin")
    if origin and not _is_origin_allowed(origin):
        return jsonify({"error": "Cross-origin request rejected."}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400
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