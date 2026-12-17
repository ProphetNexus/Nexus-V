import threading
from flask import Blueprint, current_app, g, jsonify, render_template, request
from modules.database.db_filler import Upsert
from modules.database.db_pool import DatabasePool
from modules.logger import log_manager
from orchestrators.api_orchestrator import APIManager
from orchestrators.db_orchestrator import DatabaseManager
from ui.blueprints.dashboard import build_visualizations_catalog, get_summary_stats
from ui.config import VALID_GRAPH_TYPES, VALID_WINDOWS
from ui.security import admin_required, login_required, safe_log
from ui.serializers import sanitize_for_json

admin_sync_bp = Blueprint("admin_sync", __name__)
_SYNC_LOCK = threading.Lock()
_ACTIVE_SYNC_THREADS: dict[str, threading.Thread] = {}


def _services():
    ext = current_app.extensions["nexusv"]
    return ext["db_pool"], ext["db_reader"], ext["upsert_manager"], ext["graph_manager"], ext["logger"]


def invoke_source_sync(db_pool: DatabasePool, source: str, sync_mode: str) -> int:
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


def run_sync_worker(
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
        processed = invoke_source_sync(db_pool=db_pool, source=source, sync_mode=sync_mode)
        upsert_manager.record_sync(sync_key=sync_key, mode=mode_label, status="completed", records_processed=processed)
        upsert_manager.record_sync(
            sync_key="ui_sync_request", mode=mode_label, status="completed", records_processed=processed
        )
        logger.log_info(
            f"Sync completed (source={safe_log(source)}, mode={safe_log(sync_mode)}, "
            f"records_processed={safe_log(processed)}, triggered_by='{safe_log(triggered_by)}')."
        )
    except Exception as exc:
        for key in (sync_key, "ui_sync_request"):
            try:
                upsert_manager.record_sync(sync_key=key, mode=mode_label, status="failed", records_processed=0)
            except Exception as record_exc:
                logger.log_error(f"Failed recording failure sync state for '{safe_log(key)}': {safe_log(record_exc)}")
        logger.log_error(
            f"Sync failed (source={safe_log(source)}, mode={safe_log(sync_mode)}, "
            f"triggered_by='{safe_log(triggered_by)}'): {safe_log(exc)}"
        )
    finally:
        with _SYNC_LOCK:
            _ACTIVE_SYNC_THREADS.pop(source, None)


@admin_sync_bp.route("/settings")
@login_required
def settings():
    _, db_reader, _, graph_manager, _ = _services()
    return render_template(
        "settings.html",
        active_page="settings",
        current_user=g.current_user,
        auth_token=g.active_token,
        error_message=None,
        db_stats=get_summary_stats(db_reader),
        visualizations=build_visualizations_catalog(graph_manager),
        valid_windows=VALID_WINDOWS,
        valid_graph_types=VALID_GRAPH_TYPES,
    )


@admin_sync_bp.route("/api/sync", methods=["POST"])
@admin_required
def api_sync():
    db_pool, _, upsert_manager, _, logger = _services()
    if not request.is_json:
        logger.log_warning(f"Rejected non-JSON POST to /api/sync from {safe_log(request.remote_addr)}.")
        return jsonify({"ok": False, "error": "Content-Type must be application/json."}), 415
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        logger.log_warning(f"Rejected malformed JSON payload on /api/sync from {safe_log(request.remote_addr)}.")
        return jsonify({"ok": False, "error": "Invalid JSON object payload."}), 400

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
        logger.log_info(
            f"Sync requested (mode={safe_log(sync_mode)}, sources={safe_log(sources)}) "
            f"by admin '{safe_log(admin_username)}'."
        )

        started_sources: list[str] = []
        already_running: list[str] = []
        with _SYNC_LOCK:
            for src_name in sources:
                existing = _ACTIVE_SYNC_THREADS.get(src_name)
                if existing and existing.is_alive():
                    already_running.append(src_name)
                    logger.log_warning(f"Sync skipped for '{safe_log(src_name)}': already running.")
                    continue
                t = threading.Thread(
                    target=run_sync_worker,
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
        logger.log_error(f"Sync failed for admin '{safe_log(admin_username)}': {safe_log(exc)}")
        return jsonify({"ok": False, "error": "Failed to start sync job."}), 500


@admin_sync_bp.route("/api/sync/status", methods=["GET"])
@login_required
def api_sync_status():
    db_pool, _, _, _, logger = _services()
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
                    latest_ui_sync = sanitize_for_json(
                        {
                            "sync_key": row[0],
                            "mode": row[1],
                            "status": row[2],
                            "records_processed": row[3],
                            "updated_at": row[4],
                        }
                    )
    except Exception as exc:
        logger.log_error(f"Failed querying sync_state in /api/sync/status: {safe_log(exc)}")
        latest_ui_sync = None

    return jsonify(
        {
            "ok": True,
            "running": len(running_sources) > 0,
            "running_sources": running_sources,
            "latest": latest_ui_sync,
        }
    )