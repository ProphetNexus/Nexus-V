from datetime import datetime, timedelta, timezone
import math
import re
from typing import Any, Optional, cast
from flask import Blueprint, current_app, g, jsonify, render_template, request, send_from_directory
from modules.database.db_reader import DBReader
from orchestrators.graph_orchestrator import Graph_Manager, WINDOW_TIMEDELTAS
from ui.config import VALID_GRAPH_TYPES, VALID_WINDOWS
from ui.security import login_required, safe_log
from ui.serializers import extract_graph_payload, sanitize_for_json

dashboard_bp = Blueprint("dashboard", __name__)
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _services():
    ext = current_app.extensions["nexusv"]
    return ext["db_pool"], ext["db_reader"], ext["graph_manager"], ext["logger"]


def get_summary_stats(db_reader: DBReader) -> dict:
    for q_name in ("summary_stats", "dashboard_stats", "cve_summary"):
        if q_name in db_reader.premade_queries:
            df = db_reader.run_query(q_name)
            if not df.empty:
                return sanitize_for_json(df.iloc[0].to_dict())
    return {}


def get_recent_cves(db_reader: DBReader, limit: int = 25) -> list:
    for q_name in ("recent_cves", "latest_cves", "cves_recent"):
        if q_name in db_reader.premade_queries:
            df = db_reader.run_query(q_name, params=(int(limit),))
            return sanitize_for_json(df.to_dict(orient="records"))
    return []


def resolve_window_bounds(window_type: str) -> tuple[str, str]:
    delta = WINDOW_TIMEDELTAS.get(window_type, timedelta(days=30))
    end_dt = datetime.now(timezone.utc).replace(tzinfo=None)
    start_dt = end_dt - delta
    return start_dt.strftime("%Y-%m-%d %H:%M:%S"), end_dt.strftime("%Y-%m-%d %H:%M:%S")


def build_visualizations_catalog(gm: Graph_Manager) -> list[dict[str, Any]]:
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


def build_graphed_cve_query(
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
        where_clauses.append(
            "m.exploitability_score >= 7.0" if query_type == "high_risk_matrix" else "m.exploitability_score > 0.0"
        )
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


@dashboard_bp.route("/favicon.ico")
def favicon():
    return send_from_directory(
        str(current_app.static_folder),
        "favicon.png",
        mimetype="image/png",
    )


@dashboard_bp.route("/")
@login_required
def index():
    _, db_reader, graph_manager, _ = _services()
    visualizations = build_visualizations_catalog(graph_manager)
    return render_template(
        "index.html",
        active_page="dashboard",
        current_user=g.current_user,
        auth_token=g.active_token,
        stats=get_summary_stats(db_reader),
        recent_cves=get_recent_cves(db_reader, limit=25),
        visualizations=visualizations,
        default_visualization=visualizations[0]["key"] if visualizations else "",
        valid_windows=VALID_WINDOWS,
        valid_graph_types=VALID_GRAPH_TYPES,
    )


@dashboard_bp.route("/api/visualizations", methods=["GET"])
@login_required
def api_visualizations():
    _, _, graph_manager, _ = _services()
    return jsonify(
        {
            "ok": True,
            "visualizations": build_visualizations_catalog(graph_manager),
            "windows": list(VALID_WINDOWS),
            "graph_types": list(VALID_GRAPH_TYPES),
        }
    )


@dashboard_bp.route("/api/graph", methods=["GET", "POST"])
@login_required
def api_graph():
    _, _, graph_manager, logger = _services()
    src = (request.get_json(silent=True) if request.method == "POST" else request.args) or {}
    query_type = str(src.get("query_type") or src.get("visualization") or src.get("graph_key") or "").strip()
    catalog = build_visualizations_catalog(graph_manager)
    valid_keys = {item["key"] for item in catalog}
    if not query_type and catalog:
        query_type = catalog[0]["key"]
    if query_type not in valid_keys:
        logger.log_error(f"Invalid visualization requested in /api/graph: '{safe_log(query_type)}'.")
        return jsonify({"ok": False, "error": f"Unknown visualization '{query_type}'."}), 400

    window_type = str(src.get("window_type") or src.get("window") or "1-month").strip()
    if window_type not in VALID_WINDOWS:
        logger.log_error(f"Invalid window_type requested in /api/graph: '{safe_log(window_type)}'.")
        return jsonify({"ok": False, "error": f"Invalid window_type '{window_type}'."}), 400

    raw_override = src.get("graph_type")
    graph_type: Optional[str] = None
    if raw_override not in (None, "", "default", "config"):
        graph_type = str(raw_override).strip().lower()
        if graph_type not in VALID_GRAPH_TYPES:
            logger.log_error(f"Invalid graph_type override requested in /api/graph: '{safe_log(graph_type)}'.")
            return jsonify({"ok": False, "error": f"Invalid graph_type '{graph_type}'."}), 400

    raw_smooth = src.get("smooth")
    smooth_val: Optional[int] = None
    if raw_smooth not in (None, "", "default"):
        try:
            smooth_val = int(raw_smooth)
            if smooth_val <= 1:
                smooth_val = None
        except (TypeError, ValueError) as exc:
            logger.log_error(f"Invalid smoothing window '{safe_log(raw_smooth)}' in /api/graph: {safe_log(exc)}")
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
        payload = extract_graph_payload(raw_result, title)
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
        logger.log_error(f"Graph generation failed for '{safe_log(query_type)}': {safe_log(exc)}")
        return jsonify({"ok": False, "error": "Failed to generate graph."}), 500


@dashboard_bp.route("/api/graph/cves", methods=["GET"])
@login_required
def api_graph_cves():
    db_pool, _, graph_manager, logger = _services()
    query_type = str(request.args.get("query_type") or "").strip()
    catalog = build_visualizations_catalog(graph_manager)
    valid_keys = {item["key"] for item in catalog}
    if not query_type and catalog:
        query_type = catalog[0]["key"]
    if query_type not in valid_keys:
        logger.log_error(f"Invalid visualization requested in /api/graph/cves: '{safe_log(query_type)}'.")
        return jsonify({"ok": False, "error": f"Unknown visualization '{query_type}'."}), 400

    window_type = str(request.args.get("window_type") or "1-month").strip()
    if window_type not in VALID_WINDOWS:
        logger.log_error(f"Invalid window_type requested in /api/graph/cves: '{safe_log(window_type)}'.")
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

    start_date, end_date = resolve_window_bounds(window_type)
    base_sql, base_params = build_graphed_cve_query(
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
                "items": sanitize_for_json(rows),
            }
        )
    except Exception as exc:
        logger.log_error(f"Failed loading paged CVE records for '{safe_log(query_type)}': {safe_log(exc)}")
        return jsonify({"ok": False, "error": "Failed to query matching CVE records."}), 500


@dashboard_bp.route("/api/cve/<cve_id>/overview", methods=["GET"])
@login_required
def api_cve_overview(cve_id: str):
    _, db_reader, _, logger = _services()
    cleaned_id = (cve_id or "").strip().upper()
    if not _CVE_ID_RE.match(cleaned_id):
        logger.log_error(f"Invalid CVE identifier format requested: '{safe_log(cve_id)}'.")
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
            return cast(list[dict[str, Any]], sanitize_for_json(df.to_dict(orient="records")))

        ov_rows = _run_named("cve_popup_overview", (cleaned_id,))
        if not ov_rows:
            logger.log_error(f"CVE overview lookup miss for '{safe_log(cleaned_id)}'.")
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
        logger.log_error(f"Failed loading CVE overview for '{safe_log(cleaned_id)}': {safe_log(exc)}")
        return jsonify({"ok": False, "error": "Failed to retrieve CVE overview."}), 500