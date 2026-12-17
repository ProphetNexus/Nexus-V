from functools import wraps
from typing import Any
from urllib.parse import urlparse
from flask import current_app, g, jsonify, redirect, render_template, request, url_for
from ui.config import VALID_GRAPH_TYPES, VALID_WINDOWS, parse_host_only


def safe_log(value: Any) -> str:
    """Neutralize control characters and line breaks so untrusted values cannot forge log lines."""
    text = str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\x00", "\\x00")
    )


def is_valid_request_origin(req: Any, allowed_hosts: set[str]) -> bool:
    req_host = parse_host_only(req.headers.get("Host") or req.host or "")
    if not req_host or req_host not in allowed_hosts:
        return False

    origin = (req.headers.get("Origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            return False
        origin_host = parse_host_only(urlparse(origin).netloc)
        if not origin_host or origin_host != req_host or origin_host not in allowed_hosts:
            return False

    if req.method in ("POST", "PUT", "PATCH", "DELETE") and not origin:
        referer = (req.headers.get("Referer") or "").strip()
        if not referer:
            return False
        ref_host = parse_host_only(urlparse(referer).netloc)
        if not ref_host or ref_host != req_host or ref_host not in allowed_hosts:
            return False

    return True


def extract_bearer_token() -> str:
    auth_header = (request.headers.get("Authorization") or "").strip()
    return auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""


def login_required(fn: Any) -> Any:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        logger = current_app.extensions["nexusv"]["logger"]
        if not getattr(g, "current_user", None):
            logger.log_warning(
                f"Unauthenticated access attempt to '{safe_log(request.path)}' from {safe_log(request.remote_addr)}."
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"ok": False, "error": "Authentication required."}), 401
            return redirect(url_for("auth.login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn: Any) -> Any:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        ext = current_app.extensions["nexusv"]
        logger = ext["logger"]
        db_reader = ext["db_reader"]
        graph_manager = ext["graph_manager"]
        user = getattr(g, "current_user", None)
        if not user:
            logger.log_warning(
                f"Unauthenticated admin route access to '{safe_log(request.path)}' from {safe_log(request.remote_addr)}."
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"ok": False, "error": "Authentication required."}), 401
            return redirect(url_for("auth.login", next=request.path))
        if user.get("role") != "admin":
            logger.log_error(
                f"Forbidden admin route access to '{safe_log(request.path)}' by user "
                f"'{safe_log(user.get('username'))}' (role={safe_log(user.get('role'))})."
            )
            if request.path.startswith("/api/") or request.is_json:
                return jsonify({"ok": False, "error": "Admin privileges required."}), 403
            from ui.blueprints.dashboard import build_visualizations_catalog, get_summary_stats
            return render_template(
                "settings.html",
                active_page="settings",
                current_user=user,
                auth_token=g.active_token,
                error_message="Admin privileges are required to perform this action.",
                db_stats=get_summary_stats(db_reader),
                visualizations=build_visualizations_catalog(graph_manager),
                valid_windows=VALID_WINDOWS,
                valid_graph_types=VALID_GRAPH_TYPES,
            ), 403
        return fn(*args, **kwargs)
    return wrapper