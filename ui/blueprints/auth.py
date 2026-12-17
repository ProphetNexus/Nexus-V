from flask import Blueprint, current_app, g, jsonify, redirect, render_template, request, session, url_for
from ui.security import safe_log

auth_bp = Blueprint("auth", __name__)


def _services():
    ext = current_app.extensions["nexusv"]
    return ext["auth_manager"], ext["logger"]


@auth_bp.route("/setup", methods=["GET", "POST"])
def setup_admin():
    auth_manager, logger = _services()
    if not auth_manager.needs_initial_admin():
        return redirect(url_for("auth.login"))

    error_msg = None
    submitted_username = ""
    if request.method == "POST":
        submitted_username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        if password != confirm_password:
            error_msg = "Passwords do not match."
            logger.log_error(f"Initial admin setup failed for '{safe_log(submitted_username)}': passwords do not match.")
        else:
            try:
                auth_manager.create_initial_admin(submitted_username, password)
                auth_result = auth_manager.authenticate_and_issue_token(submitted_username, password)
                if auth_result:
                    session.clear()
                    session.permanent = True
                    session["auth_token"] = auth_result["token"]
                    session["username"] = auth_result["username"]
                    session["role"] = auth_result["role"]
                logger.log_info(f"Initial admin account '{safe_log(submitted_username)}' created.")
                return redirect(url_for("dashboard.index"))
            except ValueError as exc:
                error_msg = "Unable to create admin account with the provided details."
                logger.log_error(f"Initial admin setup validation error for '{safe_log(submitted_username)}': {safe_log(exc)}")
            except Exception as exc:
                error_msg = "Failed to create initial admin account due to an internal error."
                logger.log_error(f"Initial admin setup failed for '{safe_log(submitted_username)}': {safe_log(exc)}")

    return render_template("setup_admin.html", error_message=error_msg, username=submitted_username)


@auth_bp.route("/api/setup-admin", methods=["POST"])
def api_setup_admin():
    auth_manager, logger = _services()
    if not auth_manager.needs_initial_admin():
        logger.log_error("API initial admin setup rejected: initial admin already exists.")
        return jsonify({"ok": False, "error": "Initial admin already exists."}), 409

    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    password = payload.get("password") or ""
    confirm_password = payload.get("confirm_password")
    if confirm_password is not None and password != confirm_password:
        logger.log_error(f"API initial admin setup failed for '{safe_log(username)}': passwords do not match.")
        return jsonify({"ok": False, "error": "Passwords do not match."}), 400

    try:
        user_id = auth_manager.create_initial_admin(username, password)
        auth_result = auth_manager.authenticate_and_issue_token(username, password)
        if auth_result:
            session.clear()
            session.permanent = True
            session["auth_token"] = auth_result["token"]
            session["username"] = auth_result["username"]
            session["role"] = auth_result["role"]
        logger.log_info(f"Initial admin account '{safe_log(username)}' created via API.")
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
        logger.log_error(f"API initial admin setup validation error for '{safe_log(username)}': {safe_log(exc)}")
        return jsonify({"ok": False, "error": "Invalid admin account parameters."}), 400
    except Exception as exc:
        logger.log_error(f"API initial admin setup failed for '{safe_log(username)}': {safe_log(exc)}")
        return jsonify({"ok": False, "error": "Failed to create initial admin account."}), 500


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    auth_manager, logger = _services()
    if auth_manager.needs_initial_admin():
        return redirect(url_for("auth.setup_admin"))
    if getattr(g, "current_user", None):
        return redirect(url_for("dashboard.index"))

    error_msg = None
    dashboard_url = url_for("dashboard.index")

    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        try:
            auth_result = auth_manager.authenticate_and_issue_token(username, password)
        except Exception as exc:
            logger.log_error(f"Authentication error for user '{safe_log(username)}': {safe_log(exc)}")
            auth_result = None

        if auth_result:
            session.clear()
            session.permanent = True
            session["auth_token"] = auth_result["token"]
            session["username"] = auth_result["username"]
            session["role"] = auth_result["role"]
            logger.log_info(
                f"User '{safe_log(auth_result['username'])}' (role={safe_log(auth_result['role'])}) logged in."
            )
            return redirect(dashboard_url)

        error_msg = "Invalid username or password."
        logger.log_error(
            f"Failed login attempt for username '{safe_log(username)}' from {safe_log(request.remote_addr)}."
        )

    return render_template("login.html", error_message=error_msg, next_url=dashboard_url)


@auth_bp.route("/logout", methods=["POST", "GET"])
def logout():
    auth_manager, logger = _services()
    token_to_revoke = getattr(g, "active_token", None) or session.get("auth_token")
    username_for_log = session.get("username") or (getattr(g, "current_user", None) or {}).get("username") or "unknown"
    if token_to_revoke:
        try:
            auth_manager.revoke_token(token_to_revoke)
        except Exception as exc:
            logger.log_error(f"Failed revoking token on logout for '{safe_log(username_for_log)}': {safe_log(exc)}")
    session.clear()
    logger.log_info(f"User '{safe_log(username_for_log)}' logged out.")
    return redirect(url_for("auth.login"))