import os
from typing import Any, Optional
from modules.logger import log_manager
from modules.project_root import get_project_root

VALID_WINDOWS = ("1-week", "2-week", "3-week", "1-month", "3-month", "6-month", "1-year")
VALID_GRAPH_TYPES = ("bar", "line", "area", "scatter", "histogram")

_MODULE_LOGGER: Optional[log_manager] = None


def get_module_logger() -> log_manager:
    global _MODULE_LOGGER
    if _MODULE_LOGGER is None:
        _MODULE_LOGGER = log_manager()
    return _MODULE_LOGGER


def resolve_cert_path(raw_path: Any, root_dir: Any) -> Optional[str]:
    if not raw_path:
        return None
    val = str(raw_path).strip()
    if not val:
        return None
    candidate = (root_dir / val) if not os.path.isabs(val) else root_dir.__class__(val)
    return str(candidate)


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
                if ui_section.get("host") is not None:
                    cfg["host"] = str(ui_section["host"])
                if ui_section.get("port") is not None:
                    cfg["port"] = int(ui_section["port"])
                cert_path = resolve_cert_path(ui_section.get("ssl_cert"), root_dir)
                key_path = resolve_cert_path(ui_section.get("ssl_key"), root_dir)
                if cert_path or key_path:
                    if not cert_path or not key_path:
                        raise ValueError(
                            "Incomplete TLS configuration in ui.conf: both ssl_cert and ssl_key are required."
                        )
                    cfg["ssl_context"] = (cert_path, key_path)
                elif "ssl_context" in ui_section and ui_section["ssl_context"]:
                    cfg["ssl_context"] = ui_section["ssl_context"]
                if "debug" in ui_section:
                    cfg["debug"] = bool(ui_section["debug"])
                if "allowed_hosts" in ui_section:
                    cfg["allowed_hosts"] = ui_section["allowed_hosts"]
        except Exception as exc:
            get_module_logger().log_error(f"Failed loading UI config from '{ui_conf_path}': {exc}")
            if isinstance(exc, ValueError):
                raise
    return cfg


def parse_host_only(host_or_netloc: str) -> str:
    val = (host_or_netloc or "").strip().lower()
    if not val:
        return ""
    if val.startswith("["):
        end_bracket = val.find("]")
        return val[1:end_bracket] if end_bracket != -1 else val
    return val.split(":", 1)[0]


def get_allowed_hosts(ui_cfg: Optional[dict[str, Any]] = None) -> set[str]:
    allowed = {"127.0.0.1", "localhost", "::1"}
    env_hosts = os.environ.get("NEXUSV_ALLOWED_HOSTS", "")
    for item in env_hosts.split(","):
        parsed = parse_host_only(item)
        if parsed:
            allowed.add(parsed)
    if isinstance(ui_cfg, dict):
        configured_host = parse_host_only(str(ui_cfg.get("host") or ""))
        if configured_host and configured_host not in ("0.0.0.0", "::"):
            allowed.add(configured_host)
        extra_hosts = ui_cfg.get("allowed_hosts")
        if isinstance(extra_hosts, (list, tuple, set)):
            for item in extra_hosts:
                parsed = parse_host_only(str(item))
                if parsed:
                    allowed.add(parsed)
    return allowed