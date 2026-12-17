from datetime import date, datetime
import json
import math
import re
from typing import Any, Optional, cast
from ui.config import get_module_logger

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def sanitize_for_json(obj: Any) -> Any:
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
        return {str(k): sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [sanitize_for_json(item) for item in obj]

    tolist_fn = getattr(obj, "tolist", None)
    if callable(tolist_fn):
        return sanitize_for_json(tolist_fn())

    item_fn = getattr(obj, "item", None)
    if callable(item_fn):
        try:
            return sanitize_for_json(item_fn())
        except Exception as exc:
            get_module_logger().log_error(f"Failed calling .item() during JSON sanitization: {exc}")

    isoformat_fn = getattr(obj, "isoformat", None)
    if callable(isoformat_fn):
        try:
            return sanitize_for_json(isoformat_fn())
        except Exception as exc:
            get_module_logger().log_error(f"Failed calling .isoformat() during JSON sanitization: {exc}")

    return _CONTROL_CHARS_RE.sub("", str(obj))


def figure_to_dict(fig_obj: Any) -> Optional[dict[str, Any]]:
    if fig_obj is None:
        return None
    if isinstance(fig_obj, str):
        try:
            parsed = json.loads(fig_obj)
            if isinstance(parsed, dict):
                return sanitize_for_json(parsed)
        except Exception as exc:
            get_module_logger().log_error(f"Failed parsing Plotly figure JSON string: {exc}")
            return None
    to_plotly_json_fn = getattr(fig_obj, "to_plotly_json", None)
    if callable(to_plotly_json_fn):
        return sanitize_for_json(to_plotly_json_fn())
    to_json_method = getattr(fig_obj, "to_json", None)
    if callable(to_json_method):
        raw = to_json_method()
        if isinstance(raw, str):
            try:
                return sanitize_for_json(json.loads(raw))
            except Exception as exc:
                get_module_logger().log_error(f"Failed parsing Plotly figure .to_json() output: {exc}")
                return {"raw_json": sanitize_for_json(raw)}
        return sanitize_for_json(raw)
    return None


def extract_graph_payload(result: Any, fallback_title: str) -> dict[str, Any]:
    if isinstance(result, dict):
        payload = sanitize_for_json(dict(result))
        for fig_key in ("figure", "chart", "plotly"):
            if fig_key in payload and payload[fig_key] is not None:
                converted = figure_to_dict(payload[fig_key])
                if converted is not None:
                    payload[fig_key] = converted
        payload.setdefault("title", fallback_title)
        return payload

    fig_dict = figure_to_dict(cast(Any, result))
    if fig_dict is not None:
        return {"title": fallback_title, "figure": fig_dict}

    if isinstance(result, str):
        stripped = result.strip()
        if stripped.startswith("<"):
            return {"title": fallback_title, "html": result}
        return {"title": fallback_title, "image_url": result}

    return {"title": fallback_title, "value": sanitize_for_json(result)}