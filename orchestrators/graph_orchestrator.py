from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple
from modules.graphing.grapher import make_graphs
from orchestrators.db_orchestrator import DatabaseManager


DEFAULT_SMOOTHING_WINDOWS = {
    "1-week": 2,
    "2-week": 3,
    "3-week": 4,
    "1-month": 7,
    "3-month": 14,
    "6-month": 21,
    "1-year": 30,
}

WINDOW_TIMEDELTAS = {
    "1-week": timedelta(weeks=1),
    "2-week": timedelta(weeks=2),
    "3-week": timedelta(weeks=3),
    "1-month": timedelta(days=30),
    "3-month": timedelta(days=90),
    "6-month": timedelta(days=180),
    "1-year": timedelta(days=365),
}


class Graph_Manager:
    def __init__(self, config_path=None, db_manager: Optional[DatabaseManager] = None):
        self.db = db_manager if db_manager is not None else DatabaseManager()
        self.grapher = make_graphs(config_path=config_path) if config_path else make_graphs()

    def _resolve_graph_type(self, params: dict, graph_type: Optional[str]) -> str:
        if graph_type:
            return graph_type
        return params.get("graph_type", "line")

    def _resolve_smoothing_window(
        self,
        params: dict,
        window_type: str,
        resolved_type: str,
        smooth: Optional[int],
    ) -> Optional[int]:
        if smooth is not None:
            return smooth

        configured_smooth = params.get("smoothing_window")
        if isinstance(configured_smooth, dict):
            if window_type in configured_smooth:
                return configured_smooth[window_type]
            if "default" in configured_smooth:
                return configured_smooth["default"]
        elif configured_smooth is not None:
            return configured_smooth

        if resolved_type in ("line", "area"):
            return DEFAULT_SMOOTHING_WINDOWS.get(window_type, 7)

        return None

    @staticmethod
    def _resolve_date_range(window_type: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
        if not window_type:
            return None, None
        delta = WINDOW_TIMEDELTAS.get(window_type)
        if delta is None:
            return None, None
        end_dt = datetime.now(timezone.utc).replace(tzinfo=None)
        start_dt = end_dt - delta
        return (
            start_dt.strftime("%Y-%m-%d %H:%M:%S"),
            end_dt.strftime("%Y-%m-%d %H:%M:%S"),
        )

    def make_graph(
        self,
        query_type: str,
        window_type: str = "1-month",
        graph_type: Optional[str] = None,
        smooth: Optional[int] = None,
        return_fig: bool = False,
    ) -> Optional[str]:
        params = self.grapher.get_params(query_type)
        resolved_type = self._resolve_graph_type(params=params, graph_type=graph_type)
        smoothing_window = self._resolve_smoothing_window(
            params=params,
            window_type=window_type,
            resolved_type=resolved_type,
            smooth=smooth,
        )
        start_date, end_date = self._resolve_date_range(window_type)

        df = self.db.get_data(
            query_type,
            start_date=start_date,
            end_date=end_date,
        )
        self.grapher.set_data(df)

        base_title = params.get("title", query_type)
        title = f"{base_title} ({window_type})" if window_type else base_title

        return self.grapher.plot(
            graph_type=resolved_type,
            x=params["x"],
            y=params["y"],
            title=title,
            x_label=params["x_label"],
            y_label=params["y_label"],
            smoothing_window=smoothing_window,
            color=params.get("color"),
            color_map=params.get("color_map"),
            return_fig=return_fig,
        )