from datetime import datetime
from dateutil.relativedelta import relativedelta
from modules.database.db_pool import DatabasePool
from modules.database.db_reader import DBReader
from modules.graphing.grapher import make_graphs
from modules.logger import log_manager


class Graph_Manager:
    def __init__(self):
        self.log = log_manager()
        try:
            self.db_pool = DatabasePool()
            self.db_reader = DBReader(self.db_pool)
            self.grapher = make_graphs()
        except Exception as e:
            self.log.log_critical(f"Graph_Manager failed to initialize: {e}")
            raise

    def get_date_range(self, window_type):
        end_date = datetime.now()

        if window_type.endswith("-week"):
            val = int(window_type.split("-")[0])
            start_date = end_date - relativedelta(weeks=val)
        elif window_type.endswith("-month"):
            val = int(window_type.split("-")[0])
            start_date = end_date - relativedelta(months=val)
        elif window_type.endswith("-year"):
            val = int(window_type.split("-")[0])
            start_date = end_date - relativedelta(years=val)
        else:
            start_date = end_date - relativedelta(months=1)

        return start_date.strftime("%Y-%m-%d %H:%M:%S"), end_date.strftime("%Y-%m-%d %H:%M:%S")

    def _run_graph_query(self, query_type, start_date, end_date):
        if query_type == "mitre_tactic_coverage":
            return self.db_reader.run_query(query_type)
        try:
            return self.db_reader.run_query(query_type, start_date=start_date, end_date=end_date)
        except TypeError:
            return self.db_reader.run_query(query_type)

    def make_graph(self, query_type, window_type="1-month", graph_type=None, smooth=None):
        try:
            start, end = self.get_date_range(window_type)
            data = self._run_graph_query(query_type, start, end)

            if data is None or data.empty:
                self.log.log_warning(f"No data for {query_type} in {window_type} window.")
                return

            self.grapher.set_data(data)
            params = self.grapher.get_params(query_type)

            resolved_graph_type = graph_type or params.get("graph_type", "line")

            resolved_smooth = None
            if resolved_graph_type in ("line", "area"):
                if smooth is not None:
                    raw_smooth = int(smooth)
                elif isinstance(params.get("smoothing_window"), dict):
                    raw_smooth = int(params.get("smoothing_window").get(window_type, 1))
                elif "smoothing_window" in params:
                    raw_smooth = int(params.get("smoothing_window"))
                else:
                    smoothing_map = {
                        "1-week": 1,
                        "2-week": 2,
                        "3-week": 3,
                        "1-month": 3,
                        "3-month": 7,
                        "6-month": 14,
                        "1-year": 30,
                    }
                    raw_smooth = int(smoothing_map.get(window_type, 1))

                if raw_smooth > 1:
                    resolved_smooth = raw_smooth

            base_title = params.get("title")
            if resolved_smooth:
                dynamic_title = f"{base_title} ({window_type} • Smoothed: {resolved_smooth}d)"
            else:
                dynamic_title = f"{base_title} ({window_type})"

            self.grapher.plot(
                graph_type=resolved_graph_type,
                x=params.get("x"),
                y=params.get("y"),
                title=dynamic_title,
                x_label=params.get("x_label"),
                y_label=params.get("y_label"),
                smoothing_window=resolved_smooth,
                color=params.get("color"),
                color_map=params.get("color_map"),
            )
        except Exception as e:
            self.log.log_error(f"Error in make_graph: {e}")