from datetime import datetime
from dateutil.relativedelta import relativedelta
from modules.ingestion.database.db_pool import DatabasePool
from modules.ingestion.database.db_reader import DBReader
from modules.graphing.grapher import Make_Graph
from modules.logger import log_manager

class Graph_Manager:

    def __init__(self):
        self.log = log_manager()
        try:
            self.db_pool = DatabasePool()
            self.db_reader = DBReader(self.db_pool)
            self.grapher = Make_Graph()
        except Exception as e:
            self.log.log_critical(f"Graph_Manager failed to initialize: {e}")
            raise


    def get_date_range(self, window_type):
        end_date = datetime.now()
        mapping = {
            "1-month": 1, 
            "3-month": 3, 
            "6-month": 6, 
            "1-year": 12
        }
        months = mapping.get(window_type, 1)
        start_date = end_date - relativedelta(months=months)
        return start_date.strftime('%Y-%m-%d %H:%M:%S'), end_date.strftime('%Y-%m-%d %H:%M:%S')


    def make_graph(self, query_type, window_type='1-month', graph_type=None, smooth=None):
            try:
                start, end = self.get_date_range(window_type)
                data = self.db_reader.run_query(query_type, start_date=start, end_date=end)
                
                if data is None or data.empty:
                    self.log.log_warning(f"No data for {query_type} in {window_type} window.")
                    return

                self.grapher.set_data(data)
                params = self.grapher.get_params(query_type)
                
                resolved_graph_type = graph_type or params.get('graph_type', 'line')
                
                # Resolve the smoothing window value first
                if smooth is not None:
                    resolved_smooth = smooth
                elif isinstance(params.get('smoothing_window'), dict):
                    resolved_smooth = params.get('smoothing_window').get(window_type, 5)
                elif 'smoothing_window' in params:
                    resolved_smooth = params.get('smoothing_window')
                else:
                    smoothing_map = {
                        '1-month': 3,
                        '3-month': 7,
                        '6-month': 14,
                        '1-year': 30
                    }
                    resolved_smooth = smoothing_map.get(window_type, 5)

                # Build a dynamic title that includes both the window type and smoothing value
                base_title = params.get('title')
                if resolved_smooth:
                    dynamic_title = f"{base_title} ({window_type} • Smoothed: {resolved_smooth}d)"
                else:
                    dynamic_title = f"{base_title} ({window_type})"

                self.grapher.plot(
                    graph_type=resolved_graph_type,
                    x=params.get('x'),
                    y=params.get('y'),
                    title=dynamic_title,
                    x_label=params.get('x_label'),
                    y_label=params.get('y_label'),
                    smoothing_window=resolved_smooth,
                    color=params.get('color'),
                    color_map=params.get('color_map')
                )
            except Exception as e:
                self.log.log_error(f"Error in make_graph: {e}")