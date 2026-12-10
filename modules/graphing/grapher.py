from pathlib import Path
import plotly.express as px
import yaml


class make_graphs:
    def __init__(self, config_path=None):
        # modules/graphing/grapher.py -> parents[2] is project root
        self.root_path = Path(__file__).resolve().parents[2]
        self.config_path = (
            Path(config_path) if config_path else self.root_path / "configs" / "graphs.conf"
        )
        self.config = self._load_config()
        self.data = None

    def _load_config(self) -> dict:
        try:
            if not self.config_path.exists():
                raise FileNotFoundError(f"Config file not found at {self.config_path}")
            with open(self.config_path, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f) or {}
                return loaded.get("graphs", {})
        except Exception as e:
            raise RuntimeError(f"Make_Graph failed to load config from {self.config_path}: {e}")

    def set_data(self, data):
        self.data = data.copy() if data is not None else None

    def get_params(self, query_type):
        params = self.config.get(query_type)
        if params is None:
            raise KeyError(f"Graph parameters for '{query_type}' not found in configuration.")
        return params

    def _existing_cols(self, cols):
        if self.data is None:
            return {}
        return {col: True for col in cols if col in self.data.columns}

    def plot(
        self,
        graph_type,
        x,
        y,
        title,
        x_label,
        y_label,
        smoothing_window=None,
        color=None,
        color_map=None,
    ):
        if self.data is None or self.data.empty:
            raise ValueError("No data provided for plotting.")

        try:
            df = self.data.copy()
            plot_y = y

            if smoothing_window is not None and int(smoothing_window) > 1:
                win = int(smoothing_window)
                if color and color in df.columns:
                    df["Smoothed"] = (
                        df.groupby(color, observed=False)[y]
                        .transform(lambda s: s.rolling(window=win, min_periods=1).mean())
                    )
                else:
                    df["Smoothed"] = df[y].rolling(window=win, min_periods=1).mean()
                plot_y = "Smoothed"

            labels = {x: x_label, y: y_label, plot_y: y_label}
            color_arg = color if (color and color in df.columns) else None
            map_arg = color_map if color_arg else None

            match graph_type:
                case "histogram":
                    fig = px.histogram(
                        df,
                        x=x,
                        y=y,
                        title=title,
                        labels=labels,
                        nbins=10,
                        color=color_arg,
                        color_discrete_map=map_arg,
                    )
                case "line":
                    fig = px.line(
                        df,
                        x=x,
                        y=plot_y,
                        title=title,
                        labels=labels,
                        color=color_arg,
                        color_discrete_map=map_arg,
                    )
                case "bar":
                    fig = px.bar(
                        df,
                        x=x,
                        y=y,
                        title=title,
                        labels=labels,
                        color=color_arg,
                        color_discrete_map=map_arg,
                    )
                case "area":
                    hover_cols = self._existing_cols([x, y, plot_y, color_arg, "Daily Total"])
                    cat_orders = (
                        {"severity": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]}
                        if color_arg == "severity"
                        else None
                    )
                    fig = px.area(
                        df,
                        x=x,
                        y=plot_y,
                        title=title,
                        labels=labels,
                        color=color_arg,
                        color_discrete_map=map_arg,
                        category_orders=cat_orders,
                        hover_data=hover_cols,
                    )
                case "scatter":
                    hover_cols = self._existing_cols(["cve_id", "published", x, y, color_arg])
                    fig = px.scatter(
                        df,
                        x=x,
                        y=y,
                        title=title,
                        labels=labels,
                        color=color_arg,
                        color_discrete_map=map_arg,
                        hover_data=hover_cols,
                    )
                case _:
                    raise ValueError(f"Unknown graph type: {graph_type}")

            fig.show()
        except Exception as e:
            raise RuntimeError(f"Plotting failed for {graph_type}: {e}")