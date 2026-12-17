from pathlib import Path
from typing import Optional
import pandas as pd
import plotly.express as px
import yaml
from modules.project_root import get_project_root


SCORE_RANGE_ORDER = [
    "0.1 - 0.9",
    "1.0 - 1.9",
    "2.0 - 2.9",
    "3.0 - 3.9",
    "4.0 - 4.9",
    "5.0 - 5.9",
    "6.0 - 6.9",
    "7.0 - 7.9",
    "8.0 - 8.9",
    "9.0 - 10.0",
]

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _score_to_range(val) -> str:
    if pd.isna(val):
        return "0.1 - 0.9"
    score = float(val)
    if score >= 9.0:
        return "9.0 - 10.0"
    if score < 1.0:
        return "0.1 - 0.9"
    lower = int(score)
    return f"{lower}.0 - {lower}.9"


def _expand_multi_severity_buckets(
    df: pd.DataFrame, x_col: str, y_col: str, color_col: str
) -> tuple[pd.DataFrame, list[str]]:
    grouped = df.groupby([x_col, color_col], as_index=False, observed=False)[y_col].sum()
    n_sevs = grouped.groupby(x_col, observed=False)[color_col].transform("nunique")

    score_rank = {r: i for i, r in enumerate(SCORE_RANGE_ORDER)}
    sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}

    grouped["_score_ord"] = grouped[x_col].map(lambda v: score_rank.get(v, len(SCORE_RANGE_ORDER)))
    grouped["_sev_ord"] = grouped[color_col].map(lambda v: sev_rank.get(v, len(SEVERITY_ORDER)))
    grouped = grouped.sort_values(["_score_ord", "_sev_ord", x_col, color_col]).drop( # type: ignore
        columns=["_score_ord", "_sev_ord"]
    )

    grouped[x_col] = grouped[x_col].where(
        n_sevs.loc[grouped.index] <= 1,
        grouped[x_col].astype(str) + " (" + grouped[color_col].astype(str) + ")",
    )
    ordered_labels = list(dict.fromkeys(grouped[x_col].tolist()))
    return grouped, ordered_labels


class make_graphs:
    def __init__(self, config_path=None):
        self.root_path = get_project_root(__file__, fallback_parents=2)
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
            raise RuntimeError(f"Make_Graph failed to load config from {self.config_path}: {e}") from e

    def set_data(self, data):
        self.data = data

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
        return_fig: bool = False,
    ) -> Optional[str]:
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
            cat_orders = {"severity": SEVERITY_ORDER} if color_arg == "severity" else {}

            match graph_type:
                case "histogram":
                    fig = px.histogram(
                        df, x=x, y=y, title=title, labels=labels, nbins=10,
                        color=color_arg, color_discrete_map=map_arg,
                    )
                case "line":
                    fig = px.line(
                        df, x=x, y=plot_y, title=title, labels=labels,
                        color=color_arg, color_discrete_map=map_arg,
                    )
                case "bar":
                    if x == "score" and x in df.columns and y in df.columns:
                        df[x] = df[x].map(_score_to_range)
                        if color_arg:
                            df, ordered_labels = _expand_multi_severity_buckets(df, x, y, color_arg)
                            cat_orders[x] = ordered_labels
                        else:
                            df = df.groupby(x, as_index=False, observed=False)[y].sum()
                            present_ranges = [r for r in SCORE_RANGE_ORDER if r in set(df[x])]
                            extra_ranges = [r for r in df[x].unique() if r not in set(present_ranges)]
                            cat_orders[x] = present_ranges + extra_ranges

                    fig = px.bar(
                        df, x=x, y=y, title=title, labels=labels,
                        color=color_arg, color_discrete_map=map_arg,
                        category_orders=cat_orders or None, barmode="relative",
                    )
                    fig.update_xaxes(type="category")
                    fig.update_layout(bargap=0.08, hovermode="x unified")
                case "area":
                    hover_cols = self._existing_cols([x, y, plot_y, color_arg, "Daily Total"])
                    fig = px.area(
                        df, x=x, y=plot_y, title=title, labels=labels,
                        color=color_arg, color_discrete_map=map_arg,
                        category_orders=cat_orders or None, hover_data=hover_cols,
                    )
                case "scatter":
                    hover_cols = self._existing_cols(["cve_id", "published", x, y, color_arg])
                    fig = px.scatter(
                        df, x=x, y=y, title=title, labels=labels,
                        color=color_arg, color_discrete_map=map_arg, hover_data=hover_cols,
                    )
                case _:
                    raise ValueError(f"Unknown graph type: {graph_type}")

            if return_fig:
                return fig.to_json()

            fig.show()
            return None
        except Exception as e:
            raise RuntimeError(f"Plotting failed for {graph_type}: {e}") from e