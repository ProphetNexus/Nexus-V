import re
import yaml
import pandas as pd
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from modules.database.db_pool import DatabasePool
from modules.logger import log_manager
from modules.project_root import get_project_root


_UNESCAPED_PCT_RE = re.compile(r"(?<!%)%(?![s%])")


class DBReader:
    def __init__(self, db_pool: Optional[DatabasePool] = None, config_path: Optional[Path] = None):
        self.logger = log_manager()
        self.db_pool = db_pool if db_pool is not None else DatabasePool()
        self.root_path = get_project_root(__file__, fallback_parents=2)
        self.config_path = Path(config_path) if config_path else self.root_path / "configs" / "queries.conf"
        self.premade_queries: Dict[str, str] = self._load_queries()

    def _load_queries(self) -> Dict[str, str]:
        try:
            if not self.config_path.exists():
                raise FileNotFoundError(f"Queries config file not found at {self.config_path}")
            with open(self.config_path, "r", encoding="utf-8") as f:
                loaded = yaml.safe_load(f) or {}
            queries = loaded.get("queries", {})
            if not isinstance(queries, dict) or not queries:
                raise ValueError(f"No valid 'queries' mapping found in {self.config_path}")
            return {str(k): str(v).strip() for k, v in queries.items() if isinstance(v, str) and v.strip()}
        except Exception as e:
            self.logger.log_error(f"Failed to load queries from {self.config_path}: {e}")
            raise RuntimeError(f"DBReader failed to load queries from {self.config_path}: {e}") from e

    def list_queries(self) -> List[str]:
        return list(self.premade_queries.keys())

    @staticmethod
    def _build_params(
        query: str,
        params: Optional[Tuple[Any, ...]] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ) -> Tuple[Any, ...]:
        if params is not None:
            return params
        placeholder_count = len(re.findall(r"(?<!%)%s", query))
        if placeholder_count == 0:
            return ()
        if start_date is not None and end_date is not None:
            if placeholder_count == 1:
                return (start_date,)
            return (start_date, end_date) * (placeholder_count // 2) + ((start_date,) if placeholder_count % 2 else ())
        if start_date is not None:
            return (start_date,) * placeholder_count
        return ()

    def run_query(
        self,
        query_type: str,
        params: Optional[Tuple[Any, ...]] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ) -> pd.DataFrame:
        if query_type not in self.premade_queries:
            raise KeyError(f"SQL query '{query_type}' not found in {self.config_path}")

        raw_query = self.premade_queries[query_type]
        escaped_query = _UNESCAPED_PCT_RE.sub("%%", raw_query)
        bound_params = self._build_params(escaped_query, params=params, start_date=start_date, end_date=end_date)

        conn = None
        cursor = None
        try:
            conn = self.db_pool.get_connection()
            cursor = conn.cursor()
            cursor.execute(escaped_query, bound_params)
            rows = cursor.fetchall()
            columns = [desc[0] for desc in cursor.description] if cursor.description else []
            return pd.DataFrame(rows, columns=columns)
        except Exception as e:
            self.logger.log_error(f"Execution of SQL query '{query_type}' failed: {e}")
            raise RuntimeError(f"Execution of SQL query '{query_type}' failed: {e}") from e
        finally:
            if cursor is not None:
                try:
                    cursor.close()
                except Exception:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
