from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import pandas as pd
from modules.database.db_filler import Upsert
from modules.database.db_pool import DatabasePool
from modules.database.db_reader import DBReader
from modules.logger import log_manager


class DatabaseManager:
    def __init__(
        self,
        db_pool: Optional[DatabasePool] = None,
        queries_config_path: Optional[Path] = None,
    ):
        self.logger = log_manager()
        self._owns_pool = db_pool is None
        self.pool = db_pool if db_pool is not None else DatabasePool()
        self.reader = DBReader(db_pool=self.pool, config_path=queries_config_path)
        self.filler = Upsert(self.pool)

    def list_queries(self) -> List[str]:
        return self.reader.list_queries()

    def get_data(
        self,
        query_name: str,
        params: Optional[Tuple[Any, ...]] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ) -> pd.DataFrame:
        return self.reader.run_query(
            query_type=query_name,
            params=params,
            start_date=start_date,
            end_date=end_date,
        )

    def get_last_sync(self, sync_key: str = "nvd_cves") -> Optional[datetime]:
        return self.filler.get_last_sync(sync_key=sync_key)

    def record_sync(
        self,
        sync_key: str,
        mode: str,
        status: str,
        records_processed: int = 0,
        last_window_end: Optional[datetime] = None,
    ) -> None:
        self.filler.record_sync(
            sync_key=sync_key,
            mode=mode,
            status=status,
            records_processed=records_processed,
            last_window_end=last_window_end,
        )

    def save_nvd_batch(self, batch_data: Dict[str, List[tuple]]) -> None:
        self.filler.process_and_save(batch_data)

    def save_mitre_framework(self, data: Dict[str, List[tuple]]) -> None:
        self.filler.save_mitre_framework(data)

    def close(self, force_close_shared_pool: bool = False) -> None:
        if not self._owns_pool and not force_close_shared_pool:
            return
        pool_obj = getattr(self.pool, "pool", None)
        if pool_obj is not None and hasattr(pool_obj, "close"):
            try:
                pool_obj.close()
            except Exception:
                pass
