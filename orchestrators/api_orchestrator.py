import time
from datetime import datetime, timezone, timedelta
from typing import Optional
from modules.api.pullers.nvd_puller import nvd_puller
from modules.api.processors.nvd_processor import nvd_processor
from modules.api.pullers.mitre_puller import mitre_puller
from modules.api.processors.mitre_processor import mitre_processor
from modules.logger import log_manager
from orchestrators.db_orchestrator import DatabaseManager


class APIManager:

    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.last_nvd_processed = 0
        self._logger = log_manager()
        try:
            self.db = db_manager if db_manager is not None else DatabaseManager()
            self.db_pool = self.db.pool
            self.filler = self.db.filler

            self.nvd_puller = nvd_puller()
            self.nvd_processor = nvd_processor()

            self.mitre_puller = mitre_puller()
            self.mitre_processor = mitre_processor()
        except Exception as e:
            raise RuntimeError(f"APIManager failed to initialize infrastructure: {e}") from e

    def close(self) -> None:
        for resource in (getattr(self, "nvd_processor", None), getattr(self, "nvd_puller", None)):
            if resource is not None and hasattr(resource, "close"):
                try:
                    resource.close()
                except Exception as exc:
                    self._logger.log_error(f"Failed closing API resource {type(resource).__name__}: {exc}")

    def _normalize_utc(self, dt: datetime) -> datetime:
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    def run_nvd_sync(
        self,
        mode: str = "lastmod",
        days: Optional[int] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        use_last_sync: bool = True,
        overlap_minutes: int = 5,
        sync_key: str = "nvd_cves",
    ) -> int:
        self.last_nvd_processed = 0
        normalized_mode = str(mode or "lastmod").strip().lower()
        if normalized_mode not in ("lastmod", "full", "all"):
            raise ValueError(f"Unsupported NVD sync mode: {mode}")

        run_end = self._normalize_utc(end_date if end_date is not None else datetime.now(timezone.utc))
        saved_last_sync = self.db.get_last_sync(sync_key)
        saved_last_sync_utc = self._normalize_utc(saved_last_sync) if saved_last_sync is not None else None

        resolved_start: Optional[datetime] = None
        uses_explicit_window = False
        if normalized_mode == "lastmod":
            if start_date is not None:
                resolved_start = self._normalize_utc(start_date)
                uses_explicit_window = True
            elif days is not None:
                if int(days) <= 0:
                    raise ValueError("Lookback days must be greater than 0.")
                resolved_start = run_end - timedelta(days=int(days))
                uses_explicit_window = True
            elif use_last_sync:
                if saved_last_sync_utc is not None:
                    resolved_start = saved_last_sync_utc - timedelta(minutes=max(0, int(overlap_minutes)))
                else:
                    resolved_start = run_end - timedelta(days=7)
            else:
                resolved_start = run_end - timedelta(days=7)

        self.db.record_sync(sync_key=sync_key, mode=normalized_mode, status="running")

        total_processed = 0
        batch_index = 0
        try:
            for raw_batch in self.nvd_puller.stream_raw_data(
                mode=normalized_mode,
                previous_days=int(days) if days is not None else 0,
                start_date=resolved_start,
                end_date=run_end,
            ):
                batch_index += 1
                processed_batch = self.nvd_processor.process_batch(raw_batch)
                del raw_batch

                batch_count = len(processed_batch.get("main", []))
                total_processed += batch_count
                self.last_nvd_processed = total_processed

                self.db.save_nvd_batch(processed_batch)
                del processed_batch

            # Preserve a saved checkpoint when running a bounded/explicit lookback window
            # that ends before or at the existing saved checkpoint so incremental gaps are not skipped.
            next_checkpoint: Optional[datetime]
            if uses_explicit_window and saved_last_sync_utc is not None:
                next_checkpoint = max(run_end, saved_last_sync_utc).replace(tzinfo=None)
            elif uses_explicit_window:
                next_checkpoint = None
            else:
                next_checkpoint = run_end.replace(tzinfo=None)

            self.db.record_sync(
                sync_key=sync_key,
                mode=normalized_mode,
                status="completed",
                records_processed=total_processed,
                last_window_end=next_checkpoint,
            )
            return total_processed

        except Exception as e:
            try:
                self.db.record_sync(
                    sync_key=sync_key,
                    mode=normalized_mode,
                    status="failed",
                    records_processed=total_processed,
                )
            except Exception as record_exc:
                self._logger.log_error(f"Failed recording failure sync state for '{sync_key}': {record_exc}")
            raise RuntimeError(
                f"NVD Sync Halted | key={sync_key} | batch={batch_index} | processed_before_fail={total_processed}: {e}"
            ) from e

    def run_mitre_sync(self) -> int:
        matrices_synced = 0
        try:
            for raw_matrix in self.mitre_puller.fetch_raw_matrices():
                processed_batch = self.mitre_processor.process_matrix(raw_matrix)
                del raw_matrix

                self.db.save_mitre_framework(processed_batch)
                matrices_synced += 1
                del processed_batch

            return matrices_synced
        except Exception as e:
            raise RuntimeError(f"MITRE ATT&CK Sync Failed | matrices_synced={matrices_synced}: {e}") from e