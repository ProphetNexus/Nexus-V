import time
from datetime import datetime, timezone, timedelta
from typing import Optional
from modules.logger import log_manager
from modules.api.pullers.nvd_puller import nvd_puller
from modules.api.processors.nvd_processor import nvd_processor
from modules.api.pullers.mitre_puller import mitre_puller
from modules.api.processors.mitre_processor import mitre_processor
from orchestrators.db_orchestrator import DatabaseManager


class APIManager:

    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.logger = log_manager()
        self.last_nvd_processed = 0
        try:
            self.db = db_manager if db_manager is not None else DatabaseManager()
            self.db_pool = self.db.pool
            self.filler = self.db.filler

            self.nvd_puller = nvd_puller()
            self.nvd_processor = nvd_processor()

            self.mitre_puller = mitre_puller()
            self.mitre_processor = mitre_processor()

            self.logger.log_debug("APIManager initialized database orchestrator, pullers, and processors.")
        except Exception as e:
            self.logger.log_critical(f"APIManager failed to initialize infrastructure: {e}")
            raise

    def close(self) -> None:
        for resource in (getattr(self, "nvd_processor", None), getattr(self, "nvd_puller", None)):
            if resource is not None and hasattr(resource, "close"):
                try:
                    resource.close()
                except Exception:
                    pass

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
        start_time = time.time()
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

        self.logger.log_info(
            f"NVD Sync Started | key={sync_key} | mode={normalized_mode.upper()} | start={resolved_start} | end={run_end}"
        )
        self.db.record_sync(sync_key=sync_key, mode=normalized_mode, status="running")

        total_processed = 0
        total_skipped = 0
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
                skipped_count = int(processed_batch.get("skipped", 0))
                total_processed += batch_count
                total_skipped += skipped_count
                self.last_nvd_processed = total_processed

                if skipped_count > 0:
                    self.logger.log_warning(
                        f"NVD Batch #{batch_index} skipped malformed items | skipped={skipped_count}"
                    )

                self.db.save_nvd_batch(processed_batch)
                del processed_batch

                self.logger.log_debug(
                    f"NVD Batch #{batch_index} persisted | batch_cves={batch_count} | cumulative_cves={total_processed}"
                )

            # Never advance the saved checkpoint past an earlier checkpoint during an explicit/partial lookback
            next_checkpoint: Optional[datetime] = run_end.replace(tzinfo=None)
            if uses_explicit_window and saved_last_sync_utc is not None:
                if run_end < saved_last_sync_utc:
                    next_checkpoint = saved_last_sync_utc.replace(tzinfo=None)
                    self.logger.log_warning(
                        f"NVD Sync used explicit window older than saved checkpoint; preserving checkpoint={saved_last_sync_utc}"
                    )

            self.db.record_sync(
                sync_key=sync_key,
                mode=normalized_mode,
                status="completed",
                records_processed=total_processed,
                last_window_end=next_checkpoint,
            )
            duration_min = round((time.time() - start_time) / 60, 2)
            self.logger.log_info(
                f"NVD Sync Completed | key={sync_key} | duration={duration_min}m | "
                f"total_cves={total_processed} | skipped={total_skipped}"
            )
            return total_processed

        except ValueError as ve:
            self.db.record_sync(sync_key=sync_key, mode=normalized_mode, status="failed", records_processed=total_processed)
            self.logger.log_error(
                f"NVD Sync Configuration Error | key={sync_key} | processed_before_fail={total_processed} | {ve}"
            )
            raise
        except Exception as e:
            self.db.record_sync(sync_key=sync_key, mode=normalized_mode, status="failed", records_processed=total_processed)
            self.logger.log_error(
                f"NVD Sync Halted | key={sync_key} | batch={batch_index} | processed_before_fail={total_processed} | {e}"
            )
            raise

    def run_mitre_sync(self) -> int:
        start_time = time.time()
        self.logger.log_info("MITRE ATT&CK Sync Started | matrices=enterprise,mobile,ics")
        matrices_synced = 0
        try:
            for raw_matrix in self.mitre_puller.fetch_raw_matrices():
                processed_batch = self.mitre_processor.process_matrix(raw_matrix)
                del raw_matrix

                self.db.save_mitre_framework(processed_batch)
                matrices_synced += 1
                self.logger.log_debug(
                    f"MITRE Matrix #{matrices_synced} saved | tactics={len(processed_batch.get('tactics', []))} | "
                    f"techniques={len(processed_batch.get('techniques', []))} | "
                    f"sub_techniques={len(processed_batch.get('sub_techniques', []))}"
                )
                del processed_batch

            duration_sec = round(time.time() - start_time, 2)
            self.logger.log_info(
                f"MITRE ATT&CK Sync Completed | matrices_synced={matrices_synced} | duration={duration_sec}s"
            )
            return matrices_synced
        except Exception as e:
            self.logger.log_error(f"MITRE ATT&CK Sync Failed | matrices_synced={matrices_synced} | {e}")
            raise