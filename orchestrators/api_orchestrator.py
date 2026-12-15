import sys
import time
from datetime import datetime, timezone, timedelta
from typing import Optional
from modules.logger import log_manager
from modules.database.db_pool import DatabasePool
from modules.database.db_filler import Upsert
from modules.api.pullers.nvd_puller import nvd_puller
from modules.api.processors.nvd_processor import nvd_processor
from modules.api.pullers.mitre_puller import mitre_puller
from modules.api.processors.mitre_processor import mitre_processor


class APIManager:

    def __init__(self):
        self.logger = log_manager()
        try:
            self.db_pool = DatabasePool()
            self.nvd_puller = nvd_puller()
            self.nvd_processor = nvd_processor()

            self.mitre_puller = mitre_puller()
            self.mitre_processor = mitre_processor()

            self.filler = Upsert(self.db_pool)
        except Exception as e:
            self.logger.log_critical(f"APIManager failed to initialize infrastructure: {e}")
            sys.exit(1)

    def run_nvd_sync(
        self,
        mode: str = "lastmod",
        days: Optional[int] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        use_last_sync: bool = True,
        overlap_minutes: int = 5,
        sync_key: str = "nvd_cves",
    ):
        start_time = time.time()
        run_end = end_date if end_date is not None else datetime.now(timezone.utc)
        if run_end.tzinfo is None:
            run_end = run_end.replace(tzinfo=timezone.utc)

        resolved_start: Optional[datetime] = None
        if mode == "lastmod":
            if start_date is not None:
                resolved_start = start_date if start_date.tzinfo is not None else start_date.replace(tzinfo=timezone.utc)
            elif days is not None:
                resolved_start = run_end - timedelta(days=days)
            elif use_last_sync:
                last_sync = self.filler.get_last_sync(sync_key)
                if last_sync is not None:
                    last_sync_utc = last_sync if last_sync.tzinfo is not None else last_sync.replace(tzinfo=timezone.utc)
                    resolved_start = last_sync_utc - timedelta(minutes=overlap_minutes)
                else:
                    resolved_start = run_end - timedelta(days=7)
            else:
                resolved_start = run_end - timedelta(days=7)

        self.logger.log_info(
            f"NVD Sync Started | Mode: {mode.upper()} | Start: {resolved_start} | End: {run_end}"
        )
        self.filler.record_sync(sync_key=sync_key, mode=mode, status="running")

        total_processed = 0
        try:
            for raw_batch in self.nvd_puller.stream_raw_data(
                mode=mode,
                previous_days=days or 0,
                start_date=resolved_start,
                end_date=run_end,
            ):
                processed_batch = self.nvd_processor.process_batch(raw_batch)
                del raw_batch

                batch_count = len(processed_batch.get("main", []))
                total_processed += batch_count

                self.filler.process_and_save(processed_batch)
                del processed_batch

            self.filler.record_sync(
                sync_key=sync_key,
                mode=mode,
                status="completed",
                records_processed=total_processed,
                last_window_end=run_end.replace(tzinfo=None),
            )
            duration = round((time.time() - start_time) / 60, 2)
            self.logger.log_info(
                f"NVD Sync Completed Successfully in {duration} minutes ({total_processed} CVEs processed)."
            )

        except ValueError as ve:
            self.filler.record_sync(sync_key=sync_key, mode=mode, status="failed", records_processed=total_processed)
            self.logger.log_error(f"Configuration Error: {ve}")
            sys.exit(1)
        except Exception as e:
            self.filler.record_sync(sync_key=sync_key, mode=mode, status="failed", records_processed=total_processed)
            self.logger.log_error(f"NVD Sync Halted due to unrecoverable error: {e}")
            sys.exit(1)

    def run_mitre_sync(self):
        self.logger.log_info("Starting MITRE ATT&CK Framework Full Refresh...")
        try:
            for raw_matrix in self.mitre_puller.fetch_raw_matrices():
                processed_batch = self.mitre_processor.process_matrix(raw_matrix)
                del raw_matrix

                self.filler.save_mitre_framework(processed_batch)
                del processed_batch

            self.logger.log_info("MITRE Sync Completed Successfully.")
        except Exception as e:
            self.logger.log_error(f"MITRE Sync Failed: {e}")
            sys.exit(1)