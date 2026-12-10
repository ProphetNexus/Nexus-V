import sys
import time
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

    def run_nvd_sync(self, mode='lastmod', days=None):
        start_time = time.time()
        days = days if days is not None else 7
        self.logger.log_info(f"NVD Sync Started | Mode: {mode.upper()} | Days: {days}")

        try:
            for raw_batch in self.nvd_puller.stream_raw_data(mode=mode, previous_days=days):
                processed_batch = self.nvd_processor.process_batch(raw_batch)
                del raw_batch

                self.filler.process_and_save(processed_batch)
                del processed_batch  

            duration = round((time.time() - start_time) / 60, 2)
            self.logger.log_info(f"NVD Sync Completed Successfully in {duration} minutes.")

        except ValueError as ve:
            self.logger.log_error(f"Configuration Error: {ve}")
            sys.exit(1)
        except Exception as e:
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