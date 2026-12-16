import time
from datetime import datetime
from typing import Dict, List, Optional
import MySQLdb


class Upsert:
    def __init__(self, db_pool):
        self.db_pool = db_pool

    def get_last_sync(self, sync_key: str = "nvd_cves") -> Optional[datetime]:
        conn = None
        cursor = None
        try:
            conn = self.db_pool.get_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT COALESCE(`last_window_end`, `last_run_at`)
                FROM `sync_state`
                WHERE `sync_key` = %s
                """,
                (sync_key,),
            )
            row = cursor.fetchone()
            if row and row[0]:
                dt = row[0] if isinstance(row[0], datetime) else datetime.fromisoformat(str(row[0]))
                if dt.year <= 1970:
                    return None
                return dt
            return None
        except MySQLdb.Error:
            return None
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    def record_sync(
        self,
        sync_key: str,
        mode: str,
        status: str,
        records_processed: int = 0,
        last_window_end: Optional[datetime] = None,
    ) -> None:
        conn = None
        cursor = None
        safe_window_end = last_window_end if last_window_end is not None else datetime(1970, 1, 1, 0, 0, 0)
        try:
            conn = self.db_pool.get_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO `sync_state` (
                    `sync_key`, `last_run_at`, `last_window_end`, `last_mode`, `records_processed`, `status`
                ) VALUES (%s, UTC_TIMESTAMP(), %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    `last_run_at` = UTC_TIMESTAMP(),
                    `last_window_end` = CASE
                        WHEN VALUES(`last_window_end`) > '1970-01-01 00:00:00' THEN VALUES(`last_window_end`)
                        ELSE `last_window_end`
                    END,
                    `last_mode` = VALUES(`last_mode`),
                    `records_processed` = VALUES(`records_processed`),
                    `status` = VALUES(`status`)
                """,
                (sync_key, safe_window_end, mode, max(0, int(records_processed)), status),
            )
            conn.commit()
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    def _execute_batched(self, cursor, sql: str, dataset_list: List[List[tuple]], label: str):
        for chunk_data in dataset_list:
            stack = [chunk_data]
            while stack:
                current = stack.pop()
                if not current:
                    continue
                try:
                    cursor.executemany(sql, current)
                except MySQLdb.Error as err:
                    errno = err.args[0] if err.args else None
                    msg = err.args[1] if len(err.args) > 1 else str(err)

                    if errno in (1213, 1205):
                        time.sleep(0.3)
                        stack.append(current)
                        continue
                    if len(current) == 1:
                        raise ValueError(f"Database rejected record in {label}: {msg}") from err

                    mid = len(current) // 2
                    stack.append(current[mid:])
                    stack.append(current[:mid])

    def process_and_save(self, batch_data: Dict[str, List[tuple]]):
        if not batch_data or not batch_data.get("main"):
            return

        conn = None
        cursor = None
        label = "Initialization"
        try:
            conn = self.db_pool.get_connection()
            cursor = conn.cursor()

            cve_sql = """
                INSERT INTO `cves` (
                    `cve_id`, `vuln_status`, `published`, `last_modified`,
                    `cisa_kev_date`, `cisa_action`, `cisa_vulnerability_name`,
                    `source_identifier`, `source_type`, `description`,
                    `weaknesses`, `references_urls`, `vendor_comments_json`
                ) VALUES (
                    %s, %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s,
                    %s, %s, %s
                )
                ON DUPLICATE KEY UPDATE
                    `vuln_status` = VALUES(`vuln_status`),
                    `last_modified` = VALUES(`last_modified`),
                    `cisa_kev_date` = VALUES(`cisa_kev_date`),
                    `cisa_action` = VALUES(`cisa_action`),
                    `cisa_vulnerability_name` = VALUES(`cisa_vulnerability_name`),
                    `source_identifier` = VALUES(`source_identifier`),
                    `source_type` = VALUES(`source_type`),
                    `description` = VALUES(`description`),
                    `weaknesses` = VALUES(`weaknesses`),
                    `references_urls` = VALUES(`references_urls`),
                    `vendor_comments_json` = VALUES(`vendor_comments_json`)
            """

            cpe_sql = """
                INSERT IGNORE INTO `cve_affected_products` (
                    `cve_id`, `cpe_string`, `vulnerable`, `match_criteria_id`, `config_operator`,
                    `version_start_including`, `version_start_excluding`,
                    `version_end_excluding`, `version_end_including`
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """

            metrics_sql = """
                INSERT INTO `cve_metrics` (
                    `cve_id`, `metric_type`, `source`, `metric_role_or_type`, `is_primary`,
                    `cvss_version`, `access_vector`, `base_score`, `severity`, `vector_string`,
                    `exploitability_score`, `impact_score`,
                    `ssvc_exploitation`, `ssvc_automatable`, `ssvc_technical_impact`
                ) VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s,
                    %s, %s,
                    %s, %s, %s
                )
                ON DUPLICATE KEY UPDATE
                    `is_primary` = VALUES(`is_primary`),
                    `cvss_version` = VALUES(`cvss_version`),
                    `access_vector` = VALUES(`access_vector`),
                    `base_score` = VALUES(`base_score`),
                    `severity` = VALUES(`severity`),
                    `vector_string` = VALUES(`vector_string`),
                    `exploitability_score` = VALUES(`exploitability_score`),
                    `impact_score` = VALUES(`impact_score`),
                    `ssvc_exploitation` = VALUES(`ssvc_exploitation`),
                    `ssvc_automatable` = VALUES(`ssvc_automatable`),
                    `ssvc_technical_impact` = VALUES(`ssvc_technical_impact`)
            """

            vendor_comments_sql = """
                INSERT IGNORE INTO `cve_vendor_comments` (
                    `cve_id`, `organization`, `comment`, `last_modified`
                ) VALUES (%s, %s, %s, %s)
            """

            cves = batch_data.get("main", [])
            products = batch_data.get("products", [])
            metrics = batch_data.get("metrics", [])
            vendor_comments = batch_data.get("vendor_comments", [])

            chunked_cves = [cves[i : i + 2000] for i in range(0, len(cves), 2000)] if cves else []
            chunked_products = [products[i : i + 2000] for i in range(0, len(products), 2000)] if products else []
            chunked_metrics = [metrics[i : i + 2000] for i in range(0, len(metrics), 2000)] if metrics else []
            chunked_vc = [vendor_comments[i : i + 2000] for i in range(0, len(vendor_comments), 2000)] if vendor_comments else []

            if chunked_cves:
                label = "CVEs"
                self._execute_batched(cursor, cve_sql, chunked_cves, label)
            if chunked_products:
                label = "Products"
                self._execute_batched(cursor, cpe_sql, chunked_products, label)
            if chunked_metrics:
                label = "Metrics"
                self._execute_batched(cursor, metrics_sql, chunked_metrics, label)
            if chunked_vc:
                label = "VendorComments"
                self._execute_batched(cursor, vendor_comments_sql, chunked_vc, label)

            conn.commit()
        except Exception as e:
            if conn:
                conn.rollback()
            raise RuntimeError(f"NVD Data Persistence failed during {label} processing: {e}") from e
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()

    def save_mitre_framework(self, data: Dict[str, List[tuple]]):
        if not data or not data.get("tactics"):
            return

        def _clean_tactic_rows(rows: Optional[List[tuple]]) -> List[tuple]:
            cleaned: List[tuple] = []
            for row in rows or []:
                if not row or len(row) < 4:
                    continue
                tactic_id = str(row[0]).strip() if row[0] is not None else ""
                if not tactic_id:
                    continue
                name = str(row[1]).strip() if row[1] not in (None, "") else "UNKNOWN"
                desc = str(row[2]).strip() if row[2] not in (None, "") else "NONE"
                url = str(row[3]).strip() if row[3] not in (None, "") else "NONE"
                cleaned.append((tactic_id, name, desc, url))
            return cleaned

        def _clean_tech_rows(rows: Optional[List[tuple]]) -> List[tuple]:
            cleaned: List[tuple] = []
            for row in rows or []:
                if not row or len(row) < 5:
                    continue
                tech_id = str(row[0]).strip() if row[0] is not None else ""
                if not tech_id:
                    continue
                name = str(row[1]).strip() if row[1] not in (None, "") else "UNKNOWN"
                desc = str(row[2]).strip() if row[2] not in (None, "") else "NONE"
                url = str(row[3]).strip() if row[3] not in (None, "") else "NONE"
                parent_id = str(row[4]).strip() if row[4] not in (None, "", "NONE", "NULL") else "NONE"
                cleaned.append((tech_id, name, desc, url, parent_id))
            return cleaned

        def _clean_map_rows(rows: Optional[List[tuple]]) -> List[tuple]:
            cleaned: List[tuple] = []
            for row in rows or []:
                if not row or len(row) < 2:
                    continue
                tech_id = str(row[0]).strip() if row[0] is not None else ""
                tactic_id = str(row[1]).strip() if row[1] is not None else ""
                if tech_id and tactic_id:
                    cleaned.append((tech_id, tactic_id))
            return cleaned

        conn = None
        cursor = None
        stage = "Initialization"
        try:
            conn = self.db_pool.get_connection()
            cursor = conn.cursor()

            tactic_sql = """
                INSERT INTO `attack_tactics` (`tactic_id`, `name`, `description`, `url`)
                VALUES (%s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE `name`=VALUES(`name`), `description`=VALUES(`description`), `url`=VALUES(`url`)
            """
            tech_sql = """
                INSERT INTO `attack_techniques` (`technique_id`, `name`, `description`, `url`, `parent_technique_id`)
                VALUES (%s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE `name`=VALUES(`name`), `description`=VALUES(`description`), `url`=VALUES(`url`), `parent_technique_id`=VALUES(`parent_technique_id`)
            """
            map_sql = (
                "INSERT IGNORE INTO `technique_tactics` (`technique_id`, `tactic_id`) VALUES (%s, %s)"
            )

            tasks = [
                (tactic_sql, [_clean_tactic_rows(data.get("tactics"))], "Tactics"),
                (tech_sql, [_clean_tech_rows(data.get("techniques"))], "Techniques"),
                (tech_sql, [_clean_tech_rows(data.get("sub_techniques"))], "Sub-Techniques"),
                (map_sql, [_clean_map_rows(data.get("mappings"))], "Mappings"),
            ]

            for sql, dataset_list, label in tasks:
                stage = label
                self._execute_batched(cursor, sql, dataset_list, label)

            conn.commit()
        except Exception as e:
            if conn:
                conn.rollback()
            raise RuntimeError(f"MITRE ATT&CK Framework sync failed at {stage} stage: {e}") from e
        finally:
            if cursor:
                cursor.close()
            if conn:
                conn.close()