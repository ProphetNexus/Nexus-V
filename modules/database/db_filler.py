import time
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Dict, Generator, List, Optional, Set, Tuple
import MySQLdb


def _chunked(seq: List[Any], size: int = 2000) -> List[List[Any]]:
    return [seq[i : i + size] for i in range(0, len(seq), size)]


class Upsert:
    def __init__(self, db_pool):
        self.db_pool = db_pool

    @contextmanager
    def _get_cursor(self, commit: bool = False) -> Generator[Any, None, None]:
        conn = None
        cursor = None
        try:
            conn = self.db_pool.get_connection()
            cursor = conn.cursor()
            yield cursor
            if commit:
                conn.commit()
        except Exception:
            if commit and conn:
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            if cursor:
                try:
                    cursor.close()
                except Exception:
                    pass
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def get_last_sync(self, sync_key: str = "nvd_cves") -> Optional[datetime]:
        try:
            with self._get_cursor(commit=False) as cursor:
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
                    return None if dt.year <= 1970 else dt
                return None
        except MySQLdb.Error as e:
            raise RuntimeError(f"Failed to read last sync timestamp for '{sync_key}': {e}") from e

    def record_sync(
        self,
        sync_key: str,
        mode: str,
        status: str,
        records_processed: int = 0,
        last_window_end: Optional[datetime] = None,
    ) -> None:
        safe_window_end = last_window_end if last_window_end is not None else datetime(1970, 1, 1, 0, 0, 0)
        with self._get_cursor(commit=True) as cursor:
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

    def _execute_single_query(self, cursor, sql: str, params: Tuple[Any, ...], label: str):
        while True:
            try:
                cursor.execute(sql, params)
                return
            except MySQLdb.Error as err:
                errno = err.args[0] if err.args else None
                msg = err.args[1] if len(err.args) > 1 else str(err)
                if errno in (1213, 1205):
                    time.sleep(0.3)
                    continue
                raise ValueError(f"Database rejected record in {label}: {msg}") from err
            except TypeError as err:
                raise ValueError(f"Database rejected record in {label}: {err}") from err

    def _execute_batched(self, cursor, sql: str, dataset_list: List[List[Any]], label: str):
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

    def _sync_cve_child_rows(
        self,
        cursor,
        cve_ids: List[str],
        products: List[tuple],
        metrics: List[tuple],
        vendor_comments: List[tuple],
    ) -> None:
        unique_cve_ids = sorted({str(cve_id).strip() for cve_id in cve_ids if cve_id and str(cve_id).strip()})
        if not unique_cve_ids:
            return

        for i in range(0, len(unique_cve_ids), 500):
            id_chunk = tuple(unique_cve_ids[i : i + 500])
            placeholders = ", ".join(["%s"] * len(id_chunk))
            for table, label in (
                ("cve_affected_products", "ProductsCleanup"),
                ("cve_metrics", "MetricsCleanup"),
                ("cve_vendor_comments", "VendorCommentsCleanup"),
            ):
                self._execute_single_query(
                    cursor,
                    f"DELETE FROM `{table}` WHERE `cve_id` IN ({placeholders})",
                    id_chunk,
                    label,
                )

        cve_set: Set[str] = set(unique_cve_ids)

        cleaned_products: List[tuple] = []
        seen_products: Set[tuple] = set()
        for row in products:
            if not row or len(row) < 9:
                continue
            cve_id = str(row[0]).strip() if row[0] is not None else ""
            if cve_id not in cve_set:
                continue
            cpe_str = str(row[1]).strip() if row[1] is not None else ""
            match_id = str(row[3]).strip() if row[3] is not None else ""
            dedup_key = (cve_id, cpe_str, match_id, bool(row[2]), row[5], row[6], row[7], row[8])
            if dedup_key not in seen_products:
                seen_products.add(dedup_key)
                cleaned_products.append((cve_id, cpe_str, row[2], match_id, row[4], row[5], row[6], row[7], row[8]))

        cleaned_metrics: List[tuple] = []
        seen_metrics: Set[Tuple[Any, ...]] = set()
        for row in metrics:
            if not row or len(row) < 15:
                continue
            cve_id = str(row[0]).strip() if row[0] is not None else ""
            if cve_id not in cve_set:
                continue
            metric_type = str(row[1]).strip() if row[1] is not None else ""
            source = str(row[2]).strip() if row[2] is not None else ""
            role = str(row[3]).strip() if row[3] is not None else ""
            dedup_key = (cve_id, metric_type, source, role, bool(row[4]), row[5])
            if dedup_key not in seen_metrics:
                seen_metrics.add(dedup_key)
                cleaned_metrics.append((cve_id, metric_type, source, role, *row[4:15]))

        cleaned_vc: List[tuple] = []
        seen_vc: Set[tuple] = set()
        for row in vendor_comments:
            if not row or len(row) < 4:
                continue
            cve_id = str(row[0]).strip() if row[0] is not None else ""
            if cve_id not in cve_set:
                continue
            normalized = (cve_id, row[1], row[2], row[3])
            if normalized not in seen_vc:
                seen_vc.add(normalized)
                cleaned_vc.append(normalized)

        cpe_sql = """
            INSERT INTO `cve_affected_products` (
                `cve_id`, `cpe_string`, `vulnerable`, `match_criteria_id`, `config_operator`,
                `version_start_including`, `version_start_excluding`,
                `version_end_excluding`, `version_end_including`
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                `vulnerable` = VALUES(`vulnerable`),
                `config_operator` = VALUES(`config_operator`),
                `version_start_including` = VALUES(`version_start_including`),
                `version_start_excluding` = VALUES(`version_start_excluding`),
                `version_end_excluding` = VALUES(`version_end_excluding`),
                `version_end_including` = VALUES(`version_end_including`)
        """
        metrics_sql = """
            INSERT INTO `cve_metrics` (
                `cve_id`, `metric_type`, `source`, `metric_role_or_type`, `is_primary`,
                `cvss_version`, `access_vector`, `base_score`, `severity`, `vector_string`,
                `exploitability_score`, `impact_score`,
                `ssvc_exploitation`, `ssvc_automatable`, `ssvc_technical_impact`
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        vendor_comments_sql = """
            INSERT INTO `cve_vendor_comments` (`cve_id`, `organization`, `comment`, `last_modified`)
            VALUES (%s, %s, %s, %s)
        """

        if cleaned_products:
            self._execute_batched(cursor, cpe_sql, _chunked(cleaned_products), "Products")
        if cleaned_metrics:
            self._execute_batched(cursor, metrics_sql, _chunked(cleaned_metrics), "Metrics")
        if cleaned_vc:
            self._execute_batched(cursor, vendor_comments_sql, _chunked(cleaned_vc), "VendorComments")

    def process_and_save(self, batch_data: Dict[str, List[tuple]]):
        if not batch_data or not batch_data.get("main"):
            return

        label = "Initialization"
        try:
            with self._get_cursor(commit=True) as cursor:
                cve_sql = """
                    INSERT INTO `cves` (
                        `cve_id`, `vuln_status`, `published`, `last_modified`,
                        `cisa_kev_date`, `cisa_action`, `cisa_vulnerability_name`,
                        `source_identifier`, `source_type`, `description`,
                        `weaknesses`, `references_urls`, `vendor_comments_json`
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                cves = batch_data.get("main", [])
                synced_cve_ids = [str(row[0]).strip() for row in cves if row and row[0] is not None and str(row[0]).strip()]

                if cves:
                    label = "CVEs"
                    self._execute_batched(cursor, cve_sql, _chunked(cves), label)

                label = "ChildSync"
                self._sync_cve_child_rows(
                    cursor=cursor,
                    cve_ids=synced_cve_ids,
                    products=batch_data.get("products", []),
                    metrics=batch_data.get("metrics", []),
                    vendor_comments=batch_data.get("vendor_comments", []),
                )
        except Exception as e:
            raise RuntimeError(f"NVD Data Persistence failed during {label} processing: {e}") from e

    def _sync_mitre_mappings(self, cursor, mappings: List[tuple]) -> None:
        cleaned_map: List[tuple] = []
        seen_map: Set[Tuple[str, str]] = set()
        tech_ids: Set[str] = set()

        for row in mappings:
            if not row or len(row) < 2:
                continue
            tech_id = str(row[0]).strip() if row[0] is not None else ""
            tactic_id = str(row[1]).strip() if row[1] is not None else ""
            if tech_id and tactic_id:
                tech_ids.add(tech_id)
                pair = (tech_id, tactic_id)
                if pair not in seen_map:
                    seen_map.add(pair)
                    cleaned_map.append(pair)

        if tech_ids:
            sorted_tech_ids = sorted(tech_ids)
            for i in range(0, len(sorted_tech_ids), 500):
                chunk = tuple(sorted_tech_ids[i : i + 500])
                placeholders = ", ".join(["%s"] * len(chunk))
                self._execute_single_query(
                    cursor,
                    f"DELETE FROM `technique_tactics` WHERE `technique_id` IN ({placeholders})",
                    chunk,
                    "MappingsCleanup",
                )

        if cleaned_map:
            map_sql = "INSERT INTO `technique_tactics` (`technique_id`, `tactic_id`) VALUES (%s, %s)"
            self._execute_batched(cursor, map_sql, _chunked(cleaned_map), "Mappings")

    def save_mitre_framework(self, data: Dict[str, List[tuple]]):
        if not data or not data.get("tactics"):
            return

        def _clean_tactic_rows(rows: Optional[List[tuple]]) -> List[tuple]:
            return [
                (
                    str(row[0]).strip(),
                    str(row[1]).strip() if row[1] not in (None, "") else "UNKNOWN",
                    str(row[2]).strip() if row[2] not in (None, "") else "NONE",
                    str(row[3]).strip() if row[3] not in (None, "") else "NONE",
                )
                for row in (rows or [])
                if row and len(row) >= 4 and row[0] is not None and str(row[0]).strip()
            ]

        def _clean_tech_rows(rows: Optional[List[tuple]]) -> List[tuple]:
            return [
                (
                    str(row[0]).strip(),
                    str(row[1]).strip() if row[1] not in (None, "") else "UNKNOWN",
                    str(row[2]).strip() if row[2] not in (None, "") else "NONE",
                    str(row[3]).strip() if row[3] not in (None, "") else "NONE",
                    str(row[4]).strip() if row[4] not in (None, "", "NONE", "NULL") else "NONE",
                )
                for row in (rows or [])
                if row and len(row) >= 5 and row[0] is not None and str(row[0]).strip()
            ]

        stage = "Initialization"
        try:
            with self._get_cursor(commit=True) as cursor:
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

                for stage_name, sql, rows in (
                    ("Tactics", tactic_sql, _clean_tactic_rows(data.get("tactics"))),
                    ("Techniques", tech_sql, _clean_tech_rows(data.get("techniques"))),
                    ("Sub-Techniques", tech_sql, _clean_tech_rows(data.get("sub_techniques"))),
                ):
                    if rows:
                        stage = stage_name
                        self._execute_batched(cursor, sql, _chunked(rows), stage)

                stage = "Mappings"
                self._sync_mitre_mappings(cursor, data.get("mappings") or [])
        except Exception as e:
            raise RuntimeError(f"MITRE ATT&CK Framework sync failed at {stage} stage: {e}") from e
