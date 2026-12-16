import re
import orjson
from typing import Any, List, Dict, Optional, Tuple
from concurrent.futures import ProcessPoolExecutor


class nvd_processor:

    VALID_STATUSES = frozenset({
        "Received", "Awaiting Analysis", "Undergoing Analysis",
        "Analyzed", "Modified", "Rejected", "Deferred",
    })

    VALID_SEVERITIES = frozenset({"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"})

    ACCESS_VECTOR_MAP = {
        "NETWORK": "NETWORK",
        "N": "NETWORK",
        "ADJACENT_NETWORK": "ADJACENT_NETWORK",
        "ADJACENT": "ADJACENT_NETWORK",
        "A": "ADJACENT_NETWORK",
        "LOCAL": "LOCAL",
        "L": "LOCAL",
        "PHYSICAL": "PHYSICAL",
        "P": "PHYSICAL",
    }

    _VECTOR_PREFIX_RE = re.compile(r"^CVSS:\d+\.\d+/", re.IGNORECASE)
    _AV_TOKEN_RE = re.compile(r"(?:^|/)(?:AV|A):([NALP])(?:/|$)", re.IGNORECASE)

    def __init__(self, max_workers: int = 4):
        self.max_workers = max(1, int(max_workers))
        self._executor: Optional[ProcessPoolExecutor] = None

    def _get_executor(self) -> ProcessPoolExecutor:
        if self._executor is None:
            self._executor = ProcessPoolExecutor(max_workers=self.max_workers)
        return self._executor

    def _kill_workers(self) -> None:
        executor = self._executor
        if executor is None:
            return
        processes = getattr(executor, "_processes", None) or {}
        for proc in list(processes.values()):
            try:
                if proc.is_alive():
                    proc.kill()
            except Exception:
                pass
        for proc in list(processes.values()):
            try:
                proc.join(timeout=0.1)
            except Exception:
                pass

    def close(self, force: bool = False) -> None:
        executor = self._executor
        if executor is None:
            return
        self._executor = None
        try:
            if force:
                try:
                    executor.shutdown(wait=False, cancel_futures=True)
                except TypeError:
                    executor.shutdown(wait=False)
                self._kill_workers()
            else:
                executor.shutdown(wait=True)
        except Exception:
            self._kill_workers()

    @staticmethod
    def _clean_str(
        value: Any,
        default: str = "NONE",
        max_len: Optional[int] = None,
        upper: bool = False,
        empty_tokens: Tuple[str, ...] = ("", "NULL", "N/A", "NA", "UNKNOWN"),
    ) -> str:
        if value is None:
            cleaned = default
        else:
            cleaned = " ".join(str(value).replace("\x00", "").split()).strip()
            if not cleaned or cleaned.upper() in empty_tokens:
                cleaned = default
        if upper:
            cleaned = cleaned.upper()
        if max_len is not None:
            cleaned = cleaned[:max_len]
        return cleaned

    @staticmethod
    def _clean_float(value: Any, default: float = 0.0) -> float:
        if value is None or isinstance(value, bool):
            return float(default)
        if isinstance(value, str):
            s = value.strip()
            if not s or s.upper() in {"NONE", "NULL", "N/A", "NA", "UNKNOWN"}:
                return float(default)
        try:
            return round(float(value), 1)
        except (TypeError, ValueError):
            return float(default)

    @classmethod
    def _normalize_vector_string(
        cls,
        vector: Any,
        default: str = "NONE",
        strip_cvss_prefix: bool = False,
    ) -> str:
        cleaned = cls._clean_str(vector, default=default, max_len=255)
        if cleaned == default:
            return default
        if strip_cvss_prefix:
            cleaned = cls._VECTOR_PREFIX_RE.sub("", cleaned).strip()
        return cleaned or default

    @classmethod
    def _extract_access_vector(
        cls,
        cvss_data: Dict[str, Any],
        entry: Dict[str, Any],
        vector_str: str,
        default: str = "NONE",
    ) -> str:
        raw_av = (
            cvss_data.get("attackVector")
            or cvss_data.get("accessVector")
            or entry.get("attackVector")
            or entry.get("accessVector")
        )
        normalized = cls._clean_str(raw_av, default=default, max_len=32, upper=True)
        if normalized in cls.ACCESS_VECTOR_MAP:
            return cls.ACCESS_VECTOR_MAP[normalized]

        if vector_str and vector_str != default:
            match = cls._AV_TOKEN_RE.search(vector_str)
            if match:
                token = match.group(1).upper()
                return cls.ACCESS_VECTOR_MAP.get(token, default)

        return default

    @staticmethod
    def _parse_dt(value: Optional[str], default: str = "1970-01-01 00:00:00") -> str:
        if not value:
            return default
        cleaned = str(value).replace("\x00", "").strip()
        if not cleaned or len(cleaned) < 10:
            return default
        return cleaned.replace("T", " ")[:19]

    @staticmethod
    def _parse_date(value: Optional[str], default: str = "1970-01-01") -> str:
        if not value:
            return default
        cleaned = str(value).replace("\x00", "").strip()
        if len(cleaned) < 10:
            return default
        return cleaned[:10]

    @staticmethod
    def _normalize_ssvc_options(options: Any) -> Dict[str, Any]:
        merged: Dict[str, Any] = {}
        if isinstance(options, dict):
            merged.update(options)
        elif isinstance(options, list):
            for item in options:
                if isinstance(item, dict):
                    merged.update(item)
        return merged

    def extract_ssvc(self, metrics: Optional[Dict[str, Any]]) -> Tuple[str, str, str]:
        if not isinstance(metrics, dict):
            return ("NONE", "NONE", "NONE")

        for key, value in metrics.items():
            if "ssvc" not in key.lower() or not isinstance(value, list):
                continue
            for entry in value:
                if not isinstance(entry, dict):
                    continue
                ssvc_data = entry.get("ssvcData") or {}
                opts = self._normalize_ssvc_options(ssvc_data.get("options"))
                exploitation = opts.get("exploitation") if opts.get("exploitation") is not None else entry.get("exploitation")
                automatable = opts.get("automatable") if opts.get("automatable") is not None else entry.get("automatable")
                tech_impact = opts.get("technicalImpact") if opts.get("technicalImpact") is not None else entry.get("technicalImpact")
                return (
                    self._clean_str(exploitation, default="NONE", max_len=64, upper=True),
                    self._clean_str(automatable, default="NONE", max_len=64, upper=True),
                    self._clean_str(tech_impact, default="NONE", max_len=64, upper=True),
                )
        return ("NONE", "NONE", "NONE")

    def _extract_metrics_rows(
        self,
        cve_id: str,
        metrics: Optional[Dict[str, Any]],
        strip_cvss_prefix: bool = False,
    ) -> List[tuple]:
        rows: List[tuple] = []
        if not isinstance(metrics, dict):
            return rows

        ssvc_exp, ssvc_auto, ssvc_impact = self.extract_ssvc(metrics)

        for metric_type, entries in metrics.items():
            if not isinstance(entries, list):
                continue
            cleaned_metric_type = self._clean_str(metric_type, default="UNKNOWN", max_len=32)
            is_cvss = cleaned_metric_type.startswith("cvssMetric")
            is_ssvc = "ssvc" in cleaned_metric_type.lower()

            primary_idx = (
                next(
                    (i for i, item in enumerate(entries) if isinstance(item, dict) and item.get("type") == "Primary"),
                    0 if entries else -1,
                )
                if is_cvss
                else -1
            )

            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                source = self._clean_str(entry.get("source"), default="UNKNOWN", max_len=255)
                cvss_data = entry.get("cvssData") or {}
                ssvc_data = entry.get("ssvcData") or {}
                opts = self._normalize_ssvc_options(ssvc_data.get("options"))

                role_or_type = self._clean_str(
                    entry.get("type") or ssvc_data.get("role") or opts.get("exploitation"),
                    default="UNKNOWN",
                    max_len=64,
                )
                cvss_ver = self._clean_str(
                    cvss_data.get("version") or ssvc_data.get("version"),
                    default="NONE",
                    max_len=16,
                    upper=True,
                )
                base_score = self._clean_float(
                    cvss_data.get("baseScore") if cvss_data.get("baseScore") is not None else entry.get("baseScore"),
                    default=0.0,
                )
                raw_severity = self._clean_str(
                    cvss_data.get("baseSeverity") or entry.get("baseSeverity"),
                    default="NONE",
                    max_len=32,
                    upper=True,
                )
                severity = raw_severity if raw_severity in self.VALID_SEVERITIES else "NONE"

                raw_vector = cvss_data.get("vectorString") or entry.get("vectorString")
                vector = self._normalize_vector_string(
                    raw_vector,
                    default="NONE",
                    strip_cvss_prefix=strip_cvss_prefix,
                )
                access_vector = self._extract_access_vector(
                    cvss_data,
                    entry,
                    vector,
                    default="NONE",
                )

                exploitability = self._clean_float(entry.get("exploitabilityScore"), default=0.0)
                impact = self._clean_float(entry.get("impactScore"), default=0.0)

                is_primary = 1 if (is_cvss and idx == primary_idx) else 0

                rows.append((
                    cve_id,
                    cleaned_metric_type,
                    source,
                    role_or_type,
                    is_primary,
                    cvss_ver,
                    access_vector,
                    base_score,
                    severity,
                    vector,
                    exploitability,
                    impact,
                    ssvc_exp if is_ssvc else "NONE",
                    ssvc_auto if is_ssvc else "NONE",
                    ssvc_impact if is_ssvc else "NONE",
                ))
        return rows

    def _extract_vendor_comments(self, cve_id: str, vendor_comments: Any) -> Tuple[List[tuple], str]:
        rows: List[tuple] = []
        if not isinstance(vendor_comments, list) or not vendor_comments:
            return rows, "[]"

        for vc in vendor_comments:
            if not isinstance(vc, dict):
                continue
            org = self._clean_str(vc.get("organization"), default="UNKNOWN", max_len=255)
            comment = self._clean_str(vc.get("comment"), default="NONE")
            last_mod = self._parse_dt(vc.get("lastModified"), default="1970-01-01 00:00:00")
            rows.append((
                cve_id,
                org,
                comment,
                last_mod,
            ))

        json_blob = orjson.dumps(vendor_comments).decode("utf-8") if rows else "[]"
        return rows, json_blob

    def _process_single_item(self, item: Dict[str, Any]) -> Optional[Tuple[tuple, List[tuple]]]:
        valid_statuses = self.VALID_STATUSES
        try:
            cve = item["cve"]
            cve_id = self._clean_str(cve.get("id"), default="", max_len=25, upper=True)
            if not cve_id:
                return None

            description = "NONE"
            for desc_item in cve.get("descriptions", ()):
                if isinstance(desc_item, dict) and desc_item.get("lang") == "en":
                    description = self._clean_str(desc_item.get("value"), default="NONE")
                    break

            raw_status = self._clean_str(cve.get("vulnStatus"), default="Received")
            status = raw_status if raw_status in valid_statuses else "Received"

            weaknesses_list = list(dict.fromkeys(
                cleaned_w
                for weakness in (cve.get("weaknesses") or ())
                if isinstance(weakness, dict)
                for weakness_desc in (weakness.get("description") or ())
                if isinstance(weakness_desc, dict)
                for cleaned_w in [self._clean_str(weakness_desc.get("value"), default="")]
                if cleaned_w
            ))
            weaknesses = ",".join(weaknesses_list) if weaknesses_list else "NONE"

            refs_list = list(dict.fromkeys(
                cleaned_url
                for reference in (cve.get("references") or ())
                if isinstance(reference, dict)
                for cleaned_url in [self._clean_str(reference.get("url"), default="")]
                if cleaned_url
            ))
            references_urls = ",".join(refs_list) if refs_list else "NONE"

            vc_rows, vc_json = self._extract_vendor_comments(cve_id, cve.get("vendorComments"))

            published = self._parse_dt(cve.get("published"), default="1970-01-01 00:00:00")
            last_modified = self._parse_dt(cve.get("lastModified"), default="1970-01-01 00:00:00")
            kev_date = self._parse_date(cve.get("cisaExploitAdd"), default="1970-01-01")
            cisa_action = self._clean_str(cve.get("cisaRequiredAction"), default="NONE")
            cisa_vuln_name = self._clean_str(cve.get("cisaVulnerabilityName"), default="NONE", max_len=255)
            source_id = self._clean_str(cve.get("sourceIdentifier"), default="NVD", max_len=255)
            source_type = self._clean_str(cve.get("sourceType"), default="Secondary", max_len=50)

            main_tuple = (
                cve_id,
                status,
                published,
                last_modified,
                kev_date,
                cisa_action,
                cisa_vuln_name,
                source_id,
                source_type,
                description,
                weaknesses,
                references_urls,
                vc_json,
            )
            return main_tuple, vc_rows
        except KeyboardInterrupt:
            raise
        except Exception:
            return None

    def _walk_config_nodes(
        self,
        cve_id: str,
        nodes: List[Dict[str, Any]],
        parent_operator: str,
        out_rows: List[tuple],
    ) -> None:
        if not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            op = self._clean_str(node.get("operator") or parent_operator, default="OR", max_len=16, upper=True)
            for cpe_match in node.get("cpeMatch") or ():
                if not isinstance(cpe_match, dict):
                    continue
                criteria = self._clean_str(cpe_match.get("criteria"), default="", max_len=512)
                if not criteria:
                    continue
                vuln_flag = cpe_match.get("vulnerable")
                out_rows.append((
                    cve_id,
                    criteria,
                    1 if vuln_flag is True else 0,
                    self._clean_str(cpe_match.get("matchCriteriaId"), default="NONE", max_len=64),
                    op,
                    self._clean_str(cpe_match.get("versionStartIncluding"), default="NONE", max_len=100),
                    self._clean_str(cpe_match.get("versionStartExcluding"), default="NONE", max_len=100),
                    self._clean_str(cpe_match.get("versionEndExcluding"), default="NONE", max_len=100),
                    self._clean_str(cpe_match.get("versionEndIncluding"), default="NONE", max_len=100),
                ))
            if node.get("nodes"):
                self._walk_config_nodes(cve_id, node["nodes"], op, out_rows)

    def _process_product_items(self, item: Dict[str, Any]) -> List[tuple]:
        try:
            cve = item["cve"]
            cve_id = self._clean_str(cve.get("id"), default="", max_len=25, upper=True)
            if not cve_id:
                return []
            configurations = cve.get("configurations")
            if not configurations:
                return []

            rows: List[tuple] = []
            for config in configurations:
                if isinstance(config, dict):
                    self._walk_config_nodes(cve_id, config.get("nodes") or [], config.get("operator") or "OR", rows)
            return rows
        except KeyboardInterrupt:
            raise
        except Exception:
            return []

    def process_batch(self, vulnerabilities: List[Dict[str, Any]], max_workers: Optional[int] = None) -> Dict[str, Any]:
        if not vulnerabilities:
            return {"main": [], "products": [], "metrics": [], "vendor_comments": [], "skipped": 0}

        workers = max(1, int(max_workers)) if max_workers is not None else self.max_workers
        chunk_size = max(1, len(vulnerabilities) // workers)
        chunks = [vulnerabilities[i : i + chunk_size] for i in range(0, len(vulnerabilities), chunk_size)]

        combined_main: List[tuple] = []
        combined_products: List[tuple] = []
        combined_metrics: List[tuple] = []
        combined_vc: List[tuple] = []
        total_skipped = 0

        executor = self._get_executor()
        try:
            for res in executor.map(self._worker_chunk, chunks):
                combined_main.extend(res["main"])
                combined_products.extend(res["products"])
                combined_metrics.extend(res["metrics"])
                combined_vc.extend(res["vendor_comments"])
                total_skipped += res["skipped"]
        except KeyboardInterrupt:
            self.close(force=True)
            raise

        return {
            "main": combined_main,
            "products": combined_products,
            "metrics": combined_metrics,
            "vendor_comments": combined_vc,
            "skipped": total_skipped,
        }

    @staticmethod
    def _worker_chunk(chunk: List[Dict[str, Any]]) -> Dict[str, Any]:
        processor = nvd_processor()
        main_records: List[tuple] = []
        product_records: List[tuple] = []
        metric_records: List[tuple] = []
        vc_records: List[tuple] = []
        skipped = 0

        for item in chunk:
            parsed = processor._process_single_item(item)
            if parsed is not None:
                main_res, vc_rows = parsed
                main_records.append(main_res)
                vc_records.extend(vc_rows)

                cve_id = main_res[0]
                cve_obj = item.get("cve") or {}
                metric_records.extend(processor._extract_metrics_rows(cve_id, cve_obj.get("metrics")))

                if prod_res := processor._process_product_items(item):
                    product_records.extend(prod_res)
            else:
                skipped += 1

        return {
            "main": main_records,
            "products": product_records,
            "metrics": metric_records,
            "vendor_comments": vc_records,
            "skipped": skipped,
        }