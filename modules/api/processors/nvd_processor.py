import orjson
from typing import Any, List, Dict, Optional, Tuple
from concurrent.futures import ProcessPoolExecutor


class nvd_processor:

    CVSS_VERSIONS = (
        ("cvssMetricV40", "V4.0"),
        ("cvssMetricV31", "V3.1"),
        ("cvssMetricV30", "V3.0"),
        ("cvssMetricV2", "V2.0"),
    )

    VALID_STATUSES = frozenset({
        "Received", "Awaiting Analysis", "Undergoing Analysis",
        "Analyzed", "Modified", "Rejected", "Deferred",
    })

    VALID_SEVERITIES = frozenset({"NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"})

    @staticmethod
    def _parse_dt(value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        return value.replace("T", " ")[:19]

    @staticmethod
    def _parse_date(value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        return value[:10]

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

    def extract_cvss(self, metrics: Optional[Dict[str, Any]]) -> tuple:
        if not metrics:
            return ("V3.1", None, "NONE", None, None, None)

        valid_severities = self.VALID_SEVERITIES
        for metric_key, metric_display in self.CVSS_VERSIONS:
            metric_list = metrics.get(metric_key)
            if metric_list:
                metric_item = next(
                    (item for item in metric_list if item.get("type") == "Primary"),
                    metric_list[0],
                )
                cvss_data = metric_item.get("cvssData") or {}

                raw_severity = cvss_data.get("baseSeverity") or metric_item.get("baseSeverity")
                severity = raw_severity.upper() if isinstance(raw_severity, str) else "NONE"
                if severity not in valid_severities:
                    severity = "NONE"

                score = cvss_data.get("baseScore")
                if score is None:
                    score = metric_item.get("baseScore")

                return (
                    metric_display,
                    score,
                    severity,
                    cvss_data.get("vectorString"),
                    metric_item.get("exploitabilityScore"),
                    metric_item.get("impactScore"),
                )
        return ("V3.1", None, "NONE", None, None, None)

    def extract_ssvc(self, metrics: Optional[Dict[str, Any]]) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str], Optional[str]]:
        if not isinstance(metrics, dict):
            return (None, None, None, None, None)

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
                role = ssvc_data.get("role") if ssvc_data.get("role") is not None else entry.get("role")
                version = ssvc_data.get("version") if ssvc_data.get("version") is not None else entry.get("version")
                return (
                    str(exploitation)[:64] if exploitation is not None else None,
                    str(automatable)[:64] if automatable is not None else None,
                    str(tech_impact)[:64] if tech_impact is not None else None,
                    str(role)[:64] if role is not None else None,
                    str(version)[:32] if version is not None else None,
                )
        return (None, None, None, None, None)

    def _extract_metrics_rows(self, cve_id: str, metrics: Optional[Dict[str, Any]]) -> List[tuple]:
        rows: List[tuple] = []
        if not isinstance(metrics, dict):
            return rows

        for metric_type, entries in metrics.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                source = entry.get("source")
                cvss_data = entry.get("cvssData") or {}
                ssvc_data = entry.get("ssvcData") or {}
                opts = self._normalize_ssvc_options(ssvc_data.get("options"))

                role_or_type = entry.get("type") or ssvc_data.get("role") or opts.get("exploitation")
                cvss_ver = cvss_data.get("version") or ssvc_data.get("version")
                base_score = cvss_data.get("baseScore")
                if base_score is None:
                    base_score = entry.get("baseScore")
                severity = cvss_data.get("baseSeverity") or entry.get("baseSeverity")
                vector = cvss_data.get("vectorString")
                exploitability = entry.get("exploitabilityScore")
                impact = entry.get("impactScore")

                rows.append((
                    cve_id,
                    str(metric_type)[:32],
                    str(source)[:255] if source else None,
                    str(role_or_type)[:64] if role_or_type else None,
                    str(cvss_ver)[:16] if cvss_ver else None,
                    float(base_score) if base_score is not None else None,
                    str(severity)[:32].upper() if isinstance(severity, str) else None,
                    str(vector)[:255] if vector else None,
                    float(exploitability) if exploitability is not None else None,
                    float(impact) if impact is not None else None,
                    orjson.dumps(entry).decode("utf-8"),
                ))
        return rows

    def _extract_vendor_comments(self, cve_id: str, vendor_comments: Any) -> Tuple[List[tuple], Optional[str]]:
        rows: List[tuple] = []
        if not isinstance(vendor_comments, list) or not vendor_comments:
            return rows, None

        for vc in vendor_comments:
            if not isinstance(vc, dict):
                continue
            org = vc.get("organization")
            comment = vc.get("comment") or ""
            last_mod = self._parse_dt(vc.get("lastModified"))
            rows.append((
                cve_id,
                str(org)[:255] if org else None,
                " ".join(str(comment).split()).replace("\x00", ""),
                last_mod,
            ))

        json_blob = orjson.dumps(vendor_comments).decode("utf-8") if rows else None
        return rows, json_blob

    def _process_single_item(self, item: Dict[str, Any]) -> Optional[tuple]:
        valid_statuses = self.VALID_STATUSES
        try:
            cve = item["cve"]
            cve_id = cve["id"]

            metrics = cve.get("metrics")
            cvss_version, score, severity, cvss_vector, exploitability_score, impact_score = self.extract_cvss(metrics)
            ssvc_exp, ssvc_auto, ssvc_impact, ssvc_role, ssvc_ver = self.extract_ssvc(metrics)

            description = ""
            for desc_item in cve.get("descriptions", ()):
                if desc_item.get("lang") == "en":
                    val = desc_item.get("value", "")
                    if val:
                        description = " ".join(val.split()).replace("\x00", "")
                    break

            status = cve.get("vulnStatus", "Received")
            if status not in valid_statuses:
                status = "Received"

            weaknesses = ",".join(dict.fromkeys(
                weakness_desc["value"]
                for weakness in cve.get("weaknesses", ())
                for weakness_desc in weakness.get("description", ())
                if "value" in weakness_desc
            ))

            references_urls = ",".join(dict.fromkeys(
                reference["url"]
                for reference in cve.get("references", ())
                if "url" in reference
            ))

            _, vc_json = self._extract_vendor_comments(cve_id, cve.get("vendorComments"))

            published = self._parse_dt(cve.get("published"))
            last_modified = self._parse_dt(cve.get("lastModified"))
            kev_date = self._parse_date(cve.get("cisaExploitAdd"))

            return (
                cve_id,
                status,
                published,
                last_modified,
                cvss_version,
                score,
                severity,
                cvss_vector,
                exploitability_score,
                impact_score,
                ssvc_exp,
                ssvc_auto,
                ssvc_impact,
                ssvc_role,
                ssvc_ver,
                kev_date,
                cve.get("cisaRequiredAction"),
                cve.get("cisaVulnerabilityName"),
                cve.get("sourceIdentifier", "NVD"),
                cve.get("sourceType", "Secondary"),
                description,
                weaknesses,
                references_urls,
                vc_json,
            )
        except Exception:
            return None

    def _walk_config_nodes(
        self,
        cve_id: str,
        nodes: List[Dict[str, Any]],
        parent_operator: Optional[str],
        out_rows: List[tuple],
    ) -> None:
        if not isinstance(nodes, list):
            return
        for node in nodes:
            if not isinstance(node, dict):
                continue
            op = node.get("operator") or parent_operator
            for cpe_match in node.get("cpeMatch") or ():
                if not isinstance(cpe_match, dict) or "criteria" not in cpe_match:
                    continue
                vuln_flag = cpe_match.get("vulnerable")
                out_rows.append((
                    cve_id,
                    str(cpe_match["criteria"])[:512],
                    1 if vuln_flag is True else (0 if vuln_flag is False else None),
                    str(cpe_match.get("matchCriteriaId"))[:64] if cpe_match.get("matchCriteriaId") else None,
                    str(op)[:16] if op else None,
                    cpe_match.get("versionStartIncluding"),
                    cpe_match.get("versionStartExcluding"),
                    cpe_match.get("versionEndExcluding"),
                    cpe_match.get("versionEndIncluding"),
                ))
            if node.get("nodes"):
                self._walk_config_nodes(cve_id, node["nodes"], op, out_rows)

    def _process_product_items(self, item: Dict[str, Any]) -> List[tuple]:
        try:
            cve = item["cve"]
            cve_id = cve["id"]
            configurations = cve.get("configurations")
            if not configurations:
                return []

            rows: List[tuple] = []
            for config in configurations:
                if isinstance(config, dict):
                    self._walk_config_nodes(cve_id, config.get("nodes") or [], config.get("operator"), rows)
            return rows
        except Exception:
            return []

    def process_batch(self, vulnerabilities: List[Dict[str, Any]], max_workers: int = 4) -> Dict[str, List[tuple]]:
        if not vulnerabilities:
            return {"main": [], "products": [], "metrics": [], "vendor_comments": []}

        chunk_size = max(1, len(vulnerabilities) // max_workers)
        chunks = [vulnerabilities[i : i + chunk_size] for i in range(0, len(vulnerabilities), chunk_size)]

        combined_main: List[tuple] = []
        combined_products: List[tuple] = []
        combined_metrics: List[tuple] = []
        combined_vc: List[tuple] = []

        with ProcessPoolExecutor(max_workers=max_workers) as executor:
            for res in executor.map(self._worker_chunk, chunks):
                combined_main.extend(res["main"])
                combined_products.extend(res["products"])
                combined_metrics.extend(res["metrics"])
                combined_vc.extend(res["vendor_comments"])

        return {
            "main": combined_main,
            "products": combined_products,
            "metrics": combined_metrics,
            "vendor_comments": combined_vc,
        }

    @staticmethod
    def _worker_chunk(chunk: List[Dict[str, Any]]) -> Dict[str, List[tuple]]:
        processor = nvd_processor()
        main_records: List[tuple] = []
        product_records: List[tuple] = []
        metric_records: List[tuple] = []
        vc_records: List[tuple] = []

        for item in chunk:
            if main_res := processor._process_single_item(item):
                main_records.append(main_res)
                cve_obj = item.get("cve") or {}
                cve_id = cve_obj.get("id")
                if cve_id:
                    metric_records.extend(processor._extract_metrics_rows(cve_id, cve_obj.get("metrics")))
                    vc_rows, _ = processor._extract_vendor_comments(cve_id, cve_obj.get("vendorComments"))
                    vc_records.extend(vc_rows)
            if prod_res := processor._process_product_items(item):
                product_records.extend(prod_res)

        return {
            "main": main_records,
            "products": product_records,
            "metrics": metric_records,
            "vendor_comments": vc_records,
        }