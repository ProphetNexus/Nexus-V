from dataclasses import dataclass
from typing import Any, List, Dict, Optional
from concurrent.futures import ProcessPoolExecutor


@dataclass(slots=True)
class CVERecord:
    cve_id: str
    vuln_status: str
    published: Optional[str]
    last_modified: Optional[str]
    cvss_version: str
    score: Optional[float]
    severity: str
    cvss_vector: Optional[str]
    exploitability_score: Optional[float]
    impact_score: Optional[float]
    cisa_kev_date: Optional[str]
    cisa_action: Optional[str]
    cisa_vulnerability_name: Optional[str]
    source_identifier: str
    source_type: str
    description: str
    weaknesses: str
    references_urls: str

    def to_tuple(self) -> tuple:
        return (
            self.cve_id, self.vuln_status, self.published, self.last_modified,
            self.cvss_version, self.score, self.severity, self.cvss_vector,
            self.exploitability_score, self.impact_score, self.cisa_kev_date,
            self.cisa_action, self.cisa_vulnerability_name, self.source_identifier,
            self.source_type, self.description, self.weaknesses, self.references_urls
        )


class NVDProcessor:

    CVSS_VERSIONS = (
        ('cvssMetricV40', 'V4.0'), ('cvssMetricV31', 'V3.1'),
        ('cvssMetricV30', 'V3.0'), ('cvssMetricV2',  'V2.0')
    )

    VALID_STATUSES = frozenset({
        'Received', 'Awaiting Analysis', 'Undergoing Analysis',
        'Analyzed', 'Modified', 'Rejected', 'Deferred'
    })

    VALID_SEVERITIES = frozenset({'NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'})


    def extract_cvss(self, metrics: Optional[Dict[str, Any]]) -> tuple:
        if not metrics:
            return ('V3.1', None, 'NONE', None, None, None)

        valid_severities = self.VALID_SEVERITIES
        for metric_key, metric_display in self.CVSS_VERSIONS:
            metric_list = metrics.get(metric_key)
            if metric_list:
                metric_item = next((item for item in metric_list if item.get('type') == 'Primary'), metric_list[0])
                cvss_data = metric_item.get('cvssData', {})
                
                raw_severity = cvss_data.get('baseSeverity') or metric_item.get('baseSeverity')
                severity = raw_severity.upper() if raw_severity else 'NONE'
                if severity not in valid_severities:
                    severity = 'NONE'

                score = cvss_data.get('baseScore')
                if score is None:
                    score = metric_item.get('baseScore')

                return (
                    metric_display,
                    score,
                    severity,
                    cvss_data.get('vectorString'),
                    metric_item.get('exploitabilityScore'),
                    metric_item.get('impactScore')
                )
        return ('V3.1', None, 'NONE', None, None, None)


    def _process_single_item(self, item: Dict[str, Any]) -> Optional[tuple]:
        valid_statuses = self.VALID_STATUSES
        try:
            cve = item['cve']
            cve_id = cve['id']

            cvss_version, score, severity, cvss_vector, exploitability_score, impact_score = self.extract_cvss(cve.get('metrics'))

            description = ""
            for desc_item in cve.get('descriptions', ()):
                if desc_item.get('lang') == 'en':
                    val = desc_item.get('value', '')
                    if val:
                        description = " ".join(val.split()).replace('\x00', '')
                    break

            status = cve.get('vulnStatus', 'Received')
            if status not in valid_statuses:
                status = 'Received'

            weaknesses = ",".join(dict.fromkeys(
                weakness_desc['value']
                for weakness in cve.get('weaknesses', ())
                for weakness_desc in weakness.get('description', ())
                if 'value' in weakness_desc
            ))

            references_urls = ",".join(dict.fromkeys(
                reference['url']
                for reference in cve.get('references', ())
                if 'url' in reference
            ))

            raw_pub = cve.get('published')
            raw_mod = cve.get('lastModified')
            published = raw_pub.replace('T', ' ')[:19] if raw_pub else None
            last_modified = raw_mod.replace('T', ' ')[:19] if raw_mod else None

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
                cve.get('cisaExploitAdd'),
                cve.get('cisaRequiredAction'),
                cve.get('cisaVulnerabilityName'),
                cve.get('sourceIdentifier', 'NVD'),
                cve.get('sourceType', 'Secondary'),
                description,
                weaknesses,
                references_urls
            )
        except Exception:
            return None


    def _process_product_items(self, item: Dict[str, Any]) -> List[tuple]:
        try:
            cve = item['cve']
            cve_id = cve['id']
            configurations = cve.get('configurations')
            product_records = []
            
            if configurations:
                cpes = [
                    (
                        cve_id,
                        cpe_match['criteria'][:512],
                        cpe_match.get('versionStartIncluding'),
                        cpe_match.get('versionEndExcluding'),
                        cpe_match.get('versionEndIncluding')
                    )
                    for config in configurations
                    for node in config.get('nodes', ())
                    for cpe_match in node.get('cpeMatch', ())
                    if cpe_match.get('vulnerable', True) and 'criteria' in cpe_match
                ]
                if cpes:
                    product_records.extend(cpes)
            return product_records
        except Exception:
            return []


    def process_batch(self, vulnerabilities: List[Dict[str, Any]], max_workers: int = 4) -> Dict[str, List[tuple]]:
        if not vulnerabilities:
            return {'main': [], 'products': []}

        chunk_size = max(1, len(vulnerabilities) // max_workers)
        chunks = [vulnerabilities[i:i + chunk_size] for i in range(0, len(vulnerabilities), chunk_size)]

        combined_main = []
        combined_products = []

        with ProcessPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(self._worker_chunk, chunk) for chunk in chunks]
            for future in futures:
                res = future.result()
                combined_main.extend(res['main'])
                combined_products.extend(res['products'])

        return {'main': combined_main, 'products': combined_products}


    @staticmethod
    def _worker_chunk(chunk: List[Dict[str, Any]]) -> Dict[str, List[tuple]]:
        processor = NVDProcessor()
        main_records = []
        product_records = []

        for item in chunk:
            main_res = processor._process_single_item(item)
            if main_res:
                main_records.append(main_res)
            
            prod_res = processor._process_product_items(item)
            if prod_res:
                product_records.extend(prod_res)

        return {'main': main_records, 'products': product_records}