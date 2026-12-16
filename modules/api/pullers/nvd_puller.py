import os
import time
import random
import threading
import orjson
import requests
from requests.adapters import HTTPAdapter
from dotenv import load_dotenv
from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Generator, List, Dict, Optional
from modules.project_root import get_project_root


class nvd_puller:

    def __init__(self):
        self.config_path = None
        self.root_path = get_project_root(__file__, fallback_parents=4)
        self.api_key = self._load_config()
        self._rate_lock = threading.Lock()
        self._sessions_lock = threading.Lock()
        self._last_request_time = 0.0
        self._thread_local = threading.local()
        self._sessions: List[requests.Session] = []

        if self.api_key:
            self.max_workers = 5
            self.min_interval = 0.65
        else:
            self.max_workers = 1
            self.min_interval = 6.2

        self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def _load_config(self) -> Optional[str]:
        try:
            if self.config_path is None:
                self.config_path = self.root_path / "configs" / "ak.env"
            if self.config_path.exists():
                load_dotenv(dotenv_path=self.config_path, override=True)
                api_key = os.getenv("NVD_API_KEY")
                return api_key.strip() if api_key and api_key.upper() != "NONE" else None
        except Exception as e:
            raise RuntimeError(f"Error loading configuration: {e}") from e
        return None

    def _get_session(self) -> requests.Session:
        session = getattr(self._thread_local, "session", None)
        if session is None:
            session = requests.Session()
            adapter = HTTPAdapter(pool_connections=2, pool_maxsize=4)
            session.mount("https://", adapter)
            session.headers.update({
                "Accept-Encoding": "gzip, deflate",
                **({"apiKey": self.api_key} if self.api_key else {}),
            })
            self._thread_local.session = session
            with self._sessions_lock:
                self._sessions.append(session)
        return session

    def close(self) -> None:
        with self._sessions_lock:
            for session in self._sessions:
                try:
                    session.close()
                except Exception:
                    pass
            self._sessions.clear()
        self._thread_local = threading.local()

    def _wait_for_rate_limit(self):
        with self._rate_lock:
            now = time.monotonic()
            elapsed = now - self._last_request_time
            wait_time = self.min_interval - elapsed
            if wait_time > 0:
                time.sleep(wait_time + random.uniform(0.02, 0.08))
            self._last_request_time = time.monotonic()

    def _fetch_batch(self, params: Dict[str, Any], start_index: int) -> List[Dict[str, Any]]:
        local_params = {**params, "startIndex": start_index}
        max_retries = 5
        session = self._get_session()

        for attempt in range(max_retries):
            try:
                self._wait_for_rate_limit()
                response = session.get(self.base_url, params=local_params, timeout=30)

                if response.status_code == 200:
                    return orjson.loads(response.content).get("vulnerabilities", [])

                if response.status_code in {403, 429, 500, 502, 503, 504}:
                    retry_after = float(response.headers.get("Retry-After", 6))
                    backoff = (2 ** attempt) + retry_after + random.uniform(0.1, 0.5)
                    time.sleep(backoff)
                    continue

                response.raise_for_status()
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                if attempt == max_retries - 1:
                    raise
                time.sleep((2 ** attempt) + random.uniform(0.1, 0.5))

        raise RuntimeError(f"Failed to fetch NVD batch at startIndex={start_index} after {max_retries} retries.")

    def _iter_window(self, params: Dict[str, Any], chunk_size: int) -> Generator[List[Dict[str, Any]], None, None]:
        window_params = {**params, "resultsPerPage": chunk_size, "startIndex": 0}
        self._wait_for_rate_limit()
        session = self._get_session()
        r = session.get(self.base_url, params=window_params, timeout=30)
        r.raise_for_status()

        payload = orjson.loads(r.content)
        total = payload.get("totalResults", 0)

        first_batch = payload.get("vulnerabilities", [])
        if first_batch:
            yield first_batch

        if total <= chunk_size:
            return

        offsets = range(chunk_size, total, chunk_size)
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = executor.map(lambda off: self._fetch_batch(window_params, off), offsets)
            for batch in futures:
                if batch:
                    yield batch

    def stream_raw_data(
        self,
        mode: str = "lastmod",
        previous_days: int = 0,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> Generator[List[Dict[str, Any]], None, None]:
        chunk_size = 1000
        now = datetime.now(timezone.utc)
        eff_end = end_date if end_date is not None else now
        if eff_end.tzinfo is None:
            eff_end = eff_end.replace(tzinfo=timezone.utc)

        if mode in ("all", "full"):
            yield from self._iter_window({}, chunk_size)
            return

        if mode == "lastmod":
            if start_date is not None:
                eff_start = start_date if start_date.tzinfo is not None else start_date.replace(tzinfo=timezone.utc)
            else:
                eff_start = eff_end - timedelta(days=previous_days)

            if eff_start >= eff_end:
                return

            cursor_start = eff_start
            while cursor_start < eff_end:
                cursor_end = min(cursor_start + timedelta(days=120), eff_end)
                params = {
                    "lastModStartDate": cursor_start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "lastModEndDate": cursor_end.strftime("%Y-%m-%dT%H:%M:%S.000"),
                }
                yield from self._iter_window(params, chunk_size)
                cursor_start = cursor_end
            return

        raise ValueError(f"Unsupported NVD pull mode: {mode}")