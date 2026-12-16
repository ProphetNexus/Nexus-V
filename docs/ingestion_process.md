### `ingestion_process.md`

```markdown
# Ingestion Process: Step-by-Step Workflow

This document outlines the technical process for how Nexus-V pulls security data from external APIs, persists it into MariaDB, and exposes both on-demand syncs and analytics queries across the CLI and Flask web UI.

## 1. Initialization, Path Resolution, and Orchestration
All modules resolve paths relative to the project root via `get_project_root` (`modules/project_root.py`) so scripts, background sync workers, and web routes behave consistently regardless of the current working directory.

Data ingestion can be started from `main.py` (`run_sync` via the CLI menu) or from the web UI's **Settings** page (`/settings`), which triggers `/api/sync` in a background worker thread and polls `/api/sync/status` while `APIManager` runs.

### A. Database Orchestration & Connection Pooling (`db_orchestrator.py` / `db_pool.py`)
`DatabaseManager` unifies `DatabasePool`, `DBReader`, and `Upsert` into a single database orchestration layer:
- **Singleton Pool (`DatabasePool`)**: Ensures a single connection pool is created for the application lifecycle using credentials from `configs/db.env`.
- **Pool Configuration**: Establishes a `PooledDB` pool of up to 15 MySQL connections (with 5 minimum cached and automatic ping/reconnection enabled) to serve concurrent reads and writes safely.
- **Query Execution (`DBReader`)**: Loads named SQL queries from `configs/queries.conf`, binds parameterized values (such as `start_date` and `end_date` time windows), and returns query results for `Graph_Manager`.

### B. Component Assembly (`api_orchestrator.py`)
`APIManager` initializes and coordinates the ingestion pipeline components using the shared database pool:
- `NVDFetcher` & `MITREFetcher`: Handle HTTP requests, rate pacing, and API/matrix retrieval.
- `NVDProcessor` & `MITREProcessor`: Transform raw payloads into structured tuples ready for database insertion.
- `Upsert`: Executes bulk SQL writes and conflict handling against `CVE_DB`.

---

## 2. NVD (CVE) Ingestion Flow
Triggered by `APIManager.run_nvd_sync(mode, days, start_date, end_date, use_last_sync, overlap_minutes, sync_key)`, this flow handles high-volume vulnerability data using a bounded streaming pipeline.

### Step 1: Bounded Request Streaming (`nvd_puller.py`)
- **Window & Chunk Sizing**: `NVDFetcher` computes or accepts the requested time window (respecting NVD API 2.0 window constraints in `lastmod` mode and optional `sync_state` tracking) and fetches in chunks of up to **2,000 records per request** (`CHUNK_LIMIT = 2000`) to minimize HTTP round-trips.
- **Initial Discovery**: Executes an initial request to determine `totalResults` and yields the first vulnerability batch immediately.
- **Sliding Window Backpressure**: Uses a `ThreadPoolExecutor` with a bounded sliding window (`wait(..., return_when=FIRST_COMPLETED)`), keeping only a limited set of concurrent requests (`max_workers * 2`) in flight at once so network fetches naturally pace themselves to database writes.
- **Thread-Safe Rate Limiting**: A lock-protected token pacer enforces request pacing (`0.65s` with `NVD_API_KEY` across 5 workers; `6.2s` without a key on 1 worker) and retries `429` / `5xx` responses with backoff.
- **Fast JSON Decoding**: Parses API responses directly from raw bytes using `orjson` for low overhead.

### Step 2: Parallel Transformation & Memory Cleanup (`nvd_processor.py` & `api_orchestrator.py`)
- Raw JSON batches are passed to `NVDProcessor.process_batch()`.
- **Multi-Core Parallelization**: Uses a `ProcessPoolExecutor` (scaled to available CPU cores via `os.cpu_count()`) to parse chunks across separate processes without GIL contention.
- **Modular Record Extraction**: Splits parsing into dedicated helpers (`_process_single_item` for CVE metadata, CVSS metrics, CISA KEV fields, weaknesses, and vendor comments; `_process_product_items` for affected CPE entries and version boundaries) so a malformed product node does not drop a valid CVE record.
- `api_orchestrator.py` explicitly releases (`del raw_batch`) raw JSON payloads after transformation so memory can be reclaimed before SQL execution.

### Step 3: Sub-Chunked Database Upsert (`db_filler.py`)
- `Upsert` borrows a connection from the shared pool.
- **Chunked Batch Ingestion**: Splits CVE, metric, vendor comment, and CPE product rows into sub-chunks of **2,000 rows** to keep SQL packet sizes and memory usage bounded.
- **Bulk Insertion & Conflict Handling**: Executes `cursor.executemany()` using `ON DUPLICATE KEY UPDATE` for upserts and `INSERT IGNORE` for non-duplicating records/mappings.
- **Iterative Binary Splitting**: Retries transient lock timeouts or deadlocks (`1205`, `1213`), and iteratively halves any failing batch to isolate bad records while persisting valid rows.
- `api_orchestrator.py` frees `processed_batch` once a batch is committed before moving to the next batch.

---

## 3. MITRE ATT&CK Ingestion Flow
Triggered by `APIManager.run_mitre_sync()`, this flow refreshes MITRE ATT&CK tactics, techniques, sub-techniques, and tactic-to-technique mappings.

### Step 1: Matrix Fetching (`mitre_puller.py`)
- `MITREFetcher` retrieves raw STIX matrix data for Enterprise, Mobile, and ICS ATT&CK frameworks.

### Step 2: Single-Pass Framework Processing (`mitre_processor.py`)
- Iterates through STIX objects in a single pass to extract lightweight tuples for **Tactics**, **Techniques**, **Sub-Techniques**, and **Technique-Tactic Mappings**.
- Frees raw matrix objects via `del raw_matrix` immediately after processing.

### Step 3: Relational Persistence (`db_filler.py`)
`save_mitre_framework()` persists records in foreign-key order:
1. Upsert tactics into `attack_tactics`.
2. Upsert base techniques into `attack_techniques`.
3. Upsert sub-techniques referencing parent technique IDs into `attack_techniques`.
4. Insert relational pairs into `technique_tactics` using `INSERT IGNORE`.

---

## 4. Error Handling, Logging & Cleanup
Across CLI syncs, background web UI syncs, and graph generation:
- **Transaction Safety**: Batch database writes use explicit transactions and issue `rollback()` on unrecoverable errors.
- **Pool Hygiene**: `finally` blocks in `db_filler.py` and `APIManager.close()` ensure cursors, connections, and worker pools are cleaned up properly.
- **Centralized Logging**: `log_manager` (`modules/logger.py`) writes logs according to `configs/logs.conf` (log directory, level, max file size, and backup count), recording sync milestones, warnings, errors, and critical failures.