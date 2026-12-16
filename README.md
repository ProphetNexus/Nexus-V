# Nexus-V

> **Status:** Under Active Development
> **Type:** Cybersecurity Dashboard & Penetration Testing Tool

**Nexus-V** is a modular cybersecurity platform designed for vulnerability tracking, threat intelligence aggregation, and security posture analysis. The core engine ingests and synchronizes vulnerability records from the National Vulnerability Database (NVD CVEs) and adversarial tactics from the MITRE ATT&CK framework into a MariaDB/MySQL backend, supporting both interactive CLI workflows and a Flask-based web dashboard.

## Core Features

- **Automated Threat Ingestion:** Multi-threaded NVD CVE harvesting with bounded sliding-window streaming, rate pacing, retry logic, and sub-chunked batch processing.
- **Framework Synchronization:** Automated parsing and upserting of enterprise, mobile, and ICS MITRE ATT&CK matrices (tactics, techniques, sub-techniques, and mappings).
- **Database Orchestration & Pooling:** Centralized `DatabaseManager` backed by thread-safe connection pooling (`dbutils`), parameterized query execution, and iterative batch-splitting error isolation.
- **Dynamic Visualization & Overrides:** Configuration-driven charting (`Graph_Manager`) with runtime chart-type and smoothing overrides available in both the CLI and web interface.
- **Flask Web Dashboard & Sync Controls:** Responsive web UI featuring interactive Plotly.js charts, graph overrides, background database synchronization with live status polling, and an extensible settings view.
- **Configurable Network & Optional TLS:** Externalized bind host, port, and optional SSL/TLS certificate settings via `configs/ui.conf` for standalone deployment.
- **Centralized Logging:** Rotating file logger (`log_manager`) configured via `configs/logs.conf` across diagnostic severity levels.

## Project Structure

- `main.py` — Interactive CLI entry point for graph generation, database syncs, and launching the Flask web UI.
- `setup.sh` — Automated setup script for environment configuration, dependency installation, and database initialization.
- `modules/` — Core modules including path resolution (`project_root.py`), logging, API pullers/processors, database pool/reader/writer components, and graphing utilities.
- `orchestrators/` — High-level managers coordinating API ingestion (`api_orchestrator.py`), database operations (`db_orchestrator.py`), and graph generation (`graph_orchestrator.py`).
- `ui/` — Flask application (`app.py`), HTML templates, and static assets for the dashboard and settings pages.
- `configs/` — Configuration files for database credentials, API keys, SQL queries, chart defaults, logging, and UI network/TLS settings.
- `docs/` — Project documentation, including setup and ingestion workflow guides.
- `logs/` — Rotating output logs categorized by severity level.