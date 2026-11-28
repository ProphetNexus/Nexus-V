# # Nexus-V

\> \*\*Status:\*\* Under Active Development  

\> \*\*Type:\*\* Cybersecurity Dashboard & Penetration Testing Tool

\*\*Nexus-V\*\* is an advanced cybersecurity platform designed for vulnerability tracking, threat intelligence aggregation, and security posture analysis. The core engine ingests and synchronizes real-time vulnerability records from the National Vulnerability Database (NVD CVEs) and adversarial tactics from the MITRE ATT&CK framework, processing them into a high-performance MySQL/MariaDB backend for analysis and visualization.

\## Core Features

\* \*\*Automated Threat Ingestion:\*\* Multi-threaded NVD CVE harvesting with intelligent rate-limiting, chunk-retry logic, and batch processing.

\* \*\*Framework Synchronization:\*\* Automated parsing and upserting of enterprise, mobile, and ICS MITRE ATT&CK matrices (tactics, techniques, sub-techniques, and mappings).

\* \*\*Robust Database Pooling:\*\* Thread-safe MySQL connection pooling (\`dbutils\`) with recursive chunk-splitting error isolation to prevent deadlock failures.

\* \*\*Logging & Telemetry:\*\* Centralized rotating file logger capturing tiered diagnostic output across debug, info, warning, and error levels.

\* \*\*Visualization & Orchestration:\*\* Built-in query readers and graphing managers designed to generate time-series vulnerability trends and metrics.

\## Project Structure

\* \`main.py\` — Execution entry point for synchronization and visualization cycles.

\* \`modules/\` — Core application logic including API pullers, data processors, database layers, and graphing engines.

\* \`configs/\` — Configuration files for environment credentials, queries, and logging settings.

\* \`logs/\` — Rotating output logs categorized by severity level.Nexus-V

> **Status:** Under Active Development
>
> **Type:** Cybersecurity Dashboard & Penetration Testing Tool

**Nexus-V** is an advanced cybersecurity platform designed for vulnerability tracking, threat intelligence aggregation, and security posture analysis. The core engine ingests and synchronizes real-time vulnerability records from the National Vulnerability Database (NVD CVEs) and adversarial tactics from the MITRE ATT&CK framework, processing them into a high-performance MySQL/MariaDB backend for analysis and visualization.

## Core Features

* **Automated Threat Ingestion:** Multi-threaded NVD CVE harvesting with intelligent rate-limiting, chunk-retry logic, and batch processing.

* **Framework Synchronization:** Automated parsing and upserting of enterprise, mobile, and ICS MITRE ATT&CK matrices (tactics, techniques, sub-techniques, and mappings).

* **Robust Database Pooling:** Thread-safe MySQL connection pooling (`dbutils`) with recursive chunk-splitting error isolation to prevent deadlock failures.

* **Logging & Telemetry:** Centralized rotating file logger capturing tiered diagnostic output across debug, info, warning, and error levels.

* **Visualization & Orchestration:** Built-in query readers and graphing managers designed to generate time-series vulnerability trends and metrics.

## Project Structure

* `main.py` — Execution entry point for synchronization and visualization cycles.

* `setup.sh` — Automated setup script for environment configuration and database initialization.

* `modules/` — Core application logic including API pullers, data processors, database layers, and graphing engines.

* `configs/` — Configuration files for environment credentials, queries, and logging settings.

* `docs/` — Project documentation, including the [Setup Guide](docs/setup_guide.md).

* `logs/` — Rotating output logs categorized by severity level.