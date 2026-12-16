# Nexus-V Setup Guide

This guide covers both the **automated setup** and the **manual configuration** process for deploying Nexus-V across CLI graph generation, database synchronization, and the Flask web dashboard.

---

## Prerequisites

Before running the setup, ensure you have the following installed on your system:
- **Python 3.10+** with `venv` and development headers (e.g., `python3-venv`, `python3-dev`)
- **C compiler and MariaDB/MySQL client headers** required to build `mysqlclient` (e.g., `build-essential`, `default-libmysqlclient-dev`)
- **MariaDB / MySQL server** running locally or accessible remotely (plus the `mariadb-client` / `mysql` CLI if importing the schema locally)
- **Git**

On a fresh Debian/Ubuntu system, you can install these system prerequisites with:
```bash
sudo apt update
sudo apt install -y git python3-venv python3-dev default-libmysqlclient-dev build-essential mariadb-client
```

---

## Option 1: Automated Setup (`setup.sh`)

Use this method for a fast, streamlined deployment. The script interactively prompts you for your configuration values before installing packages, generates active configuration files under `configs/`, sets up your Python virtual environment, installs dependencies, and initializes the MariaDB schema.

1. Make sure you are in the project root directory (`Nexus-V/`):
   ```bash
   cd /path/to/Nexus-V
   ```
2. Ensure the script is executable and run it:
   ```bash
   chmod +x setup.sh
   ./setup.sh
   ```
3. Follow the interactive prompts to provide:
   - **MariaDB Host** (default: `localhost`)
   - **MariaDB Port** (default: `3306`)
   - **MariaDB Database Name** (default: `CVE_DB`)
   - **MariaDB Username** (default: `root`)
   - **MariaDB Password**
   - **NVD API Key** (leave blank to default to `NONE` for unauthenticated public rate limits)

Once completed, your `.venv` virtual environment will be ready, `configs/db.env` and `configs/ak.env` will be populated, and your database schema will be initialized. Start the application with:
```bash
source .venv/bin/activate
python main.py
```

---

## Option 2: Manual Setup

Use this method if you prefer to configure each component manually or are setting up an environment without interactive prompts.

### Step 1: Initialize Configuration Files
From the project root (`Nexus-V/`), copy any example templates to their active filenames if needed, and verify your active files in `configs/`:
```bash
cp configs/db.env.example configs/db.env 2>/dev/null || true
cp configs/ak.env.example configs/ak.env 2>/dev/null || true
cp configs/logs.conf.example configs/logs.conf 2>/dev/null || true
cp configs/ui.conf.example configs/ui.conf 2>/dev/null || true
```

Key configuration files in `configs/` include:
- `configs/db.env`: MariaDB connection settings (`DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`).
- `configs/ak.env`: NVD API key (`NVD_API_KEY`, or `NONE` for public rate limits).
- `configs/queries.conf`: Parameterized SQL queries for visualizations and CVE details.
- `configs/graphs.conf`: Chart definitions, axes, colors, and smoothing window defaults.
- `configs/logs.conf`: Log directory, log level, max log file size, and rotation backup count.
- `configs/ui.conf`: Web UI bind address (`host`), listen port (`port`), and optional TLS paths (`ssl_cert`, `ssl_key`).

### Step 2: Configure Database Credentials (`configs/db.env`)
Open `configs/db.env` and set your MariaDB connection details:
```env
DB_HOST="localhost"
DB_PORT="3306"
DB_NAME="CVE_DB"
DB_USER="your_db_user"
DB_PASSWORD="your_db_password"
```

### Step 3: Configure NVD API Key (`configs/ak.env`)
Open `configs/ak.env` and add your NVD API key (or set it to `NONE` to use unauthenticated public rate limits):
```env
NVD_API_KEY="your_nvd_api_key_or_NONE"
```

### Step 4: Configure Web UI & Optional HTTPS (`configs/ui.conf`)
Open `configs/ui.conf` to set the IP address and port for the Flask web interface, and optionally configure TLS certificate and key paths (relative to the project root or absolute paths) when running standalone over HTTPS:
```yaml
ui:
  host: "127.0.0.1"
  port: 5000
  ssl_cert: ""
  ssl_key: ""
```

### Step 5: Create Virtual Environment & Install Dependencies
From the project root (`Nexus-V/`), create and activate a Python virtual environment, then install `requirements.txt`:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 6: Initialize the Database Schema
Once MariaDB is running and your database user has privileges to create databases/tables, import `configs/mariadb_template.sql`:
```bash
mysql -h localhost -P 3306 -u your_db_user -p < configs/mariadb_template.sql
```
*(Note: `configs/mariadb_template.sql` creates `CVE_DB` if it does not exist, selects it with `USE`, creates all required tables and views (`v_cve_products` and `v_cve_primary_cwe`), and sets up indexes and foreign keys.)*

### Step 7: Verify & Run
With `.venv` active, verify your imports and launch `main.py`:
```bash
python -c "import plotly, yaml, pandas, dotenv, MySQLdb, dbutils, dateutil, requests, orjson, flask; print('Environment OK')"
python main.py
```

From the interactive menu in `main.py`, you can:
1. Generate a graph interactively with optional chart-type and smoothing overrides.
2. Run a database sync (incremental `lastmod` update or full pull) for NVD CVEs and/or MITRE ATT&CK.
3. Launch the Flask web UI using the host, port, and optional SSL context defined in `configs/ui.conf`.