# Nexus-V Setup Guide

This guide covers both the **automated setup** (recommended) and the **manual configuration** process for deploying Nexus-V.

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

*Use this method for a fast, streamlined deployment. The script interactively prompts you for your credentials **before** installing anything, generates your active configuration files, sets up your Python virtual environment, installs all dependencies, and initializes the MariaDB schema automatically.*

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

*Use this method if you prefer to configure each component manually or are setting up an environment without interactive prompts.*

### Step 1: Initialize Configuration Files
From the project root (`Nexus-V/`), copy the example configuration templates to their active filenames:
```bash
cp configs/db.env.example configs/db.env
cp configs/ak.env.example configs/ak.env
cp configs/logs.conf.example configs/logs.conf 2>/dev/null || true
```

### Step 2: Configure Database Credentials (`configs/db.env`)
Open `configs/db.env` in your text editor and set your MariaDB connection details:
```env
DB_HOST="localhost"
DB_PORT="3306"
DB_NAME="CVE_DB"
DB_USER="your_db_user"
DB_PASSWORD="your_db_password"
```

### Step 3: Configure NVD API Key (`configs/ak.env`)
Open `configs/ak.env` and add your NVD API key (or leave it as `NONE` to use unauthenticated public rate limits):
```env
NVD_API_KEY="your_nvd_api_key_or_NONE"
```

### Step 4: Create Virtual Environment & Install Dependencies
From the project root (`Nexus-V/`), create and activate a Python virtual environment, then install `requirements.txt`:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 5: Initialize the Database Schema
Once MariaDB is running and your database user has privileges to create databases/tables, import `configs/mariadb_template.sql`:
```bash
mysql -h localhost -P 3306 -u your_db_user -p < configs/mariadb_template.sql
```
*(Note: If `mariadb_template.sql` does not include `CREATE DATABASE` / `USE`, create `CVE_DB` first and pass `CVE_DB` before `< configs/mariadb_template.sql`.)*

### Step 6: Verify & Run
With `.venv` active, verify your imports and launch `main.py`:
```bash
python -c "import plotly, yaml, pandas, dotenv, MySQLdb, dbutils, dateutil, requests, orjson; print('Environment OK')"
python main.py
```