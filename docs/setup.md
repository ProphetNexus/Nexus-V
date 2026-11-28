# Nexus-V Setup Guide

This guide covers both the **automated setup** (recommended) and the **manual configuration** process for setting up Nexus-V.

---

## Prerequisites

Before running the setup, ensure you have the following installed on your system:
* Python 3.8+ (with `venv`)
* MariaDB / MySQL server running locally or accessible remotely
* Git

---

## Option 1: Automated Setup (`setup.sh`)

*Use this method for a fast, streamlined deployment. The script will interactively prompt you for your credentials **before** installing anything, generate your config files, set up your virtual environment, install all Python dependencies, and initialize the MariaDB schema automatically.*

1. Make sure you are in the project root folder (`Nexus-V/`).
2. Run the setup script:
   ```bash
   ./setup.sh
   ```
3. Follow the interactive prompts to provide:
   * MariaDB Host (default: `localhost`)
   * MariaDB Port (default: `3306`)
   * MariaDB Database Name (default: `nexus_v`)
   * MariaDB Username (default: `root`)
   * MariaDB Password
   * NVD API Key (leave blank if you want to use public unauthenticated rate limits)

Once completed, the virtual environment will be ready and your database schema initialized. You can start the application with:
```bash
source .venv/bin/activate
python main.py
```

---

## Option 2: Manual Setup

*Use this method if you do not have your API key or database credentials yet, or if you prefer to configure every part of the environment manually.*

### Step 1: Initialize Configuration Files
Navigate to the `configs/` directory and copy the template files to their active variants:
```bash
cd configs/
cp db.env.example db.env
cp ak.env.example ak.env
```

### Step 2: Edit Database Credentials (`configs/db.env`)
Open `configs/db.env` in your text editor and fill in your MariaDB connection details:
```env
DB_HOST=localhost
DB_PORT=3306
DB_NAME=CVE_DB
DB_USER=your_db_user
DB_PASSWORD=your_db_password
```

### Step 3: Edit API Key (`configs/ak.env`)
Open `configs/ak.env` and insert your NVD API key (or set it to `NONE` to use public unauthenticated rate limits):
```env
NVD_API_KEY=your_nvd_api_key_or_NONE
```

### Step 4: Create Virtual Environment & Install Dependencies
Return to the project root directory, create a Python virtual environment, activate it, and install the required packages:
```bash
cd ..
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 5: Initialize the Database Schema
Once your MariaDB instance is running and your database credentials are set, execute the template SQL script manually against your database server:
```bash
mysql -h localhost -u your_db_user -p nexus_v < configs/mariadb_template.sql
```