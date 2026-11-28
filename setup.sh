#!/usr/bin/env bash
set -euo pipefail

# Resolves the true physical directory of setup.sh even if called via full path or symlink
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
PROJECT_ROOT="$(dirname "$SCRIPT_PATH")"
CONFIG_DIR="$PROJECT_ROOT/configs"
SQL_TEMPLATE="$CONFIG_DIR/mariadb_template.sql"
VENV_DIR="$PROJECT_ROOT/.venv"
REQUIREMENTS_FILE="$PROJECT_ROOT/requirements.txt"

# Sanity check to ensure we are anchored to the real Nexus-V root
if [ ! -f "$PROJECT_ROOT/main.py" ] || [ ! -d "$CONFIG_DIR" ]; then
    echo "[!] Error: Could not locate main.py or configs/ relative to $PROJECT_ROOT."
    echo "    Ensure setup.sh remains inside the Nexus-V root directory."
    exit 1
fi

echo "=== Nexus-V Interactive Setup ==="
echo "[*] Target Project Directory: $PROJECT_ROOT"

# 1. Prompt for DB credentials and NVD API Key BEFORE installing anything
echo ""
echo "--- Please provide your database credentials and API key ---"
read -rp "Enter MariaDB Host [localhost]: " DB_HOST
DB_HOST=${DB_HOST:-localhost}

read -rp "Enter MariaDB Port [3306]: " DB_PORT
DB_PORT=${DB_PORT:-3306}

read -rp "Enter MariaDB Database Name [CVE_DB]: " DB_NAME
DB_NAME=${DB_NAME:-CVE_DB}

read -rp "Enter MariaDB Username [root]: " DB_USER
DB_USER=${DB_USER:-root}

read -rsp "Enter MariaDB Password: " DB_PASS
echo ""

read -rp "Enter NVD API Key (leave blank for NONE): " NVD_KEY
NVD_KEY=${NVD_KEY:-NONE}
echo ""

# 2. Write credentials to configs/db.env and configs/ak.env
cat > "$CONFIG_DIR/db.env" <<EOF
DB_HOST=$DB_HOST
DB_PORT=$DB_PORT
DB_NAME=$DB_NAME
DB_USER=$DB_USER
DB_PASSWORD=$DB_PASS
EOF
chmod 600 "$CONFIG_DIR/db.env"

cat > "$CONFIG_DIR/ak.env" <<EOF
NVD_API_KEY=$NVD_KEY
EOF
chmod 600 "$CONFIG_DIR/ak.env"

echo "[+] Saved credentials to $CONFIG_DIR/db.env and $CONFIG_DIR/ak.env."

# Copy any remaining missing .example files automatically
for example_file in "$CONFIG_DIR"/*.example; do
    [ -e "$example_file" ] || continue
    target_file="${example_file%.example}"
    if [ ! -f "$target_file" ]; then
        cp "$example_file" "$target_file"
        echo "[+] Created $(basename "$target_file") from template."
    fi
done

# 3. Virtual Environment & Requirements Installation
if [ -d "$VENV_DIR" ]; then
    echo "[*] Found existing virtual environment (.venv)."
else
    echo "[*] Creating virtual environment (.venv)..."
    python3 -m venv "$VENV_DIR"
fi

echo "[*] Activating virtual environment and installing dependencies..."
source "$VENV_DIR/bin/activate"
pip install --upgrade pip --quiet

if [ -f "$REQUIREMENTS_FILE" ]; then
    pip install -r "$REQUIREMENTS_FILE" --quiet
    echo "[+] Python dependencies installed successfully."
else
    echo "[!] Warning: requirements.txt not found at $REQUIREMENTS_FILE"
fi

# 4. Initialize the MariaDB database schema automatically
if [ -f "$SQL_TEMPLATE" ]; then
    echo "[*] Running schema template from $SQL_TEMPLATE..."
    if [ -n "$DB_PASS" ]; then
        mysql -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USER" -p"$DB_PASS" < "$SQL_TEMPLATE" 2>/dev/null || true
    else
        mysql -h "$DB_HOST" -P "$DB_PORT" -u "$DB_USER" < "$SQL_TEMPLATE" 2>/dev/null || true
    fi
    echo "[+] Database schema initialization step completed."
else
    echo "[!] Warning: SQL template not found at $SQL_TEMPLATE"
fi

echo "=== Setup Complete! Run 'source .venv/bin/activate && python main.py' to start. ==="