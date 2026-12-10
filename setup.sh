#!/usr/bin/env bash
set -euo pipefail

# Resolves the true physical directory of setup.sh even if called via full path or symlink
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
PROJECT_ROOT="$(dirname "$SCRIPT_PATH")"
CONFIG_DIR="$PROJECT_ROOT/configs"
SQL_TEMPLATE="$CONFIG_DIR/mariadb_template.sql"
VENV_DIR="$PROJECT_ROOT/.venv"
REQUIREMENTS_FILE="$PROJECT_ROOT/requirements.txt"

TMP_CNF=""
TMP_SQL=""
cleanup() {
    [ -n "${TMP_CNF:-}" ] && [ -f "$TMP_CNF" ] && rm -f "$TMP_CNF"
    [ -n "${TMP_SQL:-}" ] && [ -f "$TMP_SQL" ] && rm -f "$TMP_SQL"
}
trap cleanup EXIT

# Sanity check to ensure the script is anchored to the real Nexus-V root
if [ ! -f "$PROJECT_ROOT/main.py" ] || [ ! -d "$CONFIG_DIR" ]; then
    echo "[!] Error: Could not locate main.py or configs/ relative to $PROJECT_ROOT."
    echo "    Ensure setup.sh remains inside the Nexus-V root directory."
    exit 1
fi

echo "=== Nexus-V Interactive Setup ==="
echo "[*] Target Project Directory: $PROJECT_ROOT"

# Prompt for DB credentials and NVD API Key before installing anything
echo ""
echo "--- Please provide your database credentials and API key ---"
read -rp "Enter MariaDB Host [localhost]: " DB_HOST
DB_HOST=${DB_HOST:-localhost}

read -rp "Enter MariaDB Port [3306]: " DB_PORT
DB_PORT=${DB_PORT:-3306}

read -rp "Enter MariaDB Database Name [CVE_DB]: " DB_NAME
DB_NAME=${DB_NAME:-CVE_DB}

if [[ ! "$DB_NAME" =~ ^[a-zA-Z0-9_]+$ ]]; then
    echo "[!] Error: Database name must contain only letters, numbers, and underscores."
    exit 1
fi

read -rp "Enter MariaDB Username [root]: " DB_USER
DB_USER=${DB_USER:-root}

read -rsp "Enter MariaDB Password: " DB_PASS
echo ""

read -rp "Enter NVD API Key (leave blank for NONE): " NVD_KEY
NVD_KEY=${NVD_KEY:-NONE}
echo ""

# Write credentials to configs/db.env and configs/ak.env
cat > "$CONFIG_DIR/db.env" <<EOF
DB_HOST="$DB_HOST"
DB_PORT="$DB_PORT"
DB_NAME="$DB_NAME"
DB_USER="$DB_USER"
DB_PASSWORD="$DB_PASS"
EOF
chmod 600 "$CONFIG_DIR/db.env"

cat > "$CONFIG_DIR/ak.env" <<EOF
NVD_API_KEY="$NVD_KEY"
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

# Virtual Environment & Requirements Installation
if [ -d "$VENV_DIR" ]; then
    echo "[*] Found existing virtual environment (.venv)."
else
    echo "[*] Creating virtual environment (.venv)..."
    if ! python3 -m venv "$VENV_DIR"; then
        echo "[!] Error: Failed to create virtual environment. Ensure python3-venv is installed."
        exit 1
    fi
fi

echo "[*] Activating virtual environment and installing dependencies..."
# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"
pip install --upgrade pip --quiet

if [ -f "$REQUIREMENTS_FILE" ]; then
    pip install -r "$REQUIREMENTS_FILE" --quiet
    echo "[+] Python dependencies installed successfully."
else
    echo "[!] Warning: requirements.txt not found at $REQUIREMENTS_FILE"
fi

# Initialize the MariaDB database schema automatically using the chosen DB_NAME
if [ -f "$SQL_TEMPLATE" ]; then
    if command -v mysql >/dev/null 2>&1; then
        echo "[*] Running schema template for database '$DB_NAME'..."
        TMP_CNF="$(mktemp)"
        TMP_SQL="$(mktemp)"
        chmod 600 "$TMP_CNF" "$TMP_SQL"

        cat > "$TMP_CNF" <<EOF
[client]
host=$DB_HOST
port=$DB_PORT
user=$DB_USER
password=$DB_PASS
EOF

        sed "s/\`CVE_DB\`/\`$DB_NAME\`/g" "$SQL_TEMPLATE" > "$TMP_SQL"

        if mysql --defaults-extra-file="$TMP_CNF" < "$TMP_SQL"; then
            echo "[+] Database '$DB_NAME' schema initialization completed."
        else
            echo "[!] Warning: Schema initialization returned a non-zero exit code. Check MariaDB connection/privileges."
        fi
    else
        echo "[!] Warning: 'mysql' client not found; skipping automatic schema import."
    fi
else
    echo "[!] Warning: SQL template not found at $SQL_TEMPLATE"
fi

echo "=== Setup Complete! Run 'source .venv/bin/activate && python main.py' to start. ==="