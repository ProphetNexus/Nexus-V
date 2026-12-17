#!/usr/bin/env bash
set -euo pipefail
umask 077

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

create_private_file() {
    local target_path="$1"
    local mode="${2:-600}"
    (
        umask 077
        : > "$target_path"
        chmod "$mode" "$target_path"
    )
}

write_private_file() {
    local target_path="$1"
    local content="$2"
    local tmp_file
    tmp_file="$(mktemp "${target_path}.XXXXXX")"
    chmod 600 "$tmp_file"
    printf '%s' "$content" > "$tmp_file"
    mv -f "$tmp_file" "$target_path"
    chmod 600 "$target_path"
}

if [ ! -f "$PROJECT_ROOT/main.py" ] || [ ! -d "$CONFIG_DIR" ]; then
    echo "[!] Error: Could not locate main.py or configs/ relative to $PROJECT_ROOT."
    echo "    Ensure setup.sh remains inside the Nexus-V root directory."
    exit 1
fi

echo "=== Nexus-V Interactive Setup ==="
echo "[*] Target Project Directory: $PROJECT_ROOT"

echo ""
echo "--- Please provide your database credentials and API key ---"
read -rp "Enter MariaDB Host [localhost]: " DB_HOST
DB_HOST=${DB_HOST:-localhost}

read -rp "Enter MariaDB Port [3306]: " DB_PORT
DB_PORT=${DB_PORT:-3306}

if [[ ! "$DB_PORT" =~ ^[0-9]+$ ]] || [ "$DB_PORT" -lt 1 ] || [ "$DB_PORT" -gt 65535 ]; then
    echo "[!] Error: Port must be a valid number between 1 and 65535."
    exit 1
fi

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

chmod 700 "$CONFIG_DIR"

db_env_content=$(cat <<EOF
DB_HOST="$DB_HOST"
DB_PORT="$DB_PORT"
DB_NAME="$DB_NAME"
DB_USER="$DB_USER"
DB_PASSWORD="$DB_PASS"
EOF
)
write_private_file "$CONFIG_DIR/db.env" "${db_env_content}
"

ak_env_content=$(cat <<EOF
NVD_API_KEY="$NVD_KEY"
EOF
)
write_private_file "$CONFIG_DIR/ak.env" "${ak_env_content}
"

echo "[+] Saved credentials to $CONFIG_DIR/db.env and $CONFIG_DIR/ak.env."

for example_file in "$CONFIG_DIR"/*.example; do
    [ -e "$example_file" ] || continue
    target_file="${example_file%.example}"
    if [ ! -f "$target_file" ]; then
        install -m 640 "$example_file" "$target_file"
        echo "[+] Created $(basename "$target_file") from template."
    fi
done

if [ ! -f "$CONFIG_DIR/ui.conf" ]; then
    ui_conf_content=$(cat <<EOF
ui:
  host: "127.0.0.1"
  port: 5000
  debug: false
  allowed_hosts:
    - "127.0.0.1"
    - "localhost"
    - "::1"
  ssl_cert: ""
  ssl_key: ""
EOF
)
    write_private_file "$CONFIG_DIR/ui.conf" "${ui_conf_content}
"
    echo "[+] Created ui.conf with defaults."
fi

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
source "$VENV_DIR/bin/activate"
pip install --upgrade pip --quiet

if [ -f "$REQUIREMENTS_FILE" ]; then
    pip install -r "$REQUIREMENTS_FILE" --quiet
    echo "[+] Python dependencies installed successfully."
else
    echo "[!] Warning: requirements.txt not found at $REQUIREMENTS_FILE"
fi

if [ -f "$SQL_TEMPLATE" ]; then
    if command -v mysql >/dev/null 2>&1; then
        echo "[*] Running schema template for database '$DB_NAME'..."
        TMP_CNF="$(mktemp)"
        chmod 600 "$TMP_CNF"
        TMP_SQL="$(mktemp)"
        chmod 600 "$TMP_SQL"

        create_private_file "$TMP_CNF" 600
        cat > "$TMP_CNF" <<EOF
[client]
host=$DB_HOST
port=$DB_PORT
user=$DB_USER
password=$DB_PASS
EOF

        create_private_file "$TMP_SQL" 600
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