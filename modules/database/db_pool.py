import os
import threading
from dotenv import load_dotenv
from dbutils.pooled_db import PooledDB
import MySQLdb
from modules.project_root import get_project_root


def build_mysql_pool(
    *,
    user_keys: tuple[str, ...],
    password_keys: tuple[str, ...],
    host_keys: tuple[str, ...],
    port_keys: tuple[str, ...],
    name_keys: tuple[str, ...],
    default_db_name: str | None = None,
    maxconnections: int = 15,
    mincached: int = 5,
    label: str = "Database",
) -> PooledDB:
    root = get_project_root(__file__, fallback_parents=2)
    db_env_path = root / "configs" / "db.env"
    if db_env_path.exists():
        load_dotenv(dotenv_path=db_env_path, override=False)

    def _first_env(keys: tuple[str, ...], default: str | None = None) -> str | None:
        for k in keys:
            val = os.getenv(k)
            if val is not None and val != "":
                return val
        return default

    db_user = _first_env(user_keys)
    db_password = ""
    for k in password_keys:
        val = os.getenv(k)
        if val is not None:
            db_password = val
            break
    db_host = _first_env(host_keys, "localhost")
    db_port = int(_first_env(port_keys, "3306") or "3306")
    db_name = _first_env(name_keys, default_db_name)

    if not db_user or not db_name:
        raise ValueError(
            f"Missing required {label.lower()} settings ({user_keys}, {name_keys}). Check {db_env_path}."
        )

    try:
        return PooledDB(
            creator=MySQLdb,
            maxconnections=maxconnections,
            mincached=mincached,
            blocking=True,
            ping=2,
            user=db_user,
            passwd=db_password,
            host=db_host,
            port=db_port,
            db=db_name,
            charset="utf8mb4",
        )
    except MySQLdb.Error as e:
        raise ConnectionError(f"Failed to initialize {label} Connection Pool for '{db_name}': {e}") from e


class DatabasePool:
    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    instance = super(DatabasePool, cls).__new__(cls)
                    instance._initialize_pool()
                    cls._instance = instance
        return cls._instance

    def _initialize_pool(self):
        self.pool = build_mysql_pool(
            user_keys=("DB_USER",),
            password_keys=("DB_PASSWORD",),
            host_keys=("DB_HOST",),
            port_keys=("DB_PORT",),
            name_keys=("DB_NAME",),
            maxconnections=15,
            mincached=5,
            label="Database",
        )

    def get_connection(self):
        try:
            return self.pool.connection()
        except MySQLdb.Error as e:
            raise RuntimeError(f"Database connection request failed: {e}") from e
