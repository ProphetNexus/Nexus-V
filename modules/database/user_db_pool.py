import os
import threading
from dotenv import load_dotenv
from dbutils.pooled_db import PooledDB
import MySQLdb
from modules.project_root import get_project_root


class UserDatabasePool:
    """Dedicated MariaDB connection pool for the NexusV_users authentication database."""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    instance = super(UserDatabasePool, cls).__new__(cls)
                    instance._initialize_pool()
                    cls._instance = instance
        return cls._instance

    def _initialize_pool(self):
        root = get_project_root(__file__, fallback_parents=2)
        db_env_path = root / "configs" / "db.env"
        if db_env_path.exists():
            load_dotenv(dotenv_path=db_env_path, override=False)

        db_user = (
            os.getenv("AUTH_DB_USER")
            or os.getenv("USER_DB_USER")
            or os.getenv("DB_USER")
        )
        db_password = (
            os.getenv("AUTH_DB_PASSWORD")
            if os.getenv("AUTH_DB_PASSWORD") is not None
            else (
                os.getenv("USER_DB_PASSWORD")
                if os.getenv("USER_DB_PASSWORD") is not None
                else os.getenv("DB_PASSWORD", "")
            )
        )
        db_host = (
            os.getenv("AUTH_DB_HOST")
            or os.getenv("USER_DB_HOST")
            or os.getenv("DB_HOST", "localhost")
        )
        db_port_raw = (
            os.getenv("AUTH_DB_PORT")
            or os.getenv("USER_DB_PORT")
            or os.getenv("DB_PORT", "3306")
        )
        auth_db_name = (
            os.getenv("AUTH_DB_NAME")
            or os.getenv("USER_DB_NAME")
            or "NexusV_users"
        )

        if not db_user or not auth_db_name:
            raise ValueError(
                f"Missing required authentication database settings. Check {db_env_path}."
            )

        try:
            self.pool = PooledDB(
                creator=MySQLdb,
                maxconnections=10,
                mincached=2,
                blocking=True,
                ping=2,
                user=db_user,
                passwd=db_password,
                host=db_host,
                port=int(db_port_raw),
                db=auth_db_name,
                charset="utf8mb4",
            )
        except MySQLdb.Error as e:
            raise ConnectionError(
                f"Failed to initialize MySQL Connection Pool for '{auth_db_name}': {e}"
            ) from e

    def get_connection(self):
        try:
            return self.pool.connection()
        except MySQLdb.Error as e:
            raise RuntimeError(f"Authentication database connection request failed: {e}") from e