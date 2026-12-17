import threading
import MySQLdb
from modules.database.db_pool import build_mysql_pool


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
        self.pool = build_mysql_pool(
            user_keys=("AUTH_DB_USER", "USER_DB_USER", "DB_USER"),
            password_keys=("AUTH_DB_PASSWORD", "USER_DB_PASSWORD", "DB_PASSWORD"),
            host_keys=("AUTH_DB_HOST", "USER_DB_HOST", "DB_HOST"),
            port_keys=("AUTH_DB_PORT", "USER_DB_PORT", "DB_PORT"),
            name_keys=("AUTH_DB_NAME", "USER_DB_NAME"),
            default_db_name="NexusV_users",
            maxconnections=10,
            mincached=2,
            label="Authentication database",
        )

    def get_connection(self):
        try:
            return self.pool.connection()
        except MySQLdb.Error as e:
            raise RuntimeError(f"Authentication database connection request failed: {e}") from e
