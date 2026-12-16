import os
from dotenv import load_dotenv
from dbutils.pooled_db import PooledDB
import MySQLdb
from modules.project_root import get_project_root


class DatabasePool:
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(DatabasePool, cls).__new__(cls)
            cls._instance._initialize_pool()
        return cls._instance

    def _initialize_pool(self):
        root = get_project_root(__file__, fallback_parents=2)
        db_env_path = root / "configs" / "db.env"
        if db_env_path.exists():
            load_dotenv(dotenv_path=db_env_path, override=False)

        db_user = os.getenv("DB_USER")
        db_name = os.getenv("DB_NAME")
        if not db_user or not db_name:
            raise ValueError(
                f"Missing required database settings (DB_USER, DB_NAME). Check {db_env_path}."
            )

        try:
            self.pool = PooledDB(
                creator=MySQLdb,
                maxconnections=15,
                mincached=5,
                blocking=True,
                ping=2,
                user=db_user,
                passwd=os.getenv("DB_PASSWORD", ""),
                host=os.getenv("DB_HOST", "localhost"),
                port=int(os.getenv("DB_PORT", "3306")),
                db=db_name,
                charset="utf8mb4",
            )
        except MySQLdb.Error as e:
            raise ConnectionError(f"Failed to initialize MySQL Connection Pool: {e}") from e

    def get_connection(self):
        try:
            return self.pool.connection()
        except MySQLdb.Error as e:
            raise RuntimeError(f"Database connection request failed: {e}") from e