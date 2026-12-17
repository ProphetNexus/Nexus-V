import hashlib
import secrets
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, Optional, Tuple
import MySQLdb
from werkzeug.security import check_password_hash, generate_password_hash
from modules.database.user_db_pool import UserDatabasePool


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AuthManager:
    """Manages users, admin role assignment, and login tokens inside NexusV_users."""

    VALID_ROLES = ("admin", "user")

    def __init__(self, db_pool: Optional[UserDatabasePool] = None, token_ttl_hours: int = 12):
        self.db_pool = db_pool if db_pool is not None else UserDatabasePool()
        self.token_ttl_hours = max(1, int(token_ttl_hours))

    @contextmanager
    def _get_cursor(self, commit: bool = False) -> Iterator[Any]:
        conn = None
        cursor = None
        try:
            conn = self.db_pool.get_connection()
            cursor = conn.cursor()
            yield cursor
            if commit:
                conn.commit()
        except Exception:
            if commit and conn:
                try:
                    conn.rollback()
                except Exception:
                    pass
            raise
        finally:
            if cursor:
                try:
                    cursor.close()
                except Exception:
                    pass
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def ensure_tables(self) -> None:
        with self._get_cursor(commit=True) as cursor:
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS `users` (
                    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    `username` VARCHAR(64) NOT NULL,
                    `password_hash` VARCHAR(255) NOT NULL,
                    `role` ENUM('admin', 'user') NOT NULL DEFAULT 'user',
                    `is_active` TINYINT(1) NOT NULL DEFAULT 1,
                    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    `last_login_at` DATETIME NULL DEFAULT NULL,
                    UNIQUE KEY `uq_users_username` (`username`),
                    INDEX `idx_users_role_active` (`role`, `is_active`)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS `user_tokens` (
                    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    `user_id` BIGINT UNSIGNED NOT NULL,
                    `token_hash` CHAR(64) NOT NULL,
                    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    `expires_at` DATETIME NOT NULL,
                    `revoked_at` DATETIME NULL DEFAULT NULL,
                    UNIQUE KEY `uq_user_tokens_hash` (`token_hash`),
                    INDEX `idx_user_tokens_user_active` (`user_id`, `revoked_at`, `expires_at`),
                    CONSTRAINT `fk_user_tokens_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                """
            )

    def has_any_admin_user(self) -> bool:
        with self._get_cursor() as cursor:
            cursor.execute(
                "SELECT 1 FROM `users` WHERE `role` = 'admin' AND `is_active` = 1 LIMIT 1"
            )
            return cursor.fetchone() is not None

    def needs_initial_admin(self) -> bool:
        return not self.has_any_admin_user()

    def create_initial_admin(self, username: str, password: str) -> int:
        if self.has_any_admin_user():
            raise ValueError("An admin account already exists.")
        return self.create_user(username=username, password=password, role="admin", is_active=True)

    def create_user(
        self,
        username: str,
        password: str,
        role: str = "user",
        is_active: bool = True,
    ) -> int:
        clean_user = (username or "").strip()
        if not clean_user or len(clean_user) > 64:
            raise ValueError("Username must be between 1 and 64 characters.")
        if not password or len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        clean_role = (role or "user").strip().lower()
        if clean_role not in self.VALID_ROLES:
            raise ValueError(f"Invalid role '{role}'. Expected one of {self.VALID_ROLES}.")

        pw_hash = generate_password_hash(password, method="scrypt")
        try:
            with self._get_cursor(commit=True) as cursor:
                cursor.execute(
                    """
                    INSERT INTO `users` (`username`, `password_hash`, `role`, `is_active`)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (clean_user, pw_hash, clean_role, 1 if is_active else 0),
                )
                return int(cursor.lastrowid)
        except MySQLdb.IntegrityError as e:
            raise ValueError(f"User '{clean_user}' already exists.") from e

    def set_user_role(self, username: str, role: str) -> bool:
        clean_user = (username or "").strip()
        clean_role = (role or "").strip().lower()
        if clean_role not in self.VALID_ROLES:
            raise ValueError(f"Invalid role '{role}'.")
        with self._get_cursor(commit=True) as cursor:
            cursor.execute(
                "UPDATE `users` SET `role` = %s WHERE `username` = %s",
                (clean_role, clean_user),
            )
            return cursor.rowcount > 0

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        clean_user = (username or "").strip()
        if not clean_user:
            return None
        with self._get_cursor() as cursor:
            cursor.execute(
                """
                SELECT `id`, `username`, `password_hash`, `role`, `is_active`, `last_login_at`
                FROM `users` WHERE `username` = %s
                """,
                (clean_user,),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return {
                "id": int(row[0]),
                "username": str(row[1]),
                "password_hash": str(row[2]),
                "role": str(row[3]),
                "is_active": bool(row[4]),
                "last_login_at": row[5],
            }

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        with self._get_cursor() as cursor:
            cursor.execute(
                "SELECT `id`, `username`, `role`, `is_active`, `last_login_at` FROM `users` WHERE `id` = %s",
                (int(user_id),),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return {
                "id": int(row[0]),
                "username": str(row[1]),
                "role": str(row[2]),
                "is_active": bool(row[3]),
                "last_login_at": row[4],
            }

    def issue_token_for_user(self, user_id: int) -> Tuple[str, datetime]:
        raw_token = secrets.token_urlsafe(32)
        token_hash = _hash_token(raw_token)
        now_naive = _utc_now_naive()
        expires_at = now_naive + timedelta(hours=self.token_ttl_hours)

        with self._get_cursor(commit=True) as cursor:
            cursor.execute(
                "UPDATE `user_tokens` SET `revoked_at` = %s WHERE `user_id` = %s AND `revoked_at` IS NULL",
                (now_naive, int(user_id)),
            )
            cursor.execute(
                "INSERT INTO `user_tokens` (`user_id`, `token_hash`, `expires_at`) VALUES (%s, %s, %s)",
                (int(user_id), token_hash, expires_at),
            )
        return raw_token, expires_at.replace(tzinfo=timezone.utc)

    def authenticate_and_issue_token(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        user = self.get_user_by_username(username)
        if not user or not user.get("is_active"):
            return None
        if not password or not check_password_hash(user["password_hash"], password):
            return None

        now_naive = _utc_now_naive()
        with self._get_cursor(commit=True) as cursor:
            cursor.execute("UPDATE `users` SET `last_login_at` = %s WHERE `id` = %s", (now_naive, user["id"]))

        token_str, expires_utc = self.issue_token_for_user(user["id"])
        return {
            "user_id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "token": token_str,
            "expires_at": expires_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        }

    def validate_token(self, raw_token: Optional[str]) -> Optional[Dict[str, Any]]:
        cleaned = (raw_token or "").strip()
        if not cleaned:
            return None
        with self._get_cursor() as cursor:
            cursor.execute(
                """
                SELECT u.`id`, u.`username`, u.`role`, u.`is_active`, t.`expires_at`
                FROM `user_tokens` t
                INNER JOIN `users` u ON u.`id` = t.`user_id`
                WHERE t.`token_hash` = %s
                  AND t.`revoked_at` IS NULL
                  AND t.`expires_at` > %s
                  AND u.`is_active` = 1
                """,
                (_hash_token(cleaned), _utc_now_naive()),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return {
                "user_id": int(row[0]),
                "username": str(row[1]),
                "role": str(row[2]),
                "is_active": bool(row[3]),
                "expires_at": row[4],
            }

    def revoke_token(self, raw_token: Optional[str]) -> None:
        cleaned = (raw_token or "").strip()
        if not cleaned:
            return
        with self._get_cursor(commit=True) as cursor:
            cursor.execute(
                "UPDATE `user_tokens` SET `revoked_at` = %s WHERE `token_hash` = %s AND `revoked_at` IS NULL",
                (_utc_now_naive(), _hash_token(cleaned)),
            )
