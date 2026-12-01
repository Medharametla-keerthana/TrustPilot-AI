
"""SQLite authentication and database-backed role management."""

import hashlib
import hmac
import os
import re
import sqlite3

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from security.permissions import UserRole


PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
HASH_BYTES = 32

DEFAULT_DB = Path(__file__).resolve().parents[1] / "trustpilot_users.db"


def _db_path(db_path=None):
    if db_path is not None:
        return Path(db_path)

    return Path(os.getenv("TRUSTPILOT_DB_PATH", str(DEFAULT_DB)))


@contextmanager
def _database(db_path=None):
    path = _db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row

    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path=None):
    """Create the users table if it does not already exist."""

    with _database(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'USER',
                created_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
            )
        """)


def _validate_username(username):
    if not isinstance(username, str):
        raise ValueError("Username must be text.")

    username = username.strip().lower()

    if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
        raise ValueError(
            "Username must be 3–32 characters and contain only "
            "letters, numbers, dots, underscores, or hyphens."
        )

    return username


def _validate_password(password):
    if not isinstance(password, str):
        raise ValueError("Password must be text.")

    if len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")

    if len(password) > 128:
        raise ValueError("Password cannot exceed 128 characters.")

    return password


def _hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=HASH_BYTES,
    )


def _insert_user(conn, username, password, role):
    salt = os.urandom(SALT_BYTES)
    password_hash = _hash_password(password, salt)

    conn.execute(
        """
        INSERT INTO users (
            username, password_hash, salt, role, created_at, is_active
        )
        VALUES (?, ?, ?, ?, ?, 1)
        """,
        (
            username,
            password_hash.hex(),
            salt.hex(),
            role,
            datetime.now(timezone.utc).isoformat(),
        ),
    )


def _public_user(row):
    if row is None:
        return None

    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "created_at": row["created_at"],
        "is_active": bool(row["is_active"]),
    }


def register_user(username, password, db_path=None):
    """Register a normal USER account. Registration cannot select a role."""

    init_db(db_path)
    username = _validate_username(username)
    password = _validate_password(password)

    try:
        with _database(db_path) as conn:
            _insert_user(conn, username, password, UserRole.USER.value)
    except sqlite3.IntegrityError:
        raise ValueError("That username is already registered.")

    return get_user(username, db_path)


def create_initial_admin(username, password, db_path=None):
    """
    Create the first ADMIN account.

    This function is intended for a trusted setup script, not public
    registration. It refuses to create another initial administrator.
    """

    init_db(db_path)
    username = _validate_username(username)
    password = _validate_password(password)

    with _database(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")

        admin_count = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = ?",
            (UserRole.ADMIN.value,),
        ).fetchone()[0]

        if admin_count:
            raise ValueError(
                "An administrator already exists. Initial setup is complete."
            )

        _insert_user(conn, username, password, UserRole.ADMIN.value)

    return get_user(username, db_path)


def authenticate_user(username, password, db_path=None):
    """Return the public user record after successful login, else None."""

    init_db(db_path)

    if not isinstance(username, str) or not isinstance(password, str):
        return None

    if len(password) > 128:
        return None

    username = username.strip().lower()

    with _database(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if row is None:
        # Perform a password hash even for unknown usernames.
        _hash_password(password, os.urandom(SALT_BYTES))
        return None

    try:
        salt = bytes.fromhex(row["salt"])
        expected_hash = bytes.fromhex(row["password_hash"])
    except ValueError:
        return None

    actual_hash = _hash_password(password, salt)

    if not hmac.compare_digest(actual_hash, expected_hash):
        return None

    if not row["is_active"]:
        return None

    return _public_user(row)


def get_user(username, db_path=None):
    """Get a user's public information without password data."""

    init_db(db_path)

    if not isinstance(username, str):
        return None

    with _database(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username.strip().lower(),),
        ).fetchone()

    return _public_user(row)


def list_users(admin_username, db_path=None):
    """List users only when the requesting account is an active ADMIN."""

    init_db(db_path)

    admin = get_user(admin_username, db_path)

    if not admin or admin["role"] != UserRole.ADMIN.value:
        raise PermissionError("Only an administrator can list users.")

    with _database(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, username, role, created_at, is_active
            FROM users
            ORDER BY username
            """
        ).fetchall()

    return [_public_user(row) for row in rows]


def update_user_role(
    admin_username,
    target_username,
    new_role,
    db_path=None,
):
    """Allow an active ADMIN to change another user's role."""

    init_db(db_path)

    admin = get_user(admin_username, db_path)

    if not admin or admin["role"] != UserRole.ADMIN.value:
        raise PermissionError("Only an administrator can change roles.")

    if not isinstance(new_role, str):
        raise ValueError("Invalid role.")

    try:
        validated_role = UserRole(new_role.strip().upper())
    except ValueError:
        raise ValueError("Role must be VIEWER, USER, ADMIN, or AUDITOR.")

    target_username = _validate_username(target_username)

    with _database(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")

        target = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (target_username,),
        ).fetchone()

        if target is None:
            raise ValueError("User not found.")

        if (
            target["role"] == UserRole.ADMIN.value
            and validated_role != UserRole.ADMIN
        ):
            admin_count = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role = ? AND is_active = 1",
                (UserRole.ADMIN.value,),
            ).fetchone()[0]

            if admin_count <= 1:
                raise ValueError(
                    "You cannot remove the role of the last active administrator."
                )

        conn.execute(
            "UPDATE users SET role = ? WHERE username = ?",
            (validated_role.value, target_username),
        )

    return get_user(target_username, db_path)


def set_user_active(
    admin_username,
    target_username,
    is_active,
    db_path=None,
):
    """Enable or disable an account. Only an active ADMIN may do this."""

    init_db(db_path)

    admin = get_user(admin_username, db_path)

    if not admin or admin["role"] != UserRole.ADMIN.value:
        raise PermissionError("Only an administrator can manage accounts.")

    if not isinstance(is_active, bool):
        raise ValueError("is_active must be True or False.")

    target_username = _validate_username(target_username)

    with _database(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")

        target = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (target_username,),
        ).fetchone()

        if target is None:
            raise ValueError("User not found.")

        if (
            target["role"] == UserRole.ADMIN.value
            and not is_active
        ):
            admin_count = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role = ? AND is_active = 1",
                (UserRole.ADMIN.value,),
            ).fetchone()[0]

            if admin_count <= 1:
                raise ValueError(
                    "You cannot deactivate the last active administrator."
                )

        conn.execute(
            "UPDATE users SET is_active = ? WHERE username = ?",
            (int(is_active), target_username),
        )

    return get_user(target_username, db_path)
