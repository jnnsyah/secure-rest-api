import sqlite3
import os
import logging
from pathlib import Path
import bcrypt

logger = logging.getLogger("secure_api.database")


def get_db_connection(db_path: str):
    """
    Creates and returns a connection to the SQLite database.
    Enforces WAL journal mode and foreign keys on each connection.
    """
    # Ensure parent directory exists
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row

    # Enforce WAL mode and foreign key constraints as required by PRD
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: str):
    """
    Initializes table schemas if they do not exist.
    """
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    # Table: users
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('user', 'admin'))
        );
        """
    )

    # Table: mahasiswa
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS mahasiswa (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nim TEXT UNIQUE NOT NULL,
            nama TEXT NOT NULL,
            jurusan TEXT NOT NULL
        );
        """
    )

    conn.commit()
    conn.close()
    logger.info("Database tables initialized successfully.")


def hash_password(plain_password: str) -> str:
    """
    Hashes a plain text password using bcrypt with salt.
    """
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verifies a plain text password against a stored bcrypt hash.
    """
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8")
        )
    except Exception:
        return False


def seed_users(db_path: str, admin_user: str, admin_pass: str, normal_user: str, normal_pass: str):
    """
    Seeds initial users from environment variables if not present.
    Passwords are automatically hashed with bcrypt before storing.
    """
    if not admin_pass or not normal_pass:
        logger.warning("Admin or user seed password not provided in environment; skipping seeding.")
        return

    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    users_to_seed = [
        (admin_user, admin_pass, "admin"),
        (normal_user, normal_pass, "user"),
    ]

    for username, plain_pass, role in users_to_seed:
        cursor.execute("SELECT id, password_hash FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        if not row:
            hashed = hash_password(plain_pass)
            cursor.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, hashed, role)
            )
            logger.info("Seeded initial user: %s (role: %s)", username, role)

    conn.commit()
    conn.close()


if __name__ == "__main__":
    from config import Config
    logging.basicConfig(level=logging.INFO)
    print(f"Initializing database at: {Config.DATABASE_PATH}")
    init_db(Config.DATABASE_PATH)
    seed_users(
        Config.DATABASE_PATH,
        Config.ADMIN_USERNAME,
        Config.ADMIN_PASSWORD,
        Config.USER_USERNAME,
        Config.USER_PASSWORD
    )
    print("Database initialization and user seeding completed.")
