"""
Database initialization and connection management.
Creates SQLite tables for users and scans with appropriate indexes.
"""

import sqlite3
from pathlib import Path
import sys

# Ensure parent directory is importable
sys.path.append(str(Path(__file__).resolve().parent.parent))
from config import DATABASE_PATH


def get_db_connection():
    """
    Returns a connection to the SQLite database with row factory set to sqlite3.Row.
    Enables WAL mode for high concurrency.
    """
    conn = sqlite3.connect(DATABASE_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db():
    """
    Initializes the database schema if tables do not exist.
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    # Users table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)

    # Scans table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            filename TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            verdict TEXT NOT NULL,
            confidence REAL NOT NULL,
            feature_breakdown TEXT NOT NULL,
            malicious_reasons TEXT NOT NULL,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
        );
    """)

    # Performance indexes
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans (sha256);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans (user_id);")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans (scanned_at DESC);")

    # Ensure default operator exists if users table is empty
    cursor.execute("SELECT COUNT(*) FROM users;")
    if cursor.fetchone()[0] == 0:
        from werkzeug.security import generate_password_hash
        default_pwd = generate_password_hash("password123")
        cursor.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?);",
            ("admin", "admin@sentinel.cyber", default_pwd),
        )
        print("Default demo operator seeded: admin / password123")

    conn.commit()
    conn.close()
    print(f"Database initialized successfully at: {DATABASE_PATH}")


if __name__ == "__main__":
    init_db()
