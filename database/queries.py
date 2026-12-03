"""
Database helper functions for user authentication and scan caching.
Handles thread-safe SQLite operations.
"""

import json
import sqlite3
from typing import Optional, Dict, Any, List
from werkzeug.security import generate_password_hash, check_password_hash
from .init_db import get_db_connection


def create_user(username: str, email: str, password: str) -> Optional[int]:
    """
    Registers a new user with hashed password.
    Returns the newly created user_id, or None if username/email exists.
    """
    conn = get_db_connection()
    password_hash = generate_password_hash(password)
    try:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?);",
            (username.strip(), email.strip().lower(), password_hash),
        )
        conn.commit()
        user_id = cursor.lastrowid
        return user_id
    except Exception as e:
        print(f"Error creating user: {e}")
        return None
    finally:
        conn.close()


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    """
    Fetches a user record by username.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?;", (username.strip(),))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    """
    Fetches a user record by user ID.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?;", (user_id,))
        row = cursor.fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_scan_by_hash(sha256: str) -> Optional[Dict[str, Any]]:
    """
    Retrieves the most recent scan result for a given SHA256 hash.
    Used for instant cache lookup prior to feature extraction.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT * FROM scans 
            WHERE sha256 = ? 
            ORDER BY scanned_at DESC 
            LIMIT 1;
            """,
            (sha256.strip().lower(),),
        )
        row = cursor.fetchone()
        if row:
            res = dict(row)
            res["feature_breakdown"] = json.loads(res["feature_breakdown"])
            res["malicious_reasons"] = json.loads(res["malicious_reasons"])
            return res
        return None
    finally:
        conn.close()


def save_scan(
    user_id: Optional[int],
    filename: str,
    sha256: str,
    verdict: str,
    confidence: float,
    feature_breakdown: Dict[str, Any],
    malicious_reasons: List[Dict[str, Any]],
) -> int:
    """
    Inserts a newly completed scan result into the database.
    Ensures user_id is valid to prevent foreign key constraint failures.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()

        # Verify user_id exists if provided; otherwise store as NULL
        if user_id is not None:
            cursor.execute("SELECT 1 FROM users WHERE id = ?;", (user_id,))
            if not cursor.fetchone():
                user_id = None

        cursor.execute(
            """
            INSERT INTO scans (
                user_id, filename, sha256, verdict, confidence, 
                feature_breakdown, malicious_reasons
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (
                user_id,
                filename,
                sha256.strip().lower(),
                verdict,
                confidence,
                json.dumps(feature_breakdown),
                json.dumps(malicious_reasons),
            ),
        )
        conn.commit()
        scan_id = cursor.lastrowid
        return scan_id
    except sqlite3.IntegrityError as e:
        # Fallback in case of foreign key error or edge case
        if "FOREIGN KEY" in str(e).upper():
            cursor.execute(
                """
                INSERT INTO scans (
                    user_id, filename, sha256, verdict, confidence, 
                    feature_breakdown, malicious_reasons
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    None,
                    filename,
                    sha256.strip().lower(),
                    verdict,
                    confidence,
                    json.dumps(feature_breakdown),
                    json.dumps(malicious_reasons),
                ),
            )
            conn.commit()
            return cursor.lastrowid
        raise
    finally:
        conn.close()


def get_user_scans(user_id: int, query: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Fetches all scans performed by a specific user, with optional search filter.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        if query:
            search = f"%{query.strip()}%"
            cursor.execute(
                """
                SELECT * FROM scans 
                WHERE user_id = ? AND (filename LIKE ? OR verdict LIKE ? OR sha256 LIKE ?)
                ORDER BY scanned_at DESC;
                """,
                (user_id, search, search, search),
            )
        else:
            cursor.execute(
                """
                SELECT * FROM scans 
                WHERE user_id = ? 
                ORDER BY scanned_at DESC;
                """,
                (user_id,),
            )
        rows = cursor.fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["feature_breakdown"] = json.loads(d["feature_breakdown"])
            d["malicious_reasons"] = json.loads(d["malicious_reasons"])
            results.append(d)
        return results
    finally:
        conn.close()


def get_total_scans_count() -> int:
    """
    Retrieves the total count of scans across the entire system for the live counter.
    """
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) AS total FROM scans;")
        row = cursor.fetchone()
        return int(row["total"]) if row else 0
    finally:
        conn.close()
