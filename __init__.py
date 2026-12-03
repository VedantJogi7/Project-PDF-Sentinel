"""
Database package for PDF Malware Detection Web Application.
"""

from .init_db import init_db, get_db_connection
from .queries import (
    create_user,
    get_user_by_username,
    get_user_by_id,
    get_scan_by_hash,
    save_scan,
    get_user_scans,
    get_total_scans_count,
)

__all__ = [
    "init_db",
    "get_db_connection",
    "create_user",
    "get_user_by_username",
    "get_user_by_id",
    "get_scan_by_hash",
    "save_scan",
    "get_user_scans",
    "get_total_scans_count",
]
