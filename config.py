"""
Configuration module for PDF Malware Detection Web Application.
Defines paths, security thresholds, threading limits, and environment constants.
"""

import os
from pathlib import Path

# Base directory of the web application
BASE_DIR = Path(__file__).resolve().parent

# Database configuration
DATABASE_DIR = BASE_DIR / "database"
DATABASE_DIR.mkdir(parents=True, exist_ok=True)
DATABASE_PATH = DATABASE_DIR / "pdf_malware.db"

# Temporary uploads directory
UPLOAD_FOLDER = BASE_DIR / "uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

# Machine Learning Model & Metadata paths
# Environment variables always win. If they are not set, prefer project-local
# artifacts and retain the historical absolute Windows paths as fallbacks.
_LEGACY_MODEL_PATH = Path(
    r"D:\ML Projects\PDF MALWARE DETECTION\pdf_malware_results_v2\kaggle\working\pdf_malware_results_v2\best_pdf_malware_model_SECURE_v2.joblib"
)

_LEGACY_METADATA_PATH = Path(
    r"D:\ML Projects\PDF MALWARE DETECTION\pdf_malware_results_v2\kaggle\working\pdf_malware_results_v2\model_metadata_SECURE_v2.joblib"
)

_MODEL_CANDIDATES = [
    BASE_DIR / "models" / "best_pdf_malware_model_SECURE_v2.joblib",
    BASE_DIR / "pdf_malware_results_v2" / "best_pdf_malware_model_SECURE_v2.joblib",
    _LEGACY_MODEL_PATH,
]

_METADATA_CANDIDATES = [
    BASE_DIR / "models" / "model_metadata_SECURE_v2.joblib",
    BASE_DIR / "pdf_malware_results_v2" / "model_metadata_SECURE_v2.joblib",
    _LEGACY_METADATA_PATH,
]

MODEL_PATH = Path(
    os.getenv(
        "MODEL_PATH",
        next(
            (
                str(p)
                for p in _MODEL_CANDIDATES
                if p.exists()
            ),
            str(_LEGACY_MODEL_PATH)
        )
    )
)

METADATA_PATH = Path(
    os.getenv(
        "METADATA_PATH",
        next(
            (
                str(p)
                for p in _METADATA_CANDIDATES
                if p.exists()
            ),
            str(_LEGACY_METADATA_PATH)
        )
    )
)


# Concurrency & Performance Thresholds
# Files <= 500KB processed synchronously (fast path)
# Files > 500KB offloaded to ThreadPoolExecutor (async path)
LARGE_FILE_THRESHOLD_KB = 500
MAX_WORKERS = 4

# Maximum allowed upload size (e.g. 50 MB)
MAX_CONTENT_LENGTH = 50 * 1024 * 1024

# Cache control for testing/redeployment.
# Default is False to preserve existing cache behavior.
# Set BYPASS_SCAN_CACHE=1 temporarily after deploying the verified parser
# so an old cached verdict cannot hide the new result.
BYPASS_SCAN_CACHE = False
# Session & Security
SECRET_KEY = os.getenv("SECRET_KEY", "pdf-malware-detector-super-secret-key-cyber-defense-2026")
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
