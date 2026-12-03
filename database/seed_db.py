"""
Database Seeder Script.
Seeds a default operator account and runs sample PDF scans to populate telemetry.
"""

from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parent.parent))
from database import init_db, create_user, get_user_by_username, save_scan
from models import get_pipeline


def seed():
    print("Ensuring database schema is initialized...")
    init_db()

    # Create default demo user
    username = "admin"
    email = "admin@sentinel.cyber"
    password = "password123"

    user = get_user_by_username(username)
    if not user:
        user_id = create_user(username, email, password)
        print(f"Created demo operator: username='{username}', password='{password}' (ID: {user_id})")
    else:
        user_id = user["id"]
        print(f"Demo operator already exists: username='{username}' (ID: {user_id})")

    # Run safe test samples if available to seed telemetry
    samples_dir = Path(r"D:\ML Projects\PDF MALWARE DETECTION\pdf_scanner_safe_test_samples")
    if samples_dir.exists():
        pipeline = get_pipeline()
        for pdf_file in sorted(samples_dir.glob("*.pdf")):
            try:
                data = pdf_file.read_bytes()
                res = pipeline.predict(data, filename=pdf_file.name)
                save_scan(
                    user_id=user_id,
                    filename=res["filename"],
                    sha256=res["sha256"],
                    verdict=res["verdict"],
                    confidence=res["confidence"],
                    feature_breakdown=res["feature_breakdown"],
                    malicious_reasons=res["malicious_reasons"],
                )
                print(f"Seeded scan for: {pdf_file.name} -> {res['verdict']} ({res['confidence']}%)")
            except Exception as e:
                print(f"Error seeding {pdf_file.name}: {e}")

    print("Seeding completed successfully!")


if __name__ == "__main__":
    seed()
