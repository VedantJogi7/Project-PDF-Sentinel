"""
Flask Web Application for PDF Malware Detection.
Integrates live PyMuPDF feature extraction, Soft Voting Ensemble inference,
SQLite caching, and asynchronous ThreadPool processing for large files.
"""

import os
import uuid
import hashlib
import time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, Optional

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    jsonify,
    abort,
    send_file,
)
import io
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

from flask_cors import CORS

from config import (
    SECRET_KEY,
    DATABASE_PATH,
    UPLOAD_FOLDER,
    LARGE_FILE_THRESHOLD_KB,
    MAX_WORKERS,
    MAX_CONTENT_LENGTH,
    BYPASS_SCAN_CACHE,
)
from database import (
    init_db,
    create_user,
    get_user_by_username,
    get_user_by_id,
    get_scan_by_hash,
    save_scan,
    get_user_scans,
    get_total_scans_count,
)
from database.init_db import get_db_connection
from models import get_pipeline
from models.cdr import sanitize_pdf

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

# Enable CORS for browser extensions and external clients
CORS(app, supports_credentials=True, resources={r"/api/*": {"origins": "*"}})

@app.after_request
def add_cors_headers(response):
    origin = request.headers.get("Origin")
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Requested-With, X-User-Id"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    return response

@app.before_request
def handle_preflight():
    if request.method == "OPTIONS":
        res = app.make_default_options_response()
        origin = request.headers.get("Origin")
        if origin:
            res.headers["Access-Control-Allow-Origin"] = origin
            res.headers["Access-Control-Allow-Credentials"] = "true"
            res.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Requested-With, X-User-Id"
            res.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        return res

# Thread pool for processing files exceeding LARGE_FILE_THRESHOLD_KB
executor = ThreadPoolExecutor(max_workers=MAX_WORKERS)

# Background task tracking for asynchronous jobs
# task_id -> {status: "processing"|"completed"|"failed", result: dict, error: str, start_time: float}
BACKGROUND_TASKS: Dict[str, Dict[str, Any]] = {}


def get_current_user_id() -> Optional[int]:
    """Helper to detect authenticated user from session or API client headers."""
    user_id = session.get("user_id")
    if not user_id:
        header_uid = request.headers.get("X-User-Id")
        if header_uid and header_uid.strip().isdigit():
            user_id = int(header_uid.strip())
    if user_id and get_user_by_id(user_id):
        return user_id
    return None


def login_required(view_func):
    """Decorator to enforce session authentication for protected routes."""
    from functools import wraps

    @wraps(view_func)
    def decorated_view(*args, **kwargs):
        user_id = get_current_user_id()
        if not user_id:
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify({"success": False, "error": "Authentication required or session expired. Please sign in."}), 401
            flash("Please sign in to access this security module.", "warning")
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return decorated_view


@app.context_processor
def inject_user():
    """Provides current user context to all Jinja2 templates."""
    user = None
    user_id = get_current_user_id()
    if user_id:
        user = get_user_by_id(user_id)
    return dict(current_user=user)


# =====================================================================
# ROUTES
# =====================================================================

@app.route("/")
def home():
    """Home / Landing Page showcasing AI benchmarks, architecture, and live stats."""
    total_scans = get_total_scans_count()
    return render_template("home.html", total_scans=total_scans)


@app.route("/login", methods=["GET", "POST"])
def login():
    """User authentication route."""
    if "user_id" in session:
        if get_user_by_id(session["user_id"]):
            return redirect(url_for("scan_page"))
        session.clear()

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_user_by_username(username)
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash(f"Welcome back, Agent {user['username']}.", "success")
            next_url = request.args.get("next")
            return redirect(next_url or url_for("scan_page"))
        else:
            flash("Invalid username or security credentials.", "danger")

    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    """User registration route."""
    if "user_id" in session:
        if get_user_by_id(session["user_id"]):
            return redirect(url_for("scan_page"))
        session.clear()

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("All registration fields are required.", "warning")
            return render_template("signup.html")

        if password != confirm_password:
            flash("Passwords do not match.", "warning")
            return render_template("signup.html")

        if len(password) < 6:
            flash("Password must be at least 6 characters long.", "warning")
            return render_template("signup.html")

        user_id = create_user(username, email, password)
        if user_id:
            session["user_id"] = user_id
            session["username"] = username
            flash("Account successfully created. Session active.", "success")
            return redirect(url_for("scan_page"))
        else:
            flash("Username or email already registered.", "danger")

    return render_template("signup.html")


@app.route("/logout")
def logout():
    """Terminates active session."""
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("home"))


@app.route("/scan", methods=["GET"])
@login_required
def scan_page():
    """Live Prediction / Scanner Interface."""
    return render_template("scan.html")


def _run_background_prediction(task_id: str, user_id: int, filename: str, pdf_bytes: bytes):
    """
    Background worker function executed inside ThreadPoolExecutor for files > 500KB.
    """
    try:
        pipeline = get_pipeline()
        result = pipeline.predict(pdf_bytes, filename=filename)

        # Save to SQLite database
        save_scan(
            user_id=user_id,
            filename=filename,
            sha256=result["sha256"],
            verdict=result["verdict"],
            confidence=result["confidence"],
            feature_breakdown=result["feature_breakdown"],
            malicious_reasons=result["malicious_reasons"],
        )

        BACKGROUND_TASKS[task_id] = {
            "status": "completed",
            "result": result,
            "cached": False,
            "error": None,
        }
    except Exception as e:
        import traceback
        traceback.print_exc()
        BACKGROUND_TASKS[task_id] = {
            "status": "failed",
            "result": None,
            "error": str(e),
        }


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """
    Core API endpoint for PDF malware scanning.
    Performs immediate SHA256 calculation and fast DB caching lookup.
    Dispatches <=500KB synchronously and >500KB to ThreadPoolExecutor.
    Supports authenticated operators and guest/extension scans.
    """
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file uploaded"}), 400

    file = request.files["file"]
    if not file or file.filename == "":
        return jsonify({"success": False, "error": "Empty filename"}), 400

    filename = secure_filename(file.filename)
    if not filename.lower().endswith(".pdf"):
        return jsonify({"success": False, "error": "Only PDF files are supported"}), 400

    try:
        pdf_bytes = file.read()
        file_size_kb = len(pdf_bytes) / 1024.0

        if len(pdf_bytes) == 0:
            return jsonify({"success": False, "error": "Uploaded PDF file is 0 bytes"}), 400

        # Step 1: Compute SHA-256 immediately
        file_hash = hashlib.sha256(pdf_bytes).hexdigest()
        user_id = get_current_user_id()

        # Step 2: Query SQLite database for immediate cache hit.
        cached_scan = (
            None
            if BYPASS_SCAN_CACHE
            else get_scan_by_hash(file_hash)
        )

        if cached_scan:
            return jsonify({
                "success": True,
                "is_async": False,
                "cached": True,
                "data": {
                    "filename": filename,
                    "sha256": cached_scan["sha256"],
                    "verdict": cached_scan["verdict"],
                    "confidence": cached_scan["confidence"],
                    "probability_malicious": round(cached_scan["confidence"] / 100.0, 4)
                    if str(cached_scan["verdict"]).strip().lower() == "malicious"
                    else round(1.0 - (cached_scan["confidence"] / 100.0), 4),
                    "file_size_kb": round(file_size_kb, 2),
                    "feature_breakdown": cached_scan["feature_breakdown"],
                    "malicious_reasons": cached_scan["malicious_reasons"],
                    "inference_time_ms": 0.5,
                    "cached_from": cached_scan["scanned_at"],
                },
            })

        # Step 3: Check Concurrency Threshold (500 KB)
        if file_size_kb > LARGE_FILE_THRESHOLD_KB:
            # Asynchronous background path
            task_id = str(uuid.uuid4())
            BACKGROUND_TASKS[task_id] = {
                "status": "processing",
                "result": None,
                "error": None,
                "start_time": time.time(),
            }
            executor.submit(_run_background_prediction, task_id, user_id, filename, pdf_bytes)

            return jsonify({
                "success": True,
                "is_async": True,
                "task_id": task_id,
                "sha256": file_hash,
                "file_size_kb": round(file_size_kb, 2),
                "message": f"File size ({file_size_kb:.1f} KB) exceeds {LARGE_FILE_THRESHOLD_KB} KB. Offloaded to background thread pool.",
            })

        # Synchronous fast path (<= 500 KB)
        pipeline = get_pipeline()
        result = pipeline.predict(pdf_bytes, filename=filename)

        # Save to database
        save_scan(
            user_id=user_id,
            filename=filename,
            sha256=result["sha256"],
            verdict=result["verdict"],
            confidence=result["confidence"],
            feature_breakdown=result["feature_breakdown"],
            malicious_reasons=result["malicious_reasons"],
        )

        return jsonify({
            "success": True,
            "is_async": False,
            "cached": False,
            "data": result,
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/scan-status/<task_id>", methods=["GET"])
def api_scan_status(task_id: str):
    """
    Polling endpoint for asynchronous background jobs (> 500 KB).
    """
    task = BACKGROUND_TASKS.get(task_id)
    if not task:
        return jsonify({"success": False, "error": "Task not found"}), 404

    if task["status"] == "completed":
        # Remove task from memory after retrieval
        data = task["result"]
        del BACKGROUND_TASKS[task_id]
        return jsonify({
            "success": True,
            "status": "completed",
            "data": data,
        })
    elif task["status"] == "failed":
        error = task["error"]
        del BACKGROUND_TASKS[task_id]
        return jsonify({
            "success": False,
            "status": "failed",
            "error": error,
        })
    else:
        elapsed = round(time.time() - task.get("start_time", time.time()), 1)
        return jsonify({
            "success": True,
            "status": "processing",
            "elapsed_seconds": elapsed,
        })


# =====================================================================
# EXTENSION & REST API AUTH & HISTORY ROUTES
# =====================================================================

@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    """API login endpoint for Chrome extension or API clients."""
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"success": False, "error": "Username and password required"}), 400

    user = get_user_by_username(username)
    if user and check_password_hash(user["password_hash"], password):
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return jsonify({
            "success": True,
            "message": f"Authenticated as Agent {user['username']}",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
            }
        })
    return jsonify({"success": False, "error": "Invalid username or security credentials"}), 401


@app.route("/api/auth/signup", methods=["POST"])
def api_auth_signup():
    """API user registration endpoint."""
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not username or not email or not password:
        return jsonify({"success": False, "error": "Username, email, and password required"}), 400

    if len(password) < 6:
        return jsonify({"success": False, "error": "Password must be at least 6 characters"}), 400

    user_id = create_user(username, email, password)
    if user_id:
        session["user_id"] = user_id
        session["username"] = username
        return jsonify({
            "success": True,
            "message": f"Account successfully created. Welcome Agent {username}.",
            "user": {
                "id": user_id,
                "username": username,
                "email": email,
            }
        })
    return jsonify({"success": False, "error": "Username or email already registered"}), 409


@app.route("/api/auth/me", methods=["GET"])
def api_auth_me():
    """Returns current active session / authenticated user details."""
    user_id = get_current_user_id()
    if user_id:
        user = get_user_by_id(user_id)
        if user:
            return jsonify({
                "success": True,
                "authenticated": True,
                "user": {
                    "id": user["id"],
                    "username": user["username"],
                    "email": user["email"],
                }
            })
    return jsonify({"success": True, "authenticated": False, "user": None})


@app.route("/api/auth/logout", methods=["POST"])
def api_auth_logout():
    """Terminates session for API/extension."""
    session.clear()
    return jsonify({"success": True, "message": "Logged out successfully"})


@app.route("/api/history", methods=["GET"])
def api_history():
    """
    Returns scan history formatted as JSON for the Chrome Extension.
    If authenticated, returns user's scans.
    If unauthenticated, returns recent system scans with authenticated=False.
    """
    import json
    query = request.args.get("q", "").strip()
    user_id = get_current_user_id()

    if user_id:
        scans = get_user_scans(user_id, query=query if query else None)
        return jsonify({
            "success": True,
            "authenticated": True,
            "scans": scans,
        })

    # Return recent scans from database for unauthenticated extension preview
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        if query:
            search = f"%{query}%"
            cursor.execute(
                """
                SELECT * FROM scans 
                WHERE filename LIKE ? OR verdict LIKE ? OR sha256 LIKE ? 
                ORDER BY scanned_at DESC LIMIT 30;
                """,
                (search, search, search),
            )
        else:
            cursor.execute("SELECT * FROM scans ORDER BY scanned_at DESC LIMIT 30;")
        rows = cursor.fetchall()
        scans = []
        for r in rows:
            d = dict(r)
            d["feature_breakdown"] = json.loads(d["feature_breakdown"]) if isinstance(d["feature_breakdown"], str) else d["feature_breakdown"]
            d["malicious_reasons"] = json.loads(d["malicious_reasons"]) if isinstance(d["malicious_reasons"], str) else d["malicious_reasons"]
            scans.append(d)
        return jsonify({
            "success": True,
            "authenticated": False,
            "scans": scans,
        })
    finally:
        conn.close()


@app.route("/api/live-stats", methods=["GET"])
def api_live_stats():
    """Live API endpoint for animated counter on the home page."""
    return jsonify({"total_scans": get_total_scans_count()})


# =====================================================================
# CDR — CONTENT DISARM & RECONSTRUCT
# =====================================================================

@app.route("/api/sanitize", methods=["POST"])
def api_sanitize():
    """
    CDR endpoint: accepts a malicious PDF, strips all dangerous structures
    (JS, AA, OpenAction, Launch, EmbeddedFile, RichMedia, XFA, ObjStm, Encrypt),
    and returns the sanitised PDF as a downloadable file.

    Accepts multipart/form-data with field 'file'.
    Returns the sanitised PDF binary on success, or JSON error on failure.
    """
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file uploaded"}), 400

    file = request.files["file"]
    if not file or file.filename == "":
        return jsonify({"success": False, "error": "Empty filename"}), 400

    filename = secure_filename(file.filename)
    if not filename.lower().endswith(".pdf"):
        return jsonify({"success": False, "error": "Only PDF files are supported"}), 400

    try:
        pdf_bytes = file.read()
        if len(pdf_bytes) == 0:
            return jsonify({"success": False, "error": "Uploaded file is 0 bytes"}), 400

        cdr_result = sanitize_pdf(pdf_bytes, filename=filename)

        if not cdr_result["success"]:
            return jsonify({
                "success": False,
                "error": cdr_result.get("error") or "CDR sanitisation failed",
                "warnings": cdr_result.get("warnings", []),
            }), 500

        clean_bytes = cdr_result["clean_pdf"]

        # Build a safe download filename
        base = filename[:-4] if filename.lower().endswith(".pdf") else filename
        download_name = f"{base}_sanitized.pdf"

        return send_file(
            io.BytesIO(clean_bytes),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=download_name,
        )

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/sanitize-report", methods=["POST"])
def api_sanitize_report():
    """
    CDR dry-run: returns a JSON report of what would be removed,
    without serving the file download. Useful for showing the
    sanitisation audit log in the UI before download.
    """
    if "file" not in request.files:
        return jsonify({"success": False, "error": "No file uploaded"}), 400

    file = request.files["file"]
    if not file or file.filename == "":
        return jsonify({"success": False, "error": "Empty filename"}), 400

    filename = secure_filename(file.filename)
    if not filename.lower().endswith(".pdf"):
        return jsonify({"success": False, "error": "Only PDF files are supported"}), 400

    try:
        pdf_bytes = file.read()
        if len(pdf_bytes) == 0:
            return jsonify({"success": False, "error": "Uploaded file is 0 bytes"}), 400

        cdr_result = sanitize_pdf(pdf_bytes, filename=filename)

        # Don't return the binary in JSON — strip it before sending
        cdr_result.pop("clean_pdf", None)

        return jsonify({"success": True, "report": cdr_result})

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/history", methods=["GET"])
@login_required
def history():
    """Scan History page for the logged-in user with search & filtering."""
    query = request.args.get("q", "").strip()
    user_id = session.get("user_id")
    scans = get_user_scans(user_id, query=query if query else None)
    return render_template("history.html", scans=scans, query=query)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
