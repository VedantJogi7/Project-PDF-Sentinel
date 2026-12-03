"""
Production PDF Malware Detection Pipeline - SECURE V2 Architecture
Encapsulates Live PyMuPDF parsing, Hex-name canonicalization, Stream decompression,
Multi-stage recursive JavaScript extraction & normalization, YARA rules,
Byte entropy analysis, VotingClassifier ML inference, and Evidence Fusion Engine.
"""

from pathlib import Path
import os
import sys
import base64
import hashlib
import json
import math
import pickle
import re
import shutil
import tempfile
import time
import zlib
import traceback
from collections import defaultdict, Counter
from typing import Dict, Any, List, Optional, Tuple, Union

import warnings
warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd
import joblib
import sklearn
from sklearn.preprocessing import OneHotEncoder
from sklearn.base import BaseEstimator

# Core & optional dependencies
try:
    import fitz
    FITZ_IMPORT_ERROR = None
except Exception as e:
    fitz = None
    FITZ_IMPORT_ERROR = f"{type(e).__name__}: {e}"

try:
    import xgboost
    XGBOOST_IMPORT_ERROR = None
except Exception as e:
    xgboost = None
    XGBOOST_IMPORT_ERROR = f"{type(e).__name__}: {e}"

try:
    import lightgbm
    LIGHTGBM_IMPORT_ERROR = None
except Exception as e:
    lightgbm = None
    LIGHTGBM_IMPORT_ERROR = f"{type(e).__name__}: {e}"

try:
    import yara
    YARA_IMPORT_ERROR = None
except Exception as e:
    yara = None
    YARA_IMPORT_ERROR = f"{type(e).__name__}: {e}"

# Add parent dir to sys.path for config import
sys.path.append(str(Path(__file__).resolve().parent.parent))
from config import MODEL_PATH, METADATA_PATH
from .explainer import explain_pdf_threats


# ============================================================
# 1. CONFIGURATION & RESOURCE LIMITS
# ============================================================

MAX_PDF_BYTES = int(os.getenv("MAX_PDF_BYTES", str(50 * 1024 * 1024)))
PARSER_TIMEOUT_SEC = int(os.getenv("PARSER_TIMEOUT_SEC", "45"))
PARSER_CPU_SEC = int(os.getenv("PARSER_CPU_SEC", "15"))
PARSER_MEMORY_LIMIT_MB = int(os.getenv("PARSER_MEMORY_LIMIT_MB", "1024"))
CORE_PARSER_TIMEOUT_SEC = int(os.getenv("CORE_PARSER_TIMEOUT_SEC", "15"))
DEEP_PARSE_MAX_BYTES = int(os.getenv("DEEP_PARSE_MAX_BYTES", str(2 * 1024 * 1024)))
MAX_STREAM_OBJECTS = int(os.getenv("MAX_STREAM_OBJECTS", "4096"))
MAX_OBJECT_WALK = int(os.getenv("MAX_OBJECT_WALK", "20000"))
MAX_OBJECTS = int(os.getenv("MAX_OBJECTS", "50000"))
MAX_STREAM_BYTES = int(os.getenv("MAX_STREAM_BYTES", str(8 * 1024 * 1024)))
MAX_TOTAL_STREAM_BYTES = int(os.getenv("MAX_TOTAL_STREAM_BYTES", str(32 * 1024 * 1024)))
MAX_CANONICAL_BYTES = int(os.getenv("MAX_CANONICAL_BYTES", str(16 * 1024 * 1024)))
MAX_DECODE_DEPTH = int(os.getenv("MAX_DECODE_DEPTH", "3"))
MAX_DECODED_BYTES = int(os.getenv("MAX_DECODED_BYTES", str(2 * 1024 * 1024)))
MAX_JS_SNIPPET = int(os.getenv("MAX_JS_SNIPPET", "3000"))
MAX_TEXT_SAMPLE_BYTES = int(os.getenv("MAX_TEXT_SAMPLE_BYTES", str(512 * 1024)))

REPORT_DIR = Path(os.getenv("REPORT_DIR", "pdf_secure_v2_reports"))
YARA_RULE_PATH = Path(os.getenv("YARA_RULE_PATH", "pdf_secure_v2_rules.yar"))


# ============================================================
# 2. FINAL VERDICT POLICY
# ============================================================

# The trained model remains available for probability reporting, but ML-only
# evidence cannot convict. Explicit high-risk PDF features must corroborate.
ML_ONLY_CANNOT_CONVICT = True

# Features treated as decisive security evidence
DECISIVE_SUSPICIOUS_PDF_FEATURES = [
    'JS', 'Javascript', 'AA', 'OpenAction', 'launch'
]

# Informational structural features
SECONDARY_PDF_FEATURES = [
    'Acroform', 'JBIG2Decode', 'RichMedia', 'EmbeddedFile', 'XFA', 'encrypt'
]

SUSPICIOUS_TEXT_MARKERS = [
    "JS", "JavaScript", "AA", "OpenAction", "Launch"
]


# ============================================================
# 3. SCHEMA CONTRACT
# ============================================================

EXPECTED_FEATURES = [
    "pdfsize", "metadata size", "pages", "xref Length", "title characters",
    "isEncrypted", "embedded files", "images", "text", "header", "obj", "endobj",
    "stream", "endstream", "xref", "trailer", "startxref", "pageno", "encrypt",
    "ObjStm", "JS", "Javascript", "AA", "OpenAction", "Acroform", "JBIG2Decode",
    "RichMedia", "launch", "EmbeddedFile", "XFA", "Colors"
]
EXPECTED_NUMERIC = [
    "pdfsize", "metadata size", "pages", "xref Length", "title characters", "isEncrypted",
    "embedded files", "images", "obj", "endobj", "stream", "endstream", "xref", "trailer",
    "startxref", "pageno", "encrypt", "ObjStm", "Javascript", "AA", "OpenAction", "Acroform",
    "JBIG2Decode", "RichMedia", "launch", "EmbeddedFile", "XFA", "Colors"
]
EXPECTED_CATEGORICAL = ["text", "header", "JS"]


# ============================================================
# 4. LIVE PyMuPDF PARSER
# ============================================================

def safe_text(value, limit=65536) -> str:
    if value is None:
        return ""
    try:
        return str(value)[:limit]
    except Exception:
        return ""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _parser_result_base(pdf_path: Path, mode="live") -> Dict[str, Any]:
    return {
        "status": "SCANNABLE",
        "errors": [],
        "warnings": [],
        "mode": mode,
        "failed_stage": None,
        "exception_type": None,
        "exception_message": None,
        "traceback": None,
        "pages": None,
        "metadata": {},
        "metadata_size": None,
        "title": "",
        "is_encrypted": None,
        "xref_length": None,
        "embedded_files": None,
        "images": None,
        "text_chars": None,
        "text_sample": "",
        "text_sample_bytes": 0,
        "objects": [],
        "parser": {
            "pymupdf": (
                (getattr(fitz, "__doc__", "") or "").splitlines()[0]
                if fitz is not None and getattr(fitz, "__doc__", None)
                else "PyMuPDF unavailable"
            )
        },
    }


def _capture_live_error(result: Dict[str, Any], stage: str, exc: Exception, fatal=True, extra=None):
    result["failed_stage"] = stage
    result["exception_type"] = type(exc).__name__
    result["exception_message"] = str(exc)
    result["traceback"] = traceback.format_exc()
    line = f"{stage}: {type(exc).__name__}: {exc}"
    if fatal:
        result["status"] = "UNSCANNABLE"
        result.setdefault("errors", []).append(line)
    else:
        result.setdefault("warnings", []).append(line)
    if extra:
        result.setdefault("debug", {}).update(extra)
    return result


def parse_pdf_live(path: Path, mode="deep") -> Dict[str, Any]:
    if fitz is None:
        result = _parser_result_base(path, mode)
        result["status"] = "UNSCANNABLE"
        result["failed_stage"] = "import_pymupdf"
        result["exception_type"] = "ImportError"
        result["exception_message"] = FITZ_IMPORT_ERROR or "PyMuPDF import failed"
        result["errors"].append(f"import_pymupdf: {result['exception_message']}")
        return result

    pdf_path = Path(path).resolve()
    result = _parser_result_base(pdf_path, mode)
    start = time.perf_counter()
    doc = None

    try:
        if not pdf_path.exists():
            raise FileNotFoundError(f"PDF not found: {pdf_path}")
        if not pdf_path.is_file():
            raise ValueError(f"Not a regular file: {pdf_path}")

        result["debug"] = {
            "file_size_bytes": int(pdf_path.stat().st_size),
            "cwd": os.getcwd(),
            "python_executable": sys.executable,
            "python_version": sys.version,
        }

        result["failed_stage"] = "fitz.open"
        doc = fitz.open(str(pdf_path))
        result["failed_stage"] = None

        # Core parser fields
        result["failed_stage"] = "core.pages"
        result["pages"] = int(len(doc))

        result["failed_stage"] = "core.metadata"
        md = doc.metadata or {}
        result["metadata"] = {str(k): safe_text(v, 4096) for k, v in md.items()}
        result["metadata_size"] = int(
            sum(
                len(str(k).encode("utf-8", errors="replace")) +
                len(str(v).encode("utf-8", errors="replace"))
                for k, v in md.items()
            )
        )
        result["title"] = safe_text(md.get("title") or "", 4096)

        result["failed_stage"] = "core.is_encrypted"
        result["is_encrypted"] = int(bool(doc.is_encrypted))

        result["failed_stage"] = "core.xref_length"
        result["xref_length"] = int(doc.xref_length())

        result["failed_stage"] = "core.embedded_files"
        result["embedded_files"] = int(doc.embfile_count())

        # Page-level extraction
        image_count = 0
        text_chars = 0
        text_parts = []
        text_sample_bytes = 0
        page_failures = []

        for pno in range(result["pages"] or 0):
            try:
                page = doc.load_page(pno)
            except Exception as e:
                page_failures.append({
                    "page": pno + 1,
                    "stage": "page.load",
                    "error": f"{type(e).__name__}: {e}",
                })
                continue

            try:
                image_count += len(page.get_images(full=True))
            except Exception as e:
                page_failures.append({
                    "page": pno + 1,
                    "stage": "page.get_images",
                    "error": f"{type(e).__name__}: {e}",
                })

            try:
                txt = page.get_text("text") or ""
                text_chars += len(txt)

                if text_sample_bytes < MAX_TEXT_SAMPLE_BYTES and txt:
                    tb = txt.encode("utf-8", errors="ignore")
                    room = MAX_TEXT_SAMPLE_BYTES - text_sample_bytes
                    piece = tb[:room]
                    piece_text = piece.decode("utf-8", errors="replace")
                    text_parts.append(piece_text)
                    text_sample_bytes += len(piece)
            except Exception as e:
                page_failures.append({
                    "page": pno + 1,
                    "stage": "page.get_text",
                    "error": f"{type(e).__name__}: {e}",
                })

        result["images"] = int(image_count)
        result["text_chars"] = int(text_chars)
        result["text_sample"] = "\n\n".join(text_parts)[:MAX_TEXT_SAMPLE_BYTES]
        result["text_sample_bytes"] = int(text_sample_bytes)

        if page_failures:
            result["warnings"].append(
                f"page_extraction_partial: {len(page_failures)} page-level operation(s) failed"
            )
            result["debug"]["page_failures"] = page_failures

        if mode == "core":
            result["failed_stage"] = None
            return result

        # Deep xref/object enrichment
        xlen = int(result["xref_length"] or 0)
        upper = min(xlen, MAX_OBJECTS, MAX_OBJECT_WALK)

        if xlen > upper:
            result["warnings"].append(
                f"xref_length={xlen}; deep object walk truncated to {upper}"
            )

        total_stream_bytes = 0
        stream_objects_seen = 0

        for xref in range(1, upper):
            try:
                obj_text = doc.xref_object(xref, compressed=False) or ""
            except Exception as e:
                result["warnings"].append(
                    f"xref_object({xref}) unavailable: {type(e).__name__}: {e}"
                )
                continue

            obj_bytes = obj_text.encode("latin-1", errors="ignore")
            if len(obj_bytes) > 256 * 1024:
                obj_bytes = obj_bytes[:256 * 1024]
                result["warnings"].append(f"xref {xref} object text truncated at 262144 bytes")

            has_stream = False
            stream_b64 = None

            try:
                has_stream = bool(doc.xref_is_stream(xref))
            except Exception as e:
                result["warnings"].append(
                    f"xref_is_stream({xref}) unavailable: {type(e).__name__}: {e}"
                )
                has_stream = bool(re.search(rb"\bstream\b", obj_bytes))

            if has_stream:
                if stream_objects_seen >= MAX_STREAM_OBJECTS:
                    result["warnings"].append(
                        f"MAX_STREAM_OBJECTS={MAX_STREAM_OBJECTS} reached; remaining streams skipped"
                    )
                else:
                    stream_objects_seen += 1
                    try:
                        raw_stream = doc.xref_stream_raw(xref)
                        if raw_stream is not None:
                            raw_stream = bytes(raw_stream)
                            if len(raw_stream) > MAX_STREAM_BYTES:
                                result["warnings"].append(
                                    f"xref {xref} raw stream truncated at {MAX_STREAM_BYTES} bytes"
                                )
                                raw_stream = raw_stream[:MAX_STREAM_BYTES]

                            if total_stream_bytes + len(raw_stream) <= MAX_TOTAL_STREAM_BYTES:
                                stream_b64 = b64(raw_stream)
                                total_stream_bytes += len(raw_stream)
                            else:
                                result["warnings"].append(
                                    f"total raw stream budget exceeded at xref {xref}"
                                )
                    except Exception as e:
                        result["warnings"].append(
                            f"xref_stream_raw({xref}) unavailable: {type(e).__name__}: {e}"
                        )

            result["objects"].append({
                "xref": int(xref),
                "object_text": obj_bytes.decode("latin-1", errors="ignore"),
                "has_stream": bool(has_stream),
                "raw_stream_b64": stream_b64,
            })

        result["debug"].update({
            "deep_xref_walked": len(result["objects"]),
            "deep_stream_objects_seen": stream_objects_seen,
            "deep_total_stream_bytes": total_stream_bytes,
        })
        result["failed_stage"] = None
        return result

    except Exception as e:
        return _capture_live_error(result, result.get("failed_stage") or "unknown", e, fatal=True)

    finally:
        try:
            if doc is not None:
                doc.close()
        except Exception as e:
            result.setdefault("warnings", []).append(f"doc.close: {type(e).__name__}: {e}")
        result["elapsed_ms"] = (time.perf_counter() - start) * 1000.0


def run_live_parser(pdf_path: Path) -> Dict[str, Any]:
    pdf_path = Path(pdf_path).resolve()
    size = pdf_path.stat().st_size

    core = parse_pdf_live(pdf_path, mode="core")

    if core.get("status") != "SCANNABLE":
        core["mode"] = "core_failed"
        core["fallback_used"] = False
        core["deep_skipped"] = False
        return core

    if size > DEEP_PARSE_MAX_BYTES:
        core["fallback_used"] = True
        core["deep_skipped"] = True
        core.setdefault("warnings", []).append(
            f"deep_parser_skipped_for_size: file={size} bytes > DEEP_PARSE_MAX_BYTES={DEEP_PARSE_MAX_BYTES}"
        )
        core.setdefault("debug", {})["decision"] = "core_only_size_gate"
        return core

    deep = parse_pdf_live(pdf_path, mode="deep")

    if deep.get("status") == "SCANNABLE":
        deep["fallback_used"] = False
        deep["deep_skipped"] = False
        deep.setdefault("debug", {})["decision"] = "core_plus_deep"
        return deep

    core["fallback_used"] = True
    core["deep_skipped"] = False
    core.setdefault("warnings", []).insert(0, "deep_parser_failed: successful core parser retained")
    core.setdefault("warnings", []).extend(deep.get("errors", []))
    core["deep_parser_error"] = deep.get("errors", [])
    core["deep_parser_traceback"] = deep.get("traceback")
    core["deep_parser_failed_stage"] = deep.get("failed_stage")
    core["deep_parser_exception_type"] = deep.get("exception_type")
    core["deep_parser_exception_message"] = deep.get("exception_message")
    core.setdefault("debug", {})["decision"] = "core_retained_after_deep_failure"
    return core


# ============================================================
# 5. PDF CANONICALIZATION / DECODERS
# ============================================================

HEX_NAME_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
PDF_NAME_TOKEN_RE = re.compile(rb"(?<![A-Za-z0-9])/[^\x00\s<>\[\]{}()/ %]+")


def decode_pdf_name_token(token: bytes) -> bytes:
    if not token.startswith(b"/"):
        return token
    body = token[1:]
    body = HEX_NAME_RE.sub(lambda m: bytes([int(m.group(1), 16)]), body)
    return b"/" + body


def decode_pdf_names(data: bytes) -> bytes:
    def repl(m):
        return decode_pdf_name_token(m.group(0))
    return PDF_NAME_TOKEN_RE.sub(repl, data)


# ---------------------------------------------------------------------
# VERIFIED EXECUTABLE-PDF FEATURE DETECTION
# ---------------------------------------------------------------------
# Compatibility rule:
# The original 31-feature ML vector is preserved exactly. This verifier
# is used only for security evidence / UI threat decisions.
#
# A raw '/JS' or '/AA' byte sequence is NOT decisive evidence. We verify
# executable structures from actual parsed PDF objects. In particular,
# '/AA <<>>' is an empty additional-actions dictionary and is ignored.


def _canon_obj_text(obj: Dict[str, Any]) -> str:
    return decode_pdf_names(
        (obj.get("object_text") or "").encode("latin-1", errors="ignore")
    ).decode("latin-1", errors="ignore")


def _extract_balanced_dict_after_key(
    text: str,
    key: str
) -> Optional[str]:
    """Return dictionary content immediately following /<key>."""
    m = re.search(
        rf"/{re.escape(key)}\s*<<",
        text,
        flags=re.I
    )
    if not m:
        return None

    start = m.end()
    depth = 1
    i = start

    while i < len(text) - 1:
        if text[i:i+2] == "<<":
            depth += 1
            i += 2
        elif text[i:i+2] == ">>":
            depth -= 1
            if depth == 0:
                return text[start:i]
            i += 2
        else:
            i += 1

    return None


def _resolve_indirect_object(
    value_text: str,
    object_map: Dict[int, Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    m = re.search(
        r"\b(\d+)\s+\d+\s+R\b",
        value_text
    )
    if not m:
        return None

    return object_map.get(int(m.group(1)))


def _action_dict_is_executable(
    text: str,
    object_map: Dict[int, Dict[str, Any]]
) -> Tuple[bool, str]:
    """
    Conservative action verification.

    Returns True only for an actual JavaScript / Launch action
    dictionary or an indirect reference to a non-empty action object.
    """
    text = text or ""

    if re.search(
        r"/S\s*/JavaScript\b",
        text,
        flags=re.I
    ):
        return True, "JavaScript action dictionary"

    if re.search(
        r"/S\s*/Launch\b",
        text,
        flags=re.I
    ):
        return True, "Launch action dictionary"

    if re.search(
        r"(?<![A-Za-z0-9_])/"
        r"JS\s+(?:\d+\s+\d+\s+R|\(|<)",
        text,
        flags=re.I
    ):
        return True, "Direct /JS payload/reference"

    if re.search(
        r"/JavaScript\s+(?:\d+\s+\d+\s+R|\(|<)",
        text,
        flags=re.I
    ):
        return True, "Direct /JavaScript payload/reference"

    for key in ("JS", "JavaScript"):
        m = re.search(
            rf"/{key}\s+(\d+\s+\d+\s+R)",
            text,
            flags=re.I
        )
        if not m:
            continue

        target = _resolve_indirect_object(
            m.group(1),
            object_map
        )

        if target is None:
            continue

        target_text = _canon_obj_text(
            target
        )

        if target_text.strip() or target.get("has_stream"):
            return True, f"Indirect /{key} reference"

    return False, ""


def verify_executable_pdf_features(
    parser_result: Dict[str, Any],
    raw: bytes
) -> Dict[str, Any]:
    """
    Parser-backed security evidence.

    This does NOT replace the original model feature vector.
    """
    objects = (
        parser_result.get("objects", [])
        or []
    )

    object_map = {
        int(o.get("xref")): o
        for o in objects
        if o.get("xref") is not None
    }

    verified = {
        "JS": 0,
        "Javascript": 0,
        "AA": 0,
        "OpenAction": 0,
        "launch": 0,
    }

    evidence = []

    # ----------------------------------------------------------
    # 1) Actual JavaScript objects/actions
    # ----------------------------------------------------------
    for xref, obj in object_map.items():

        text = _canon_obj_text(obj)

        if not text:
            continue

        is_js = False

        if re.search(
            r"/S\s*/JavaScript\b",
            text,
            flags=re.I
        ):
            is_js = True

        if re.search(
            r"(?<![A-Za-z0-9_])/"
            r"JS\s+(?:\d+\s+\d+\s+R|\(|<)",
            text,
            flags=re.I
        ):
            is_js = True

        if re.search(
            r"/JavaScript\s+(?:\d+\s+\d+\s+R|\(|<)",
            text,
            flags=re.I
        ):
            is_js = True

        if is_js:
            verified["JS"] = 1
            verified["Javascript"] = 1

            evidence.append({
                "type": "javascript_object",
                "xref": xref,
                "detail": (
                    "Parsed PDF object contains a JavaScript "
                    "action or payload reference."
                )
            })

    # ----------------------------------------------------------
    # 2) /AA dictionaries
    # ----------------------------------------------------------
    for xref, obj in object_map.items():

        text = _canon_obj_text(obj)

        aa_body = _extract_balanced_dict_after_key(
            text,
            "AA"
        )

        # Empty /AA <<>> is deliberately ignored.
        if aa_body is None or not aa_body.strip():
            continue

        executable_aa = False

        if re.search(
            r"/S\s*/(?:JavaScript|Launch)\b",
            aa_body,
            flags=re.I
        ):
            executable_aa = True

        if re.search(
            r"(?<![A-Za-z0-9_])/"
            r"JS\s+(?:\d+\s+\d+\s+R|\(|<)",
            aa_body,
            flags=re.I
        ):
            executable_aa = True

        if not executable_aa:

            for ref in re.finditer(
                r"/[A-Za-z][A-Za-z0-9]*\s+(\d+\s+\d+\s+R)",
                aa_body
            ):
                target = _resolve_indirect_object(
                    ref.group(1),
                    object_map
                )

                if target is None:
                    continue

                action_ok, reason = _action_dict_is_executable(
                    _canon_obj_text(target),
                    object_map
                )

                if action_ok:
                    executable_aa = True

                    evidence.append({
                        "type": "aa_indirect_action",
                        "xref": xref,
                        "target_xref": target.get("xref"),
                        "detail": reason
                    })
                    break

        if executable_aa:

            verified["AA"] = 1

            evidence.append({
                "type": "aa_executable",
                "xref": xref,
                "detail": (
                    "Non-empty /AA dictionary contains "
                    "an executable action."
                )
            })

    # ----------------------------------------------------------
    # 3) /OpenAction
    # ----------------------------------------------------------
    for xref, obj in object_map.items():

        text = _canon_obj_text(obj)

        # Capture common direct dictionary/reference forms.
        m = re.search(
            r"/OpenAction\s+(.+?)(?=/[A-Za-z][A-Za-z0-9]*\s|>>|$)",
            text,
            flags=re.I | re.S
        )

        if not m:
            continue

        value = m.group(1).strip()

        action_ok, reason = _action_dict_is_executable(
            value,
            object_map
        )

        if not action_ok:

            target = _resolve_indirect_object(
                value,
                object_map
            )

            if target is not None:
                action_ok, reason = _action_dict_is_executable(
                    _canon_obj_text(target),
                    object_map
                )

        if action_ok:

            verified["OpenAction"] = 1

            if "Launch" in reason:
                verified["launch"] = 1

            evidence.append({
                "type": "openaction_executable",
                "xref": xref,
                "detail": reason
            })

    # ----------------------------------------------------------
    # 4) Launch action invoked by /AA
    # ----------------------------------------------------------
    for xref, obj in object_map.items():

        text = _canon_obj_text(obj)

        aa_body = _extract_balanced_dict_after_key(
            text,
            "AA"
        )

        if aa_body and re.search(
            r"/S\s*/Launch\b",
            aa_body,
            flags=re.I
        ):
            verified["launch"] = 1

    return {
        "features": verified,
        "evidence": evidence,
        "raw_name_layer_counts": {
            key: int(
                decode_pdf_names(raw).count(
                    f"/{key}".encode("latin-1")
                )
            )
            for key in (
                "JS",
                "JavaScript",
                "AA",
                "OpenAction",
                "Launch"
            )
        },
        "verification_policy": {
            "raw_substring_counts_are_not_decisive": True,
            "empty_AA_dictionary_is_not_decisive": True,
            "source": (
                "PyMuPDF parsed PDF object layer"
            )
        }
    }


def decode_pdf_literal_string(content: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(content)
    while i < n:
        c = content[i]
        if c != 0x5C:
            out.append(c)
            i += 1
            continue
        i += 1
        if i >= n:
            break
        c = content[i]
        simple = {
            ord('n'): b'\n', ord('r'): b'\r', ord('t'): b'\t',
            ord('b'): b'\b', ord('f'): b'\f', ord('('): b'(',
            ord(')'): b')', ord('\\'): b'\\',
        }
        if c in simple:
            out.extend(simple[c]); i += 1; continue
        if c in b'\r\n':
            if c == 13 and i + 1 < n and content[i + 1] == 10:
                i += 2
            else:
                i += 1
            continue
        if 48 <= c <= 55:
            j = i
            while j < min(i + 3, n) and 48 <= content[j] <= 55:
                j += 1
            try:
                out.append(int(content[i:j], 8) & 0xFF)
            except Exception:
                out.extend(content[i:j])
            i = j
            continue
        out.append(c)
        i += 1
    return bytes(out)


def decode_pdf_hex_string(content: bytes) -> bytes:
    clean = re.sub(rb"\s+", b"", content)
    clean = re.sub(rb"[^0-9A-Fa-f]", b"", clean)
    if len(clean) % 2:
        clean += b"0"
    try:
        return bytes.fromhex(clean.decode("ascii"))
    except Exception:
        return b""


def _read_literal_from(data: bytes, start: int):
    if start >= len(data) or data[start:start+1] != b"(":
        return None, start
    depth = 1
    i = start + 1
    inner_start = i
    while i < len(data):
        c = data[i]
        if c == 0x5C:
            i += 2
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return data[inner_start:i], i + 1
        i += 1
    return None, start


def _read_hex_from(data: bytes, start: int):
    if start >= len(data) or data[start:start+1] != b"<" or data[start:start+2] == b"<<":
        return None, start
    i = start + 1
    j = data.find(b">", i)
    if j < 0:
        return None, start
    return data[i:j], j + 1


def collect_pdf_strings(data: bytes, max_bytes=2 * 1024 * 1024) -> List[bytes]:
    parts = []
    total = 0
    i = 0
    while i < len(data) and total < max_bytes:
        if data[i:i+1] == b"(":
            raw, j = _read_literal_from(data, i)
            if raw is not None:
                dec = decode_pdf_literal_string(raw)
                take = min(len(dec), max_bytes - total)
                parts.append(dec[:take])
                total += take
                i = j
                continue
        if data[i:i+2] != b"<<" and data[i:i+1] == b"<":
            raw, j = _read_hex_from(data, i)
            if raw is not None:
                dec = decode_pdf_hex_string(raw)
                take = min(len(dec), max_bytes - total)
                parts.append(dec[:take])
                total += take
                i = j
                continue
        i += 1
    return parts


def parse_filter_chain(obj_text: bytes) -> List[str]:
    m = re.search(rb"/Filter\s*\[(.*?)\]", obj_text, re.S)
    if m:
        return [x.decode("latin-1", errors="ignore") for x in re.findall(rb"/([A-Za-z0-9]+)", m.group(1))]
    m = re.search(rb"/Filter\s*/([A-Za-z0-9]+)", obj_text)
    return [m.group(1).decode("latin-1", errors="ignore")] if m else []


def ascii85_decode(data: bytes) -> bytes:
    cleaned = data.strip()
    try:
        return base64.a85decode(cleaned, adobe=True, ignorechars=b" \t\r\n")
    except Exception:
        return base64.a85decode(cleaned, adobe=False, ignorechars=b" \t\r\n")


def asciihex_decode(data: bytes) -> bytes:
    clean = re.sub(rb"\s+", b"", data)
    if b">" in clean:
        clean = clean.split(b">", 1)[0]
    clean = re.sub(rb"[^0-9A-Fa-f]", b"", clean)
    if len(clean) % 2:
        clean += b"0"
    return bytes.fromhex(clean.decode("ascii"))


def decode_filter_chain(data: bytes, filters: List[str], max_output=MAX_STREAM_BYTES):
    out = bytes(data)
    applied = []
    for f in filters:
        fl = str(f).lower()
        if fl in ("ascii85decode", "a85"):
            out = ascii85_decode(out)
            applied.append(f)
        elif fl in ("asciihexdecode", "ahx"):
            out = asciihex_decode(out)
            applied.append(f)
        elif fl in ("flatedecode", "flate"):
            d = zlib.decompressobj()
            out = d.decompress(out, max_output + 1)
            if not d.eof:
                raise zlib.error("Flate stream not fully terminated")
            applied.append(f)
        else:
            return out[:max_output], {"decoded_filters": applied, "remaining_filters": [f]}
        if len(out) > max_output:
            raise ValueError(f"decoded stream exceeds {max_output} bytes")
    return out, {"decoded_filters": applied, "remaining_filters": []}


def decode_flated_streams_from_raw(data: bytes, max_each=MAX_STREAM_BYTES, max_total=MAX_TOTAL_STREAM_BYTES):
    rows, warnings = [], []
    total = 0
    obj_re = re.compile(rb"(?ms)(\d+\s+\d+\s+obj\b.*?endobj\s*)")
    for m in obj_re.finditer(data):
        block = m.group(1)
        dm = re.search(rb"(?ms)(<<.*?>>)\s*stream", block)
        if not dm:
            continue
        filters = parse_filter_chain(dm.group(1))
        if not any(str(f).lower() == "flatedecode" for f in filters):
            continue
        lm = re.search(rb"/Length\s+(\d+)\b", dm.group(1))
        if not lm:
            warnings.append({"stage": "raw_stream", "warning": "missing_direct_length"})
            continue
        try:
            length = int(lm.group(1))
            marker = block.find(b"stream", dm.end() - len(b"stream"))
            pos = marker + len(b"stream")
            if block[pos:pos+2] == b"\r\n": pos += 2
            elif block[pos:pos+1] in (b"\r", b"\n"): pos += 1
            stream = block[pos:pos+length]
            if len(stream) != length:
                warnings.append({"stage": "raw_stream", "warning": "stream_bounds_unavailable"})
                continue
            out, meta = decode_filter_chain(stream, filters, max_each)
            if total + len(out) > max_total:
                warnings.append({"stage": "raw_stream", "warning": "total_budget_reached"})
                break
            rows.append({"source": "raw_decoded_stream", "bytes": out, "filters": filters, "decode_meta": meta})
            total += len(out)
        except Exception as e:
            warnings.append({"stage": "raw_stream", "warning": f"{type(e).__name__}: {e}", "filters": filters})
    return rows, warnings


def decode_parser_streams(parser_result: Dict[str, Any]):
    rows, warnings = [], []
    for obj in parser_result.get("objects", []):
        b64s = obj.get("raw_stream_b64") or obj.get("decoded_stream_b64")
        if not b64s:
            continue
        try:
            raw_stream = base64.b64decode(b64s, validate=True)
        except Exception as e:
            warnings.append({"stage": "parser_stream_b64", "xref": obj.get("xref"), "warning": f"{type(e).__name__}: {e}"})
            continue
        obj_text = (obj.get("object_text") or "").encode("latin-1", errors="ignore")
        filters = parse_filter_chain(obj_text)
        try:
            decoded, meta = decode_filter_chain(raw_stream, filters, MAX_STREAM_BYTES)
            rows.append({"source": "pymupdf_raw_stream", "xref": obj.get("xref"), "bytes": decoded, "filters": filters, "decode_meta": meta})
        except Exception as e:
            warnings.append({"stage": "filter_decode", "xref": obj.get("xref"), "warning": f"{type(e).__name__}: {e}", "filters": filters})
            rows.append({"source": "pymupdf_raw_stream_undecoded", "xref": obj.get("xref"), "bytes": raw_stream[:MAX_STREAM_BYTES], "filters": filters, "decode_meta": {"decoded_filters": [], "remaining_filters": filters}})
    return rows, warnings


# ============================================================
# 6. STRUCTURAL FEATURE EXTRACTOR
# ============================================================

def regex_count(data: bytes, pattern: bytes, flags=0) -> int:
    return len(re.findall(pattern, data, flags))


def pdf_header(data: bytes) -> str:
    m = re.search(rb"%PDF-[0-9.]+", data[:1024])
    return m.group(0).decode("latin-1", errors="ignore").strip() if m else "UNKNOWN"


def canonical_feature_contract(parser_result: Dict[str, Any], raw: bytes, canonical_names: bytes, analysis_layers):
    if parser_result.get("status") != "SCANNABLE":
        raise RuntimeError("Parser did not return SCANNABLE")

    decoded_streams = [x["bytes"] for x in analysis_layers if x.get("bytes")]
    lexical_blob = canonical_names[:MAX_CANONICAL_BYTES]

    string_parts = collect_pdf_strings(canonical_names, max_bytes=min(MAX_DECODED_BYTES, MAX_CANONICAL_BYTES))
    decoded_string_blob = b"\n".join(string_parts)
    analysis_blob = b"\n".join([lexical_blob, decoded_string_blob] + [x[:MAX_STREAM_BYTES] for x in decoded_streams])[:MAX_CANONICAL_BYTES]

    p = parser_result
    out = {}
    out["pdfsize"] = len(raw) / 1024.0
    out["metadata size"] = int(p.get("metadata_size") or 0)
    out["pages"] = int(p.get("pages") or 0)
    out["xref Length"] = int(p.get("xref_length") or 0)
    out["title characters"] = len(str(p.get("title") or ""))
    out["isEncrypted"] = int(p.get("is_encrypted") or 0)
    out["embedded files"] = int(p.get("embedded_files") or 0)
    out["images"] = int(p.get("images") or 0)

    # text is categorical in the training contract: 'Yes' / 'No'
    text_chars = int(p.get("text_chars") or 0)
    out["text"] = "Yes" if text_chars > 0 else "No"
    out["header"] = pdf_header(raw)

    out["obj"] = regex_count(lexical_blob, rb"(?<![A-Za-z])obj(?![A-Za-z])")
    out["endobj"] = lexical_blob.count(b"endobj")
    out["stream"] = regex_count(lexical_blob, rb"\bstream\b")
    out["endstream"] = regex_count(lexical_blob, rb"\bendstream\b")
    out["xref"] = regex_count(lexical_blob, rb"\bxref\b")
    out["trailer"] = regex_count(lexical_blob, rb"\btrailer\b")
    out["startxref"] = regex_count(lexical_blob, rb"\bstartxref\b")
    out["pageno"] = regex_count(lexical_blob, rb"/Page\b")
    out["encrypt"] = lexical_blob.count(b"/Encrypt")
    out["ObjStm"] = lexical_blob.count(b"/ObjStm")
    out["JS"] = lexical_blob.count(b"/JS")
    out["Javascript"] = lexical_blob.count(b"/JavaScript")
    out["AA"] = lexical_blob.count(b"/AA")
    out["OpenAction"] = lexical_blob.count(b"/OpenAction")
    out["Acroform"] = lexical_blob.count(b"/AcroForm")
    out["JBIG2Decode"] = lexical_blob.count(b"/JBIG2Decode")
    out["RichMedia"] = lexical_blob.count(b"/RichMedia")
    out["launch"] = lexical_blob.count(b"/Launch")
    out["EmbeddedFile"] = lexical_blob.count(b"/EmbeddedFile")
    out["XFA"] = lexical_blob.count(b"/XFA")
    out["Colors"] = regex_count(lexical_blob, rb"/Colors\s*>\s*2\^24")

    missing = [f for f in EXPECTED_FEATURES if f not in out]
    extra = [f for f in out if f not in EXPECTED_FEATURES]
    if missing or extra:
        raise RuntimeError(f"Feature contract mismatch. missing={missing}, extra={extra}")

    return out, analysis_blob, decoded_string_blob


# ============================================================
# 7. JAVASCRIPT EXTRACTION + RECURSIVE DECODING
# ============================================================

JS_PATTERNS = {
    "eval": re.compile(r"\beval\s*\(", re.I),
    "unescape": re.compile(r"\bunescape\s*\(", re.I),
    "fromCharCode": re.compile(r"\bString\s*\.\s*fromCharCode\s*\(", re.I),
    "Function": re.compile(r"\bFunction\s*\(", re.I),
    "ActiveXObject": re.compile(r"\bActiveXObject\s*\(", re.I),
    "app.launchURL": re.compile(r"\bapp\s*\.\s*launchURL\s*\(", re.I),
    "app.openDoc": re.compile(r"\bapp\s*\.\s*openDoc\s*\(", re.I),
    "app.media.getURLData": re.compile(r"\bapp\s*\.\s*media\s*\.\s*getURLData\s*\(", re.I),
    "app.setTimeOut": re.compile(r"\bapp\s*\.\s*setTimeOut\s*\(", re.I),
    "SOAP.connect": re.compile(r"\bSOAP\s*\.\s*connect\s*\(", re.I),
    "SOAP.request": re.compile(r"\bSOAP\s*\.\s*request\s*\(", re.I),
    "SOAP.streamDecode": re.compile(r"\bSOAP\s*\.\s*streamDecode\s*\(", re.I),
    "RSS.addFeed": re.compile(r"\bRSS\s*\.\s*addFeed\s*\(", re.I),
    "util.readFileIntoStream": re.compile(r"\butil\s*\.\s*readFileIntoStream\s*\(", re.I),
    "util.stringFromStream": re.compile(r"\butil\s*\.\s*stringFromStream\s*\(", re.I),
    "util.streamFromString": re.compile(r"\butil\s*\.\s*streamFromString\s*\(", re.I),
    "this.submitForm": re.compile(r"\bthis\s*\.\s*submitForm\s*\(", re.I),
    "this.getURL": re.compile(r"\bthis\s*\.\s*getURL\s*\(", re.I),
    "this.importDataObject": re.compile(r"\bthis\s*\.\s*importDataObject\s*\(", re.I),
    "WScript": re.compile(r"\bWScript\b", re.I),
    "powershell": re.compile(r"\bpowershell(?:\.exe)?\b", re.I),
    "cmd.exe": re.compile(r"\bcmd\.exe\b", re.I),
    "fetch": re.compile(r"\bfetch\s*\(", re.I),
    "XMLHttpRequest": re.compile(r"\bXMLHttpRequest\b", re.I),
    "WebSocket": re.compile(r"\bWebSocket\b", re.I),
    "new Image": re.compile(r"\bnew\s+Image\s*\(", re.I),
    "javascript_uri": re.compile(r"\bjava\s*script\s*:", re.I),
}


def normalize_js(js_text: str) -> str:
    s = js_text.replace("\x00", " ")
    replacements = [
        (r'\bapp\s*\[\s*["\']launchURL["\']\s*\]', 'app.launchURL'),
        (r'\bapp\s*\[\s*["\']openDoc["\']\s*\]', 'app.openDoc'),
        (r'\bapp\s*\[\s*["\']media["\']\s*\]\s*\[\s*["\']getURLData["\']\s*\]', 'app.media.getURLData'),
        (r'\bapp\s*\[\s*["\']setTimeOut["\']\s*\]', 'app.setTimeOut'),
        (r'\bSOAP\s*\[\s*["\']connect["\']\s*\]', 'SOAP.connect'),
        (r'\bSOAP\s*\[\s*["\']request["\']\s*\]', 'SOAP.request'),
        (r'\bSOAP\s*\[\s*["\']streamDecode["\']\s*\]', 'SOAP.streamDecode'),
        (r'\bRSS\s*\[\s*["\']addFeed["\']\s*\]', 'RSS.addFeed'),
        (r'\butil\s*\[\s*["\']readFileIntoStream["\']\s*\]', 'util.readFileIntoStream'),
        (r'\butil\s*\[\s*["\']stringFromStream["\']\s*\]', 'util.stringFromStream'),
        (r'\butil\s*\[\s*["\']streamFromString["\']\s*\]', 'util.streamFromString'),
        (r'\bthis\s*\[\s*["\']submitForm["\']\s*\]', 'this.submitForm'),
        (r'\bthis\s*\[\s*["\']getURL["\']\s*\]', 'this.getURL'),
        (r'\bthis\s*\[\s*["\']importDataObject["\']\s*\]', 'this.importDataObject'),
    ]
    for pat, repl in replacements:
        s = re.sub(pat, repl, s, flags=re.I)

    def hx(m):
        try: return chr(int(m.group(1), 16))
        except Exception: return m.group(0)
    s = re.sub(r"\\x([0-9A-Fa-f]{2})", hx, s)
    s = re.sub(r"\\u([0-9A-Fa-f]{4})", hx, s)
    return s


def _safe_decode_from_char_code(js: str) -> List[str]:
    outputs = []
    pat = re.compile(r"String\s*\.\s*fromCharCode\s*\(([^()]*)\)", re.I | re.S)
    for m in pat.finditer(js):
        args = [x.strip() for x in m.group(1).split(",") if x.strip()]
        vals = []
        ok = True
        for a in args[:MAX_DECODED_BYTES]:
            if not re.fullmatch(r"(?:0x[0-9A-Fa-f]+|\d+)", a):
                ok = False; break
            try:
                v = int(a, 0)
                if v < 0 or v > 0x10FFFF:
                    ok = False; break
                vals.append(chr(v))
            except Exception:
                ok = False; break
        if ok and vals:
            outputs.append("".join(vals))
    return outputs


def _safe_decode_b64(js: str) -> List[str]:
    outputs = []
    patterns = [
        re.compile(r"util\s*\.\s*streamFromString\s*\(\s*['\"]([A-Za-z0-9+/=\r\n\s]{16,})['\"]\s*,\s*['\"]base64['\"]\s*\)", re.I),
        re.compile(r"(?:atob|base64_decode)\s*\(\s*['\"]([A-Za-z0-9+/=\r\n\s]{16,})['\"]\s*\)", re.I),
    ]
    for pat in patterns:
        for m in pat.finditer(js):
            blob = re.sub(r"\s+", "", m.group(1))
            try:
                dec = base64.b64decode(blob, validate=True)
                outputs.append(dec[:MAX_DECODED_BYTES].decode("latin-1", errors="ignore"))
            except Exception:
                pass
    return outputs


def _safe_decode_percent(js: str) -> List[str]:
    outputs = []
    from urllib.parse import unquote
    for m in re.finditer(r"(?:unescape|decodeURIComponent)\s*\(\s*(['\"])(.*?)\1\s*\)", js, re.I | re.S):
        value = m.group(2)
        try:
            dec = unquote(value)
            if dec != value:
                outputs.append(dec[:MAX_DECODED_BYTES])
        except Exception:
            pass
    return outputs


def _safe_decode_hex(js: str) -> List[str]:
    outputs = []
    pat = re.compile(r"eval\s*\(\s*(['\"])([0-9A-Fa-f]{16,})\1\s*\)", re.I | re.S)
    for m in pat.finditer(js):
        h = m.group(2)
        try:
            dec = bytes.fromhex(h)
            outputs.append(dec[:MAX_DECODED_BYTES].decode("latin-1", errors="ignore"))
        except Exception:
            pass
    return outputs


def recursive_js_decode(initial_payloads):
    queue = []
    seen = set()
    decoded_rows = []
    total = 0

    for item in initial_payloads:
        queue.append({"depth": 0, "text": item["text"], "source": item.get("source"), "xref": item.get("xref"), "chain": []})

    while queue:
        cur = queue.pop(0)
        text = normalize_js(cur["text"])
        sig = hashlib.sha256(text.encode("latin-1", errors="ignore")[:MAX_JS_SNIPPET * 4]).hexdigest()
        if sig in seen:
            continue
        seen.add(sig)

        decoded_rows.append({
            "depth": cur["depth"],
            "source": cur.get("source"),
            "xref": cur.get("xref"),
            "chain": cur.get("chain", []),
            "snippet": text[:MAX_JS_SNIPPET],
        })

        if cur["depth"] >= MAX_DECODE_DEPTH:
            continue

        candidates = []
        candidates += [(x, "fromCharCode") for x in _safe_decode_from_char_code(text)]
        candidates += [(x, "base64") for x in _safe_decode_b64(text)]
        candidates += [(x, "percent") for x in _safe_decode_percent(text)]
        candidates += [(x, "hex") for x in _safe_decode_hex(text)]

        for dec, method in candidates:
            if not dec:
                continue
            b = dec.encode("latin-1", errors="ignore")
            if total + len(b) > MAX_DECODED_BYTES:
                continue
            total += len(b)
            queue.append({
                "depth": cur["depth"] + 1,
                "text": dec,
                "source": cur.get("source"),
                "xref": cur.get("xref"),
                "chain": cur.get("chain", []) + [method],
            })

    return decoded_rows, total


def parse_object_references(text: str) -> List[Tuple[int, int]]:
    refs = []
    for m in re.finditer(r"/(?:JS|JavaScript)\s+(\d+)\s+(\d+)\s+R", text, re.I):
        refs.append((int(m.group(1)), int(m.group(2))))
    return refs


def extract_js_payloads(parser_result: Dict[str, Any], analysis_blob: bytes):
    objects = parser_result.get("objects", [])
    object_map = {int(o.get("xref")): o for o in objects if o.get("xref") is not None}
    candidates = []
    referenced_xrefs = set()

    for o in objects:
        text = o.get("object_text", "")
        canon = decode_pdf_names(text.encode("latin-1", errors="ignore")).decode("latin-1", errors="ignore")
        for objnum, gennum in parse_object_references(canon):
            if objnum in object_map:
                referenced_xrefs.add(objnum)
        if re.search(r"/(?:JS|JavaScript)\b", canon, re.I) or re.search(r"/S\s*/JavaScript\b", canon, re.I):
            candidates.append({"source": "pdf_object", "xref": o.get("xref"), "text": canon})

        if o.get("decoded_stream_b64"):
            try:
                stream = base64.b64decode(o["decoded_stream_b64"], validate=True)
                st = decode_pdf_names(stream).decode("latin-1", errors="ignore")
                if any(p.search(st) for p in JS_PATTERNS.values()):
                    candidates.append({"source": "decoded_stream", "xref": o.get("xref"), "text": st})
            except Exception:
                pass

    for xref in sorted(referenced_xrefs):
        o = object_map.get(xref)
        if not o:
            continue
        canon = decode_pdf_names(o.get("object_text", "").encode("latin-1", errors="ignore")).decode("latin-1", errors="ignore")
        stream_text = ""
        if o.get("decoded_stream_b64"):
            try:
                stream_text = base64.b64decode(o["decoded_stream_b64"], validate=True).decode("latin-1", errors="ignore")
            except Exception:
                pass
        candidates.append({"source": "indirect_js_reference", "xref": xref, "text": canon + "\n" + stream_text})

    for m in re.finditer(rb"java\s*script\s*:", analysis_blob, re.I):
        start = max(0, m.start() - 80)
        end = min(len(analysis_blob), m.start() + MAX_JS_SNIPPET)
        candidates.append({"source": "javascript_uri", "xref": None, "text": analysis_blob[start:end].decode("latin-1", errors="ignore")})

    for s in collect_pdf_strings(analysis_blob, max_bytes=min(MAX_DECODED_BYTES, MAX_CANONICAL_BYTES)):
        txt = s.decode("latin-1", errors="ignore")
        if any(p.search(txt) for p in JS_PATTERNS.values()) or re.search(r"java\s*script\s*:", txt, re.I):
            candidates.append({"source": "decoded_pdf_string", "xref": None, "text": txt})

    uniq = []
    seen = set()
    for c in candidates:
        text = c["text"]
        key = (c.get("xref"), hashlib.sha256(text.encode("latin-1", errors="ignore")).hexdigest())
        if key not in seen:
            seen.add(key)
            uniq.append(c)
    return uniq


def js_analysis(parser_result: Dict[str, Any], analysis_blob: bytes) -> Dict[str, Any]:
    initial = extract_js_payloads(parser_result, analysis_blob)
    rows, decoded_total = recursive_js_decode(initial)

    pattern_hits = Counter()
    hit_details = defaultdict(list)
    for row in rows:
        text = row["snippet"]
        for name, pat in JS_PATTERNS.items():
            matches = pat.findall(text)
            if matches:
                pattern_hits[name] += len(matches)
                hit_details[name].append({
                    "depth": row["depth"], "source": row.get("source"),
                    "xref": row.get("xref"), "chain": row.get("chain", []),
                    "snippet": text[:MAX_JS_SNIPPET]
                })

    verified_reference_present = any(
        c.get("source") in {
            "pdf_object",
            "indirect_js_reference"
        }
        for c in initial
    )

    return {
        "javascript_reference_present": verified_reference_present,
        "javascript_object_count": len(initial),
        "staged_payload_count": sum(1 for x in rows if x["depth"] > 0),
        "decoded_bytes_total": int(decoded_total),
        "suspicious": bool(pattern_hits),
        "suspicious_pattern_matches": dict(pattern_hits),
        "pattern_provenance": dict(hit_details),
        "payloads": rows[:200],
    }


# ============================================================
# 8. MODEL & METADATA LOADER
# ============================================================

def load_artifact(path: Path):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Artifact not found: {path}")
    if path.suffix.lower() == ".joblib":
        return joblib.load(path)
    if path.suffix.lower() in {".pkl", ".pickle"}:
        with path.open("rb") as f:
            return pickle.load(f)
    raise ValueError(f"Unsupported artifact type: {path.suffix}")


def load_model_contract(model_path=MODEL_PATH, metadata_path=METADATA_PATH):
    model = None
    meta = None
    errors = []

    if not model_path or not str(model_path):
        errors.append("MODEL_PATH is empty")
    elif Path(model_path).exists():
        try:
            model = load_artifact(Path(model_path))
        except Exception as e:
            errors.append(f"model_deserialization: {type(e).__name__}: {e}")
    else:
        errors.append(f"model_not_found: {model_path}")

    if not metadata_path or not str(metadata_path):
        errors.append("METADATA_PATH is empty")
    elif Path(metadata_path).exists():
        try:
            meta = load_artifact(Path(metadata_path))
        except Exception as e:
            errors.append(f"metadata_deserialization: {type(e).__name__}: {e}")
    else:
        errors.append(f"metadata_not_found: {metadata_path}")

    if meta is not None and not isinstance(meta, dict):
        errors.append("metadata is not a dict")
        meta = None

    if meta is not None:
        feature_names = list(meta.get("feature_columns", []))
        numeric = list(meta.get("numeric_features", []))
        categorical = list(meta.get("categorical_features", []))
        threshold = meta.get("threshold", meta.get("frozen_threshold", None))
        if threshold is None:
            errors.append("metadata threshold missing; refusing to guess")
        else:
            try:
                threshold = float(threshold)
            except Exception as e:
                errors.append(f"metadata threshold invalid: {e}")
                threshold = None

        if feature_names:
            if set(numeric).intersection(categorical):
                errors.append("numeric_features and categorical_features overlap")
            if set(feature_names) != set(numeric + categorical):
                errors.append("metadata feature_columns does not equal numeric+categorical contract")
            if feature_names != EXPECTED_FEATURES:
                errors.append("metadata feature_columns does not match the supplied SECURE V2 31-feature schema")
            if numeric != EXPECTED_NUMERIC or categorical != EXPECTED_CATEGORICAL:
                errors.append("metadata numeric/categorical split differs from the recovered training contract")
    else:
        feature_names = []
        numeric = []
        categorical = []
        threshold = None

    return model, meta, {
        "feature_names": feature_names,
        "numeric_features": numeric,
        "categorical_features": categorical,
        "threshold": threshold,
        "errors": errors,
    }


def walk_objects(obj, path="root", seen=None, depth=0, max_depth=8):
    if seen is None:
        seen = set()
    if depth > max_depth:
        return
    oid = id(obj)
    if oid in seen:
        return
    seen.add(oid)
    yield path, obj

    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list, tuple)) or hasattr(v, "__dict__"):
                yield from walk_objects(v, f"{path}[{k!r}]", seen, depth + 1, max_depth)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            if isinstance(v, (dict, list, tuple)) or hasattr(v, "__dict__"):
                yield from walk_objects(v, f"{path}[{i}]", seen, depth + 1, max_depth)
    elif hasattr(obj, "__dict__"):
        for attr, v in vars(obj).items():
            if attr.startswith("__"):
                continue
            if isinstance(v, (dict, list, tuple)) or hasattr(v, "__dict__"):
                yield from walk_objects(v, f"{path}.{attr}", seen, depth + 1, max_depth)


def collect_encoder_domains(model):
    domains = {}
    encoders = []
    if model is None:
        return domains, encoders

    for path, obj in walk_objects(model):
        if isinstance(obj, OneHotEncoder) and hasattr(obj, "categories_"):
            try:
                cats = [np.asarray(x, dtype=object).tolist() for x in obj.categories_]
                if cats:
                    encoders.append((path, cats))
            except Exception:
                pass

    for path, cats in encoders:
        if len(cats) == len(EXPECTED_CATEGORICAL):
            for feature, values in zip(EXPECTED_CATEGORICAL, cats):
                domains.setdefault(feature, []).append({"path": path, "values": values})

    collapsed = {}
    for feature, rows in domains.items():
        unique = []
        seen = set()
        for row in rows:
            sig = json.dumps(row["values"], sort_keys=True, default=str)
            if sig not in seen:
                seen.add(sig)
                unique.append(row)
        collapsed[feature] = unique
    return collapsed, encoders


def _match_category(values, semantic, aliases=()):
    for v in values:
        try:
            if v == semantic:
                return v
        except Exception:
            pass
    s = str(semantic).strip()
    low = s.lower()
    for v in values:
        if str(v).strip().lower() == low:
            return v
    for alias in aliases:
        al = str(alias).strip().lower()
        for v in values:
            if str(v).strip().lower() == al:
                return v
    return None


def resolve_categorical_value(feature: str, semantic_value: Any, domains: Dict[str, Any]) -> Any:
    observations = domains.get(feature, [])
    values = observations[0]["values"] if observations else []

    if feature == "text":
        want = "Yes" if str(semantic_value).strip().lower() in {"yes", "1", "true"} else "No"
        hit = _match_category(values, want)
        if hit is not None:
            return hit
        hit = _match_category(values, 1 if want == "Yes" else 0)
        if hit is not None:
            return hit
        hit = _match_category(values, True if want == "Yes" else False)
        if hit is not None:
            return hit
        return want

    if feature == "header":
        s = str(semantic_value).strip() or "UNKNOWN"
        hit = _match_category(values, s)
        return hit if hit is not None else s

    if feature == "JS":
        try:
            count = int(semantic_value)
        except Exception:
            count = 1 if str(semantic_value).lower() in {"yes", "true"} else 0
        hit = _match_category(values, count)
        if hit is not None:
            return hit
        hit = _match_category(values, str(count))
        if hit is not None:
            return hit
        hit = _match_category(values, "Yes" if count > 0 else "No", aliases=("yes" if count > 0 else "no",))
        if hit is not None:
            return hit
        hit = _match_category(values, 1 if count > 0 else 0)
        if hit is not None:
            return hit
        hit = _match_category(values, True if count > 0 else False)
        if hit is not None:
            return hit
        return count

    return semantic_value


try:
    from sklearn.utils import ClassifierTags
except Exception:
    ClassifierTags = None


def compat_xgb_classifier_tags(self):
    tags = BaseEstimator.__sklearn_tags__(self)
    try:
        tags.estimator_type = "classifier"
    except Exception:
        pass
    if ClassifierTags is not None:
        try:
            tags.classifier_tags = ClassifierTags()
        except Exception:
            pass
    try:
        tags.target_tags.required = True
    except Exception:
        pass
    return tags


def install_xgb_compat_shim_if_needed(model):
    patched = []
    if model is None or not hasattr(model, "named_estimators_"):
        return patched
    for name, est in model.named_estimators_.items():
        for path, obj in walk_objects(est, path=name):
            cls = obj.__class__
            mod = getattr(cls, "__module__", "")
            if "xgboost" not in mod.lower():
                continue
            needs = False
            try:
                _ = obj.__sklearn_tags__()
            except Exception:
                needs = True
            if needs:
                try:
                    cls.__sklearn_tags__ = compat_xgb_classifier_tags
                    patched.append(f"{name}:{cls.__name__}")
                except Exception:
                    pass
    return patched


# ============================================================
# 9. FEATURE VECTOR BUILDER + INFERENCE
# ============================================================

def _malicious_class_index(classes):
    vals = list(classes)
    for i, c in enumerate(vals):
        if c == 1:
            return i
        if isinstance(c, str) and c.strip().lower() == "malicious":
            return i
        if c is True:
            return i
    if len(vals) == 2:
        return 1
    raise ValueError(f"Could not identify malicious class in classes={vals!r}")


# ============================================================
# 10. YARA RULES
# ============================================================

YARA_TEXT = r"""
rule PDF_JS_Reference {
    meta:
        description = "PDF JavaScript reference after name/stream decoding"
        severity = "low"
    strings:
        $a = "/JavaScript" ascii nocase
        $b = "/JS" ascii nocase
    condition:
        any of them
}

rule PDF_Automatic_Action {
    meta:
        description = "PDF automatic/additional action indicators"
        severity = "low"
    strings:
        $a = "/OpenAction" ascii nocase
        $b = "/AA" ascii nocase
    condition:
        any of them
}

rule PDF_Embedded_Launch {
    meta:
        description = "PDF launch or embedded-file indicators"
        severity = "medium"
    strings:
        $a = "/Launch" ascii nocase
        $b = "/EmbeddedFile" ascii nocase
        $c = "/EmbeddedFiles" ascii nocase
    condition:
        any of them
}

rule PDF_JS_Obfuscation {
    meta:
        description = "PDF JavaScript plus a common staging/obfuscation primitive"
        severity = "high"
    strings:
        $js1 = "/JavaScript" ascii nocase
        $js2 = "/JS" ascii nocase
        $e = "eval(" ascii nocase
        $u = "unescape(" ascii nocase
        $f = "fromCharCode" ascii nocase
        $b64 = "streamFromString" ascii nocase
        $x = "stringFromStream" ascii nocase
    condition:
        (1 of ($js1, $js2)) and 1 of ($e, $u, $f, $b64, $x)
}
"""

_COMPILED_YARA = None
_YARA_ERROR = None

def get_compiled_yara():
    global _COMPILED_YARA, _YARA_ERROR
    if _COMPILED_YARA is not None or _YARA_ERROR is not None:
        return _COMPILED_YARA, _YARA_ERROR
    if yara is None:
        _YARA_ERROR = YARA_IMPORT_ERROR or "yara-python not installed"
        return None, _YARA_ERROR
    try:
        _COMPILED_YARA = yara.compile(source=YARA_TEXT)
        return _COMPILED_YARA, None
    except Exception as e:
        _YARA_ERROR = f"{type(e).__name__}: {e}"
        return None, _YARA_ERROR


def yara_scan_blob(blob: bytes):
    rules, err = get_compiled_yara()
    if rules is None:
        return [], err
    try:
        matches = rules.match(data=blob[:MAX_CANONICAL_BYTES], timeout=10)
    except Exception as e:
        return [], f"{type(e).__name__}: {e}"
    rows = []
    for m in matches:
        rows.append({
            "rule": m.rule,
            "severity": str(m.meta.get("severity", "unknown")),
            "description": str(m.meta.get("description", "")),
            "source_family": "YARA",
        })
    return rows, None


# ============================================================
# 11. BYTE ANALYSIS
# ============================================================

def block_entropy(block: bytes) -> float:
    if not block:
        return 0.0
    counts = np.bincount(np.frombuffer(block, dtype=np.uint8), minlength=256)
    probs = counts[counts > 0] / len(block)
    return float(-(probs * np.log2(probs)).sum())


def byte_analysis(data: bytes) -> Dict[str, Any]:
    blocks = [data[i:i+512] for i in range(0, len(data), 512) if len(data[i:i+512]) >= 128]
    ent = [block_entropy(x) for x in blocks]
    printable = sum(32 <= b <= 126 or b in (9, 10, 13) for b in data)
    return {
        "byte_length": len(data),
        "printable_ratio": printable / len(data) if data else 0.0,
        "mean_block_entropy": float(np.mean(ent)) if ent else 0.0,
        "max_block_entropy": float(np.max(ent)) if ent else 0.0,
        "high_entropy_blocks": int(sum(e >= 7.2 for e in ent)),
    }


# ============================================================
# 12. EVIDENCE FUSION ENGINE
# ============================================================

def evidence_item(family, strength, key, detail, provenance=None):
    return {
        "source_family": family,
        "strength": strength,
        "key": key,
        "detail": detail,
        "provenance": provenance or {},
    }


def detect_suspicious_text_markers(text: str) -> Dict[str, int]:
    text = text or ""
    found = {}
    for name in SUSPICIOUS_TEXT_MARKERS:
        pattern = re.compile(rb"/" + re.escape(name.encode("latin-1")) + rb"\b", re.I)
        hits = pattern.findall(text.encode("latin-1", errors="ignore"))
        if hits:
            found[name] = len(hits)
    return found


def evidence_engine(struct, js, byte_info, yara_matches, ml, parser_info, decoder_errors):
    if parser_info.get("status") != "SCANNABLE" or decoder_errors:
        errors = list(parser_info.get("errors", [])) + list(decoder_errors)
        return {
            "verdict": "UNSCANNABLE",
            "reason": "parser_or_decoder_failure",
            "strong": [], "moderate": [], "informational": [],
            "families_strong": [], "families_moderate": [],
            "errors": errors,
        }

    strong = []
    moderate = []
    informational = []

    # 1. ML: report supporting evidence only
    if ml.get("available") and ml.get("probability_malicious") is not None:
        p = float(ml["probability_malicious"])
        t = float(ml["threshold"])
        if p >= t:
            informational.append(evidence_item(
                "ML", "informational", "ml_above_threshold_supporting",
                f"malicious_probability={p:.6f} >= metadata_threshold={t:.6f}; treated as supporting evidence only.",
                {
                    "feature_source": "metadata.feature_columns",
                    "threshold_source": "metadata.threshold",
                    "ml_only_cannot_convict": ML_ONLY_CANNOT_CONVICT,
                }))
        else:
            informational.append(evidence_item(
                "ML", "informational", "ml_below_threshold",
                f"malicious_probability={p:.6f} < metadata_threshold={t:.6f}",
                {"threshold_source": "metadata.threshold"}))
    else:
        informational.append(evidence_item(
            "ML", "informational", "ml_unavailable",
            "Saved ML model inference was unavailable.",
            {"error": ml.get("error")}))

    # 2. JavaScript family
    if js.get("javascript_reference_present"):
        informational.append(evidence_item(
            "Decoded_JS", "informational", "js_present",
            "Decoded PDF contains a JavaScript reference.",
            {
                "object_count": js.get("javascript_object_count"),
                "staged_payload_count": js.get("staged_payload_count"),
            }))
        if js.get("suspicious"):
            strong.append(evidence_item(
                "Decoded_JS", "strong", "suspicious_js",
                "Suspicious JavaScript/API primitives were recovered after normalization/decoding: " +
                ", ".join(js.get("suspicious_pattern_matches", {}).keys()),
                {
                    "pattern_hits": js.get("suspicious_pattern_matches"),
                    "decoded_bytes": js.get("decoded_bytes_total"),
                }))
    else:
        informational.append(evidence_item(
            "Decoded_JS", "informational", "no_js_reference",
            "No JavaScript reference was recovered."))

    # 3. VERIFIED executable structural/action family.
    # Raw /JS, /AA, /OpenAction and /Launch byte counts from the
    # training feature vector are NOT decisive evidence.
    verified_struct = (
        struct.get("features", {})
        if isinstance(struct, dict) and "features" in struct
        else struct
    )

    structural_present = {
        k: int(verified_struct.get(k, 0) or 0)
        for k in DECISIVE_SUSPICIOUS_PDF_FEATURES
        if int(verified_struct.get(k, 0) or 0) > 0
    }

    if structural_present:
        strong.append(evidence_item(
            "Structural",
            "strong",
            "verified_executable_pdf_feature",
            "Verified executable PDF feature(s) recovered from parsed PDF objects: " +
            ", ".join(
                f"{k}={v}"
                for k, v in structural_present.items()
            ),
            {
                "feature_values": structural_present,
                "representation": "PyMuPDF parsed PDF object layer",
                "policy": "raw_name_substring_count_is_not_decisive",
                "raw_name_layer_counts": (
                    struct.get("raw_name_layer_counts", {})
                    if isinstance(struct, dict)
                    else {}
                ),
                "verification_evidence": (
                    struct.get("evidence", [])
                    if isinstance(struct, dict)
                    else []
                ),
            }
        ))
    else:
        informational.append(evidence_item(
            "Structural",
            "informational",
            "no_verified_executable_pdf_feature",
            "No executable JavaScript/action feature was verified in parsed PDF objects. " +
            "Raw byte/name substring occurrences are not treated as decisive evidence.",
            {
                "checked_features": DECISIVE_SUSPICIOUS_PDF_FEATURES,
                "representation": "PyMuPDF parsed PDF object layer",
                "raw_name_layer_counts": (
                    struct.get("raw_name_layer_counts", {})
                    if isinstance(struct, dict)
                    else {}
                ),
            }
        ))

    secondary_present = {
        k: int(struct.get(k, 0) or 0)
        for k in SECONDARY_PDF_FEATURES
        if int(struct.get(k, 0) or 0) > 0
    }
    if secondary_present:
        informational.append(evidence_item(
            "Structural", "informational", "secondary_pdf_feature",
            "Secondary PDF feature(s) present; not treated as malicious by themselves: " +
            ", ".join(f"{k}={v}" for k, v in secondary_present.items()),
            {"feature_values": secondary_present, "policy": "not_decisive_alone"}))

    # 4. Visible-text marker family (critical for simulation files 02-04)
    text_sample = str(parser_info.get("text_sample") or "")
    text_markers = detect_suspicious_text_markers(text_sample)
    if text_markers:
        strong.append(evidence_item(
            "PDF_Text_Marker",
            "strong",
            "suspicious_pdf_name_in_text",
            "Suspicious PDF-name marker(s) found in extracted PDF page text: " +
            ", ".join(f"/{k}={v}" for k, v in text_markers.items()),
            {
                "markers": text_markers,
                "representation": "PyMuPDF extracted page text",
                "reason": "required supplied regression policy",
                "text_sample_bytes": parser_info.get("text_sample_bytes", 0),
            }))
    else:
        informational.append(evidence_item(
            "PDF_Text_Marker",
            "informational",
            "no_suspicious_pdf_name_in_text",
            "No suspicious PDF-name marker was found in the extracted page-text sample."))

    # 5. YARA family
    high_yara = [x for x in yara_matches if str(x.get("severity", "")).lower() == "high"]
    medium_yara = [x for x in yara_matches if str(x.get("severity", "")).lower() == "medium"]
    low_yara = [x for x in yara_matches if str(x.get("severity", "")).lower() == "low"]

    if high_yara:
        strong.append(evidence_item(
            "YARA", "strong", "high_yara",
            "High-severity YARA family matched: " + ", ".join(x["rule"] for x in high_yara),
            {"rules": [x["rule"] for x in high_yara], "representation": "decoded analysis blob"}))
    elif medium_yara:
        moderate.append(evidence_item(
            "YARA", "moderate", "medium_yara",
            "Medium-severity YARA family matched; corroboration is required.",
            {"rules": [x["rule"] for x in medium_yara], "representation": "decoded analysis blob"}))
    elif low_yara:
        informational.append(evidence_item(
            "YARA", "informational", "low_yara",
            "Low-severity YARA family matched.",
            {"rules": [x["rule"] for x in low_yara], "representation": "decoded analysis blob"}))
    elif get_compiled_yara()[0] is None:
        informational.append(evidence_item(
            "YARA", "informational", "yara_unavailable",
            "Local YARA engine unavailable; scan continued without it.",
            {"error": get_compiled_yara()[1]}))
    else:
        informational.append(evidence_item(
            "YARA", "informational", "no_yara",
            "No local YARA rule matched."))

    informational.append(evidence_item(
        "Byte", "informational", "entropy",
        f"Mean binary-block entropy={byte_info['mean_block_entropy']:.3f}; "
        f"high-entropy blocks={byte_info['high_entropy_blocks']}.",
        {"entropy_never_escalates_verdict": True}))

    strong_families = sorted({x["source_family"] for x in strong})
    moderate_families = sorted({x["source_family"] for x in moderate})

    # Final decision: explicit security evidence controls verdict
    decisive_families = {"Structural", "Decoded_JS", "PDF_Text_Marker", "YARA"}
    decisive = sorted(decisive_families.intersection(strong_families))

    if decisive:
        verdict = "MALICIOUS"
        reason = "explicit_security_evidence"
    elif len(moderate_families) >= 2:
        verdict = "SUSPICIOUS"
        reason = "multiple_moderate_evidence_families"
    elif moderate_families:
        verdict = "SUSPICIOUS"
        reason = "single_moderate_evidence_family"
    else:
        verdict = "BENIGN"
        reason = "no_decisive_security_evidence"

    return {
        "verdict": verdict,
        "reason": reason,
        "strong": strong,
        "moderate": moderate,
        "informational": informational,
        "families_strong": strong_families,
        "families_moderate": moderate_families,
        "errors": [],
        "policy": {
            "ml_only_cannot_convict": ML_ONLY_CANNOT_CONVICT,
            "decisive_families": sorted(decisive_families),
            "decisive_pdf_features": DECISIVE_SUSPICIOUS_PDF_FEATURES,
            "suspicious_text_markers": SUSPICIOUS_TEXT_MARKERS,
            "raw_substring_counts_not_decisive": True,
            "empty_aa_dictionary_not_decisive": True,
        },
    }


# ============================================================
# 13. PDF MALWARE PIPELINE CLASS
# ============================================================

class PDFMalwarePipeline:
    """
    Unified PDF Malware Scanner Pipeline.
    Implements SECURE V2 contract with live PyMuPDF parser, recursive JS decoding,
    YARA scanning, ML model inference, and explicit evidence fusion.
    """

    def __init__(self, model_path: Optional[Path] = None, metadata_path: Optional[Path] = None):
        self.model_path = Path(model_path or MODEL_PATH)
        self.metadata_path = Path(metadata_path or METADATA_PATH)
        self.model = None
        self.metadata = None
        self.contract = None
        self.encoder_domains = {}
        self.threshold = 0.50
        self.feature_names = EXPECTED_FEATURES
        self._load_artifacts()

    def _load_artifacts(self):
        self.model, self.metadata, self.contract = load_model_contract(self.model_path, self.metadata_path)
        if self.contract and self.contract.get("threshold") is not None:
            self.threshold = float(self.contract["threshold"])
        if self.contract and self.contract.get("feature_names"):
            self.feature_names = self.contract["feature_names"]
        self.encoder_domains, _ = collect_encoder_domains(self.model)
        install_xgb_compat_shim_if_needed(self.model)
        print(f"PDFMalwarePipeline: Model loaded. Threshold: {self.threshold}, Features: {len(self.feature_names)}")

    def build_model_row(self, features: Dict[str, Any]) -> Dict[str, Any]:
        names = self.contract.get("feature_names") or self.feature_names
        numeric = set(self.contract.get("numeric_features") or EXPECTED_NUMERIC)
        categorical = set(self.contract.get("categorical_features") or EXPECTED_CATEGORICAL)

        row = {}
        for name in names:
            if name not in features:
                raise KeyError(f"Extractor did not produce trained feature: {name}")
            value = features[name]
            if name in categorical:
                value = resolve_categorical_value(name, value, self.encoder_domains)
            elif name in numeric:
                if isinstance(value, bool):
                    value = int(value)
                try:
                    value = float(value)
                except Exception as e:
                    raise ValueError(f"Numeric feature {name!r} is not numeric: {value!r}") from e
            else:
                raise ValueError(f"Feature {name!r} belongs to neither numeric nor categorical set")
            row[name] = value
        return row

    def infer_model(self, features: Dict[str, Any]) -> Dict[str, Any]:
        result = {
            "available": False,
            "probability_malicious": None,
            "prediction_label": None,
            "prediction_binary": None,
            "threshold": self.threshold,
            "class_labels": None,
            "member_probabilities": {},
            "inference_time_ms": None,
            "error_stage": None,
            "error": None,
        }

        if self.model is None:
            result["error_stage"] = "model_deserialization"
            result["error"] = "model is unavailable"
            return result

        start = time.perf_counter()
        try:
            row = self.build_model_row(features)
            X = pd.DataFrame([row], columns=self.feature_names)
            proba = np.asarray(self.model.predict_proba(X))
            classes = list(getattr(self.model, "classes_", [0, 1]))
            idx = _malicious_class_index(classes)
            p = float(proba[0, idx])
            pred_raw = self.model.predict(X)[0]
            binary = int(pred_raw == 1 or (isinstance(pred_raw, str) and pred_raw.strip().lower() == "malicious") or pred_raw is True)

            for name, est in getattr(self.model, "named_estimators_", {}).items():
                try:
                    ep = np.asarray(est.predict_proba(X))
                    eclasses = list(getattr(est, "classes_", [0, 1]))
                    ei = _malicious_class_index(eclasses)
                    result["member_probabilities"][name] = float(ep[0, ei])
                except Exception as e:
                    result["member_probabilities"][name] = {"error": f"{type(e).__name__}: {e}"}

            result.update({
                "available": True,
                "probability_malicious": p,
                "prediction_label": str(pred_raw),
                "prediction_binary": binary,
                "class_labels": [str(x) for x in classes],
                "inference_time_ms": (time.perf_counter() - start) * 1000.0,
                "inference_mode": "saved VotingClassifier.predict_proba",
            })
            return result
        except Exception as e:
            result["error_stage"] = "model_inference"
            result["error"] = f"{type(e).__name__}: {e}"
            result["inference_time_ms"] = (time.perf_counter() - start) * 1000.0
            return result

    def scan_path(self, pdf_path: Path, filename: Optional[str] = None) -> Dict[str, Any]:
        pdf_path = Path(pdf_path).resolve()
        scan_start = time.perf_counter()
        fname = filename or pdf_path.name

        if not pdf_path.exists():
            raise FileNotFoundError(f"PDF not found: {pdf_path}")
        raw = pdf_path.read_bytes()
        sha256 = hashlib.sha256(raw).hexdigest()
        file_size_kb = len(raw) / 1024.0

        if not raw.startswith(b"%PDF"):
            idx = raw.find(b"%PDF")
            if idx == -1 or idx > 1024:
                return {
                    "filename": fname,
                    "sha256": sha256,
                    "verdict": "Unscannable",
                    "raw_verdict": "UNSCANNABLE",
                    "confidence": 0.0,
                    "probability_malicious": 0.0,
                    "threshold": self.threshold,
                    "file_size_kb": round(file_size_kb, 2),
                    "feature_breakdown": {},
                    "malicious_reasons": [{
                        "title": "Invalid PDF Header",
                        "severity": "CRITICAL",
                        "detail": "The uploaded file does not start with a valid %PDF marker.",
                        "harm": "Corrupted or non-PDF binary payload cannot be evaluated safely."
                    }],
                    "inference_time_ms": round((time.perf_counter() - scan_start) * 1000.0, 2),
                }

        # 1. Live parser
        parser = run_live_parser(pdf_path)
        if parser.get("status") != "SCANNABLE":
            errors = list(parser.get("errors", []))
            return {
                "filename": fname,
                "sha256": sha256,
                "verdict": "Unscannable",
                "raw_verdict": "UNSCANNABLE",
                "confidence": 0.0,
                "probability_malicious": 0.0,
                "threshold": self.threshold,
                "file_size_kb": round(file_size_kb, 2),
                "feature_breakdown": {},
                "malicious_reasons": [{
                    "title": "Document Parsing Failure",
                    "severity": "CRITICAL",
                    "detail": "; ".join(errors) or "Core PDF parser failed to decode file structure.",
                    "harm": "Malformed PDF structures may trigger exploitation during parsing."
                }],
                "inference_time_ms": round((time.perf_counter() - scan_start) * 1000.0, 2),
            }

        # 2. Canonicalization and streams
        decoder_warnings = []
        canonical_names = decode_pdf_names(raw)

        raw_flate_rows, raw_flate_warnings = decode_flated_streams_from_raw(raw)
        decoder_warnings.extend(raw_flate_warnings)

        parser_stream_rows, parser_stream_warnings = decode_parser_streams(parser)
        decoder_warnings.extend(parser_stream_warnings)

        analysis_layers = parser_stream_rows + raw_flate_rows
        seen = set()
        unique = []
        for row in analysis_layers:
            b = row.get("bytes", b"")
            sig = hashlib.sha256(b).hexdigest()
            if sig not in seen:
                seen.add(sig)
                unique.append(row)
        analysis_layers = unique

        # 3. Canonical 31-feature extraction
        features, analysis_blob, decoded_string_blob = canonical_feature_contract(
            parser, raw, canonical_names, analysis_layers
        )

        # 4. Multi-layer threat analysis

        # Preserve the exact original 31-feature vector for ML inference.
        # This is the compatibility boundary: existing model prediction inputs
        # are not changed by the new parser-backed evidence verifier.
        model_features = dict(features)

        js_res = js_analysis(parser, analysis_blob)
        byte_info = byte_analysis(raw)
        yara_matches, yara_err = yara_scan_blob(analysis_blob)

        # Separate verified security evidence layer.
        verified_struct = verify_executable_pdf_features(
            parser,
            raw
        )

        ml_res = self.infer_model(
            model_features
        )

        # 5. Evidence fusion
        final_ev = evidence_engine(
            verified_struct,
            js_res,
            byte_info,
            yara_matches,
            ml_res,
            parser,
            []
        )

        raw_verdict = final_ev.get("verdict", "BENIGN")
        if raw_verdict == "MALICIOUS":
            ui_verdict = "Malicious"
            confidence = (
                ml_res.get("probability_malicious") * 100.0
                if ml_res.get("available") and ml_res.get("probability_malicious") is not None
                else 95.0
            )
        elif raw_verdict == "SUSPICIOUS":
            ui_verdict = "Suspicious"
            confidence = 70.0
        elif raw_verdict == "UNSCANNABLE":
            ui_verdict = "Unscannable"
            confidence = 0.0
        else:
            ui_verdict = "Benign"
            confidence = (
                (1.0 - ml_res.get("probability_malicious")) * 100.0
                if ml_res.get("available") and ml_res.get("probability_malicious") is not None
                else 95.0
            )

        # 6. Build plain-English threat explanations for the UI
        reasons = []
        # Add strong/moderate evidence from fusion engine
        for ev in final_ev.get("strong", []):
            reasons.append({
                "title": f"{ev.get('source_family', 'Security')}: {ev.get('key', 'Threat')}",
                "severity": "CRITICAL" if ev.get("source_family") in {"Structural", "Decoded_JS"} else "HIGH",
                "detail": ev.get("detail", ""),
                "harm": "High-risk feature or obfuscated code designed to achieve unintended execution or evade analysis."
            })
        for ev in final_ev.get("moderate", []):
            reasons.append({
                "title": f"{ev.get('source_family', 'Security')}: {ev.get('key', 'Suspicious Indicator')}",
                "severity": "MEDIUM",
                "detail": ev.get("detail", ""),
                "harm": "Potentially weaponized indicator requiring corroboration."
            })

        # Augment with explainer catalog.
        # The ML vector remains unchanged, while the UI sees verified values
        # for executable-action fields.
        display_features = dict(model_features)

        verified_values = verified_struct.get(
            "features",
            {}
        )

        for key in DECISIVE_SUSPICIOUS_PDF_FEATURES:
            display_features[key] = int(
                verified_values.get(key, 0) or 0
            )

        catalog_threats = explain_pdf_threats(
            display_features,
            ui_verdict
        )
        existing_titles = {r["title"].lower() for r in reasons}
        for ct in catalog_threats:
            if ct["title"].lower() not in existing_titles:
                reasons.append(ct)

        inference_ms = (time.perf_counter() - scan_start) * 1000.0

        return {
            "filename": fname,
            "sha256": sha256,
            "verdict": ui_verdict,
            "raw_verdict": raw_verdict,
            "confidence": round(float(confidence), 2),
            "probability_malicious": round(float(ml_res.get("probability_malicious") or 0.0), 4),
            "threshold": self.threshold,
            "file_size_kb": round(file_size_kb, 2),
            "feature_breakdown": display_features,
            "model_feature_breakdown": model_features,
            "verified_feature_breakdown": verified_struct.get(
                "features",
                {}
            ),
            "malicious_reasons": reasons,
            "inference_time_ms": round(inference_ms, 2),
            "evidence": final_ev,
            "verified_security_analysis": verified_struct,
            "javascript_analysis": js_res,
            "yara_matches": yara_matches,
            "ml_analysis": ml_res,
            "verdict_consistency": {
                "ml_probability_malicious": ml_res.get(
                    "probability_malicious"
                ),
                "ml_threshold": ml_res.get(
                    "threshold"
                ),
                "ml_prediction_binary": ml_res.get(
                    "prediction_binary"
                ),
                "model_input_unchanged": True
            },
        }

    def predict(self, pdf_bytes: bytes, filename: str = "document.pdf") -> Dict[str, Any]:
        """
        Executes end-to-end scanning for uploaded PDF bytes.
        Writes securely to a temporary file to enable standard PyMuPDF file descriptor parsing.
        """
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            try:
                tmp.write(pdf_bytes)
                tmp.flush()
                tmp.close()
                return self.scan_path(tmp_path, filename=filename)
            finally:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except Exception:
                        pass


# ============================================================
# 14. SINGLETON PIPELINE ACCESSOR
# ============================================================

_PIPELINE_INSTANCE: Optional[PDFMalwarePipeline] = None

def get_pipeline() -> PDFMalwarePipeline:
    global _PIPELINE_INSTANCE
    if _PIPELINE_INSTANCE is None:
        _PIPELINE_INSTANCE = PDFMalwarePipeline()
    return _PIPELINE_INSTANCE
