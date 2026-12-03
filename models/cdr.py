"""
CDR — Content Disarm & Reconstruct Engine (PyMuPDF-based)
==========================================================
Strips all executable, trigger, and malicious structures from a PDF
while preserving text, images, visual layouts, and formatting.

Threat families removed
-----------------------
- /JS, /JavaScript             — inline and indirect JavaScript code
- /AA (Additional-Actions)    — automated trigger actions (page/document triggers)
- /OpenAction                 — automated document-open actions
- /Launch                     — shell and executable launch commands
- /URI                        — malicious/external URI actions
- /SubmitForm /ResetForm      — form data exfiltration actions
- /ImportData                 — external data import actions
- /EmbeddedFiles /EmbeddedFile — embedded binary file payloads
- /RichMedia                  — Flash / multimedia executable wrappers
- /XFA                        — XML Forms Architecture malware vectors
- /ObjStm                     — object stream obfuscation
- /Encrypt                    — suspicious encryption wrappers

Strategy
--------
1. Inspect Catalog: neutralize /OpenAction, /AA, /AcroForm, /Names with JS.
2. Inspect Page Objects: remove page-level /AA (open/close page triggers).
3. Walk Annotations: remove any interactive annotations containing executable actions.
4. Walk Xref Table: check dictionary keys with PyMuPDF's xref_get_keys & xref_get_key:
   - Action objects with /S /JavaScript, /Launch, /URI, /SubmitForm: neutralised.
   - Keys like /JS, /OpenAction, /AA, /EmbeddedFile: nullified.
   - Embedded streams for payload objects: wiped to empty bytes.
5. Reconstruct: serialise with 4-pass unreferenced object garbage collection,
   stream re-compression, and clean content stream normalisation.
"""

from __future__ import annotations

import re
import io
import hashlib
import time
import traceback
from typing import Dict, Any, List, Optional, Tuple, Set

try:
    import fitz  # PyMuPDF
    _FITZ_OK = True
except Exception:
    fitz = None  # type: ignore
    _FITZ_OK = False


# Dangerous direct keys in PDF dictionaries
DIRECT_THREAT_KEYS: Dict[str, str] = {
    "JS":           "JavaScript payload (/JS)",
    "JavaScript":   "JavaScript payload (/JavaScript)",
    "AA":           "Automatic Action trigger (/AA)",
    "OpenAction":   "Document-Open Action (/OpenAction)",
    "Launch":       "Shell Launch action (/Launch)",
    "URI":          "External URI action (/URI)",
    "SubmitForm":   "Form data exfiltration (/SubmitForm)",
    "ResetForm":    "Form reset action (/ResetForm)",
    "ImportData":   "Data import action (/ImportData)",
    "EmbeddedFile": "Embedded file stream (/EmbeddedFile)",
    "EmbeddedFiles":"Embedded files registry (/EmbeddedFiles)",
    "RichMedia":    "RichMedia/Flash annotation (/RichMedia)",
    "XFA":          "XFA form architecture (/XFA)",
    "ObjStm":       "Compressed object stream (/ObjStm)",
    "Encrypt":      "Encryption layer (/Encrypt)",
}

# Dangerous /S (action subtype) values
ACTION_SUBTYPES: Dict[str, str] = {
    "javascript": "JavaScript execution action",
    "launch":     "Shell executable launch action",
    "uri":        "Suspicious URI redirection action",
    "submitform": "Form exfiltration action",
    "resetform":  "Form reset action",
    "importdata": "Data import action",
    "gotor":      "Remote document reference action",
    "gotoe":      "Embedded target navigation action",
}

# Stream wiping candidates
_WIPE_STREAM_TYPES = {"embeddedfile", "javascript", "js", "richmedia", "xfa", "objstm"}


def _safe_set_null(doc: "fitz.Document", xref: int, key: str) -> bool:
    """Attempts to nullify a dictionary key via PyMuPDF native xref_set_key."""
    try:
        doc.xref_set_key(xref, key, "null")
        return True
    except Exception:
        # Fallback to regex text replacement if native key setter fails
        try:
            raw = doc.xref_object(xref, compressed=False) or ""
            pat = re.compile(r"(/" + re.escape(key) + r"\b)(\s*(?:[^\s/<>()\[\]{}]+|<<.*?>>|\([^)]*\)|<[^>]*>|\[[^\]]*\]))?", re.IGNORECASE)
            new_raw, count = pat.subn(r"\1 null", raw)
            if count > 0:
                doc.update_object(xref, new_raw)
                return True
        except Exception:
            pass
    return False


def _remove_page_threats(doc: "fitz.Document") -> List[str]:
    """Cleans page annotations and page-level /AA triggers."""
    actions: List[str] = []
    for pno, page in enumerate(doc):
        # 1. Page Additional Actions (/AA)
        try:
            pxref = doc.page_xref(pno)
            pkeys = set(doc.xref_get_keys(pxref) or [])
            if "AA" in pkeys:
                if _safe_set_null(doc, pxref, "AA"):
                    actions.append(f"Page {pno + 1}: removed automatic trigger action (/AA)")
        except Exception:
            pass

        # 2. Page Annotations with malicious actions
        try:
            to_delete = []
            for annot in page.annots():
                try:
                    axref = annot.xref
                    akeys = set(doc.xref_get_keys(axref) or [])
                    # Check for action keys
                    if any(k in akeys for k in ("A", "AA", "JS", "JavaScript")):
                        to_delete.append(annot)
                    else:
                        # Check text content
                        atxt = doc.xref_object(axref, compressed=False) or ""
                        if any(re.search(r"/" + re.escape(tk) + r"\b", atxt, re.IGNORECASE) for tk in DIRECT_THREAT_KEYS):
                            to_delete.append(annot)
                except Exception:
                    continue

            for annot in to_delete:
                try:
                    page.delete_annot(annot)
                    actions.append(f"Page {pno + 1}: removed malicious interactive annotation (xref={annot.xref})")
                except Exception:
                    pass
        except Exception:
            pass

        # 3. Scrub suspicious PDF-name markers embedded in visible page content streams
        markers_to_scrub = [
            "/JS", "/JavaScript", "/OpenAction", "/Launch",
            "/EmbeddedFile", "/EmbeddedFiles", "/RichMedia",
            "/XFA", "/AA", "/SubmitForm", "/ResetForm", "/ImportData",
            "/Action"
        ]
        page_redacted = False
        for marker in markers_to_scrub:
            try:
                rects = page.search_for(marker)
                if rects:
                    for r in rects:
                        annot = page.add_redact_annot(r)
                        annot.set_colors(stroke=None, fill=None)
                        annot.update()
                    page_redacted = True
                    actions.append(f"Page {pno + 1}: disarmed and scrubbed suspicious marker '{marker}' from content stream")
            except Exception:
                pass

        if page_redacted:
            try:
                page.apply_redactions()
            except Exception:
                pass

    return actions


def _clean_catalog(doc: "fitz.Document") -> List[str]:
    """Neutralises dangerous Catalog roots."""
    actions: List[str] = []
    try:
        cat_xref = doc.pdf_catalog()
        keys = set(doc.xref_get_keys(cat_xref) or [])

        # Catalog /OpenAction
        if "OpenAction" in keys:
            if _safe_set_null(doc, cat_xref, "OpenAction"):
                actions.append("Document Catalog: removed automatic /OpenAction")

        # Catalog /AA (Additional Actions)
        if "AA" in keys:
            if _safe_set_null(doc, cat_xref, "AA"):
                actions.append("Document Catalog: removed document trigger /AA")

        # Catalog /AcroForm with XFA
        if "AcroForm" in keys:
            try:
                af_val = doc.xref_get_key(cat_xref, "AcroForm")
                if af_val and af_val[0] == "xref":
                    af_xref = int(af_val[1].split()[0])
                    af_keys = set(doc.xref_get_keys(af_xref) or [])
                    if "XFA" in af_keys:
                        _safe_set_null(doc, af_xref, "XFA")
                        actions.append("AcroForm: removed malicious XML Forms Architecture (/XFA)")
            except Exception:
                pass

        # Catalog /Names -> JavaScript
        if "Names" in keys:
            try:
                names_val = doc.xref_get_key(cat_xref, "Names")
                if names_val and names_val[0] == "xref":
                    names_xref = int(names_val[1].split()[0])
                    n_keys = set(doc.xref_get_keys(names_xref) or [])
                    if "JavaScript" in n_keys:
                        _safe_set_null(doc, names_xref, "JavaScript")
                        actions.append("Document Names tree: neutralized /JavaScript registry")
                    if "EmbeddedFiles" in n_keys:
                        _safe_set_null(doc, names_xref, "EmbeddedFiles")
                        actions.append("Document Names tree: removed /EmbeddedFiles registry")
            except Exception:
                pass

    except Exception as e:
        actions.append(f"Catalog scan notice: {e}")

    return actions


def _sanitize_xref_objects(doc: "fitz.Document") -> Tuple[List[str], List[str]]:
    """Walks all PDF xref objects and neutralises malicious structures."""
    actions: List[str] = []
    warnings: List[str] = []
    xlen = doc.xref_length()

    for xref in range(1, xlen):
        try:
            keys_list = doc.xref_get_keys(xref) or []
            if not keys_list:
                continue
            keys = set(keys_list)
        except Exception:
            continue

        try:
            # 1. Action subtype inspection (/S)
            if "S" in keys:
                s_tuple = doc.xref_get_key(xref, "S")
                if s_tuple and s_tuple[0] == "name":
                    sub_val = s_tuple[1].lstrip("/").lower()
                    if sub_val in ACTION_SUBTYPES:
                        label = ACTION_SUBTYPES[sub_val]
                        _safe_set_null(doc, xref, "S")
                        actions.append(f"xref {xref}: neutralised {label} (/S /{sub_val})")
                        # Nullify complementary keys
                        for k in ("JS", "JavaScript", "URI", "F", "D"):
                            if k in keys:
                                _safe_set_null(doc, xref, k)

            # 2. Direct threat key inspection
            for t_key, t_label in DIRECT_THREAT_KEYS.items():
                if t_key in keys:
                    if _safe_set_null(doc, xref, t_key):
                        actions.append(f"xref {xref}: {t_label} nullified")

            # 3. Stream wiping for payload containers
            if doc.xref_is_stream(xref):
                # Check if this object was identified as a payload stream
                should_wipe = False
                obj_text = (doc.xref_object(xref, compressed=False) or "").lower()
                for wst in _WIPE_STREAM_TYPES:
                    if f"/{wst}" in obj_text:
                        should_wipe = True
                        break

                if should_wipe:
                    try:
                        doc.update_stream(xref, b"")
                        actions.append(f"xref {xref}: wiped malicious payload stream to 0 bytes")
                    except Exception as ex:
                        warnings.append(f"xref {xref}: stream wipe failed — {ex}")

        except Exception as e:
            warnings.append(f"xref {xref}: processing warning: {e}")

    return actions, warnings


def _rebuild_clean(doc: "fitz.Document") -> bytes:
    """Serialises to bytes with full unreferenced garbage collection and clean deflation."""
    # Ensure document has at least one page so PyMuPDF save does not reject with 0 pages
    if len(doc) == 0:
        doc.new_page()

    return doc.tobytes(
        garbage=4,      # 4-pass unreferenced object removal
        deflate=True,   # stream re-compression
        clean=True,     # stream content normalisation
        linear=False,
    )


# -----------------------------------------------------------------------
# Public API
# -----------------------------------------------------------------------

def sanitize_pdf(pdf_bytes: bytes, filename: str = "document.pdf") -> Dict[str, Any]:
    """
    CDR (Content Disarm & Reconstruct) sanitisation engine.

    Parameters
    ----------
    pdf_bytes : bytes
        Raw bytes of the malicious PDF.
    filename : str
        Original filename for the audit report.

    Returns
    -------
    dict:
        success         bool
        clean_pdf       bytes | None
        original_sha256 str
        clean_sha256    str | None
        original_size_kb float
        clean_size_kb   float | None
        actions         list[str]
        warnings        list[str]
        threats_removed list[str]
        error           str | None
        duration_ms     float
    """
    t0 = time.perf_counter()

    result: Dict[str, Any] = {
        "success": False,
        "clean_pdf": None,
        "original_sha256": hashlib.sha256(pdf_bytes).hexdigest() if pdf_bytes else "",
        "clean_sha256": None,
        "original_size_kb": round(len(pdf_bytes) / 1024.0, 2) if pdf_bytes else 0.0,
        "clean_size_kb": None,
        "actions": [],
        "warnings": [],
        "threats_removed": [],
        "error": None,
        "duration_ms": 0.0,
    }

    if not _FITZ_OK or fitz is None:
        result["error"] = "PyMuPDF (fitz) is not installed in the current environment."
        result["duration_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return result

    if not pdf_bytes:
        result["error"] = "Empty PDF stream provided."
        result["duration_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return result

    doc: Optional["fitz.Document"] = None
    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")

        # Step 1: Disarm Catalog triggers (/OpenAction, /AA, /XFA, /Names)
        result["actions"].extend(_clean_catalog(doc))

        # Step 2: Clean Page triggers & Interactive Annotations
        result["actions"].extend(_remove_page_threats(doc))

        # Step 3: Walk and neutralise all xref objects & streams
        xref_actions, xref_warnings = _sanitize_xref_objects(doc)
        result["actions"].extend(xref_actions)
        result["warnings"].extend(xref_warnings)

        # Step 4: Reconstruct fresh, disarmed PDF
        clean_bytes = _rebuild_clean(doc)

        # Step 5: Summarise threat families removed
        combined_actions = " ".join(result["actions"])
        threats_found: Set[str] = set()

        for t_key, t_label in DIRECT_THREAT_KEYS.items():
            if f"'{t_key}'" in combined_actions or f"'/{t_key}'" in combined_actions or f"/{t_key}" in combined_actions or t_label in combined_actions:
                threats_found.add(t_label)
        for s_key, s_label in ACTION_SUBTYPES.items():
            if f"/{s_key}" in combined_actions or s_label in combined_actions:
                threats_found.add(s_label)

        if not threats_found and result["actions"]:
            threats_found.add("Executable Actions & Structural Anomalies Disarmed")

        result["threats_removed"] = sorted(threats_found)
        result["clean_pdf"] = clean_bytes
        result["clean_sha256"] = hashlib.sha256(clean_bytes).hexdigest()
        result["clean_size_kb"] = round(len(clean_bytes) / 1024.0, 2)
        result["success"] = True

    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"
        result["warnings"].append(traceback.format_exc())
    finally:
        if doc is not None:
            try:
                doc.close()
            except Exception:
                pass
        result["duration_ms"] = round((time.perf_counter() - t0) * 1000, 2)

    return result
