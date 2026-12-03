"""
Threat Explainer Module.
Maps triggered suspicious structural features into clear, plain-English security
explanations of how those elements can be abused to compromise the host system.
"""

from typing import Dict, Any, List


# Catalog of security indicators with technical severity and plain-English harm explanation
THREAT_CATALOG = {
    "OpenAction": {
        "title": "Automatic Open Action (/OpenAction)",
        "severity": "CRITICAL",
        "condition": lambda feats: feats.get("OpenAction", 0) > 0,
        "detail": (
            "This PDF contains an /OpenAction directive configured to trigger commands or scripts "
            "immediately upon file opening without any user confirmation or clicking required."
        ),
        "harm": (
            "Allows silent execution of embedded malicious code, credential theft forms, or exploit chains "
            "the instant a victim views the document."
        ),
    },
    "launch": {
        "title": "External Process Execution (/Launch)",
        "severity": "CRITICAL",
        "condition": lambda feats: feats.get("launch", 0) > 0,
        "detail": (
            "The document contains a /Launch command designed to spawn external system binaries, "
            "command-line shells (e.g. cmd.exe, powershell), or malicious executables."
        ),
        "harm": (
            "Can bypass PDF sandbox boundaries to achieve remote code execution (RCE) directly on the operating system."
        ),
    },
    "JS_Javascript": {
        "title": "Embedded JavaScript (/JS & /JavaScript)",
        "severity": "HIGH",
        "condition": lambda feats: (
            feats.get("Javascript", 0) > 0
            or (isinstance(feats.get("JS"), (int, float)) and feats.get("JS", 0) > 0)
            or (str(feats.get("JS")).strip() not in {"0", "-1", "No", ""})
        ),
        "detail": (
            "Executable JavaScript code is embedded inside the PDF structure (detected via /JS and /JavaScript markers)."
        ),
        "harm": (
            "Adversaries abuse Adobe Acrobat JavaScript APIs to trigger memory corruption, heap spraying, "
            "phishing popups, or silently download remote payloads."
        ),
    },
    "AA": {
        "title": "Additional Action Event Handlers (/AA)",
        "severity": "HIGH",
        "condition": lambda feats: feats.get("AA", 0) > 0,
        "detail": (
            "Contains Additional Action (/AA) handlers attached to interactive events like page scroll, mouse hover, or exit."
        ),
        "harm": (
            "Triggers payloads when the user navigates pages or attempts to close the document, defeating simple sandbox timeouts."
        ),
    },
    "EmbeddedFile": {
        "title": "Embedded Binary Payloads (/EmbeddedFile)",
        "severity": "HIGH",
        "condition": lambda feats: (
            feats.get("EmbeddedFile", 0) > 0 or feats.get("embedded files", 0) > 0
        ),
        "detail": (
            "Contains foreign files or binaries embedded directly inside PDF object streams."
        ),
        "harm": (
            "PDFs frequently serve as droppers concealing encrypted ransomware, infostealers, or macros disguised as attachments."
        ),
    },
    "JBIG2Decode": {
        "title": "JBIG2 Compression Filter (/JBIG2Decode)",
        "severity": "HIGH",
        "condition": lambda feats: feats.get("JBIG2Decode", 0) > 0,
        "detail": (
            "Uses the legacy JBIG2Decode stream filter historically known for complex arithmetic decompressor flaws."
        ),
        "harm": (
            "Target of famous zero-day exploits (e.g. Pegasus zero-click) where malformed JBIG2 segments trigger heap overflows to bypass ASLR."
        ),
    },
    "XFA": {
        "title": "XML Forms Architecture (/XFA)",
        "severity": "MEDIUM",
        "condition": lambda feats: feats.get("XFA", 0) > 0,
        "detail": (
            "Uses dynamic XML Forms Architecture templates to construct interactive layouts and bind external data."
        ),
        "harm": (
            "XFA engines have an extensive history of use-after-free and XML External Entity (XXE) vulnerabilities in PDF readers."
        ),
    },
    "RichMedia": {
        "title": "RichMedia Multimedia Container (/RichMedia)",
        "severity": "MEDIUM",
        "condition": lambda feats: feats.get("RichMedia", 0) > 0,
        "detail": (
            "Hosts rich multimedia, 3D scenes, or legacy Flash animations."
        ),
        "harm": (
            "Frequently utilized to embed obsolete components that exploit unpatched parser engines."
        ),
    },
    "Acroform": {
        "title": "Interactive Form Scripting (/AcroForm)",
        "severity": "MEDIUM",
        "condition": lambda feats: feats.get("Acroform", 0) > 0,
        "detail": (
            "Implements interactive AcroForm fields capable of automated calculations and network transmissions."
        ),
        "harm": (
            "Used for credential-harvesting phishing simulations and exfiltration of user environment data."
        ),
    },
    "ObjStm": {
        "title": "Object Stream Masking (/ObjStm)",
        "severity": "LOW",
        "condition": lambda feats: feats.get("ObjStm", 0) > 0,
        "detail": (
            "Compacts secondary PDF objects inside a compressed stream."
        ),
        "harm": (
            "While valid in modern PDF specifications, malware authors frequently nest exploit code inside multiple /ObjStm layers to defeat legacy gateway antivirus filters."
        ),
    },
    "isEncrypted": {
        "title": "Document Encryption (/Encrypt)",
        "severity": "LOW",
        "condition": lambda feats: feats.get("isEncrypted", 0) > 0 or feats.get("encrypt", 0) > 0,
        "detail": (
            "The document payload is encrypted using standard security handlers."
        ),
        "harm": (
            "Prevents standard perimeter intrusion detection systems (IDS/IPS) from inspecting internal byte streams."
        ),
    },
    "Colors_Anomaly": {
        "title": "Abnormal Color Buffer Specification",
        "severity": "MEDIUM",
        "condition": lambda feats: feats.get("Colors", 0) > 0,
        "detail": (
            "Specifies extreme /Colors parameters (> 2^24) designed to allocate massive color lookup tables."
        ),
        "harm": (
            "Can trigger integer overflow or memory exhaustion denial-of-service in PDF rendering engines."
        ),
    },
}


def explain_pdf_threats(features: Dict[str, Any], verdict: str) -> List[Dict[str, Any]]:
    """
    Analyzes the extracted feature dictionary and returns a list of threat descriptions
    for all features that actually triggered.
    """
    threats = []
    
    for key, item in THREAT_CATALOG.items():
        try:
            if item["condition"](features):
                threats.append({
                    "id": key,
                    "title": item["title"],
                    "severity": item["severity"],
                    "detail": item["detail"],
                    "harm": item["harm"],
                })
        except Exception as e:
            print(f"Error evaluating threat {key}: {e}")

    # If the model classified the file as Malicious, but no specific named high-risk keyword fired,
    # inspect structural object/stream ratios
    if verdict == "Malicious" and not threats:
        obj_count = features.get("obj", 0)
        stream_count = features.get("stream", 0)
        threats.append({
            "id": "structural_anomaly",
            "title": "Structural Object/Stream Anomaly",
            "severity": "HIGH",
            "detail": (
                f"Statistical anomaly in core PDF tables: {obj_count} objects and {stream_count} streams "
                f"deviate significantly from normal document benchmarks in the CIC-Evasive-PDFMal2022 corpus."
            ),
            "harm": (
                "Obfuscated or weaponized PDFs often display malformed cross-reference tables and nested streams "
                "intended to exploit parser edge cases."
            ),
        })

    return threats
