"""
Models package for PDF Malware Detection.
Provides feature extraction, VotingClassifier inference, and threat explanation engines.
"""

from .pipeline import PDFMalwarePipeline, get_pipeline
from .explainer import explain_pdf_threats

__all__ = ["PDFMalwarePipeline", "get_pipeline", "explain_pdf_threats"]
