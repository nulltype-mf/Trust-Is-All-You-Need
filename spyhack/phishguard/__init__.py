"""PhishGuard: explainable phishing analysis for raw emails (.eml)."""

from .analyzer import analyze_email, analyze_message

__all__ = ["analyze_email", "analyze_message"]
