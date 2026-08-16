"""AI-Based Application Security Scanner.

A hybrid SAST + DAST scanner with pluggable LLM triage (Claude, Gemini,
OpenAI, Ollama) and an offline heuristic fallback.
"""

__version__ = "0.1.0"

from .models import Finding, Severity, ScanResult  # noqa: E402,F401

__all__ = ["Finding", "Severity", "ScanResult", "__version__"]
