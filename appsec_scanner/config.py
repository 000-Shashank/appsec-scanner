"""Runtime configuration for a scan, populated from CLI flags, the web UI, or env."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

from .engines.auth import AuthConfig


@dataclass
class ScanConfig:
    target: str = ""                       # URL (DAST) or path (SAST)
    mode: str = "both"                     # "dast" | "sast" | "both"

    # --- DAST options ---
    max_pages: int = 40                    # crawl budget
    max_depth: int = 2
    timeout: float = 10.0
    delay: float = 0.0                     # politeness delay between requests
    user_agent: str = "appsec-scanner/0.1 (+https://github.com/000-Shashank/appsec-scanner)"
    same_host_only: bool = True
    test_sqli: bool = True
    test_xss: bool = True
    test_headers: bool = True
    verify_tls: bool = True
    avoid_unsafe_links: bool = True        # never crawl logout/delete links

    # --- authenticated scanning ---
    auth: Optional[AuthConfig] = None
    recheck_session_every: int = 10        # re-verify session every N endpoints

    # --- SAST options ---
    sast_path: str = ""
    exclude_dirs: tuple = (
        ".git", "node_modules", "venv", ".venv", "__pycache__",
        "dist", "build", ".mypy_cache", ".pytest_cache",
    )
    max_file_kb: int = 512

    # --- AI triage ---
    ai_provider: str = "none"              # none|heuristic|claude|gemini|openai|ollama
    ai_model: str = ""
    ai_api_key: str = ""
    ai_base_url: str = ""                  # for ollama / self-hosted
    ai_max_findings: int = 60              # cap LLM calls per scan

    # --- output ---
    out_dir: str = "reports"

    def __post_init__(self) -> None:
        if not self.sast_path and self.mode in ("sast", "both"):
            # If the target looks like a path, use it for SAST.
            if self.target and not self.target.startswith(("http://", "https://")):
                self.sast_path = self.target
        # Pull an API key from the environment if not explicitly provided.
        if self.ai_provider in ("claude", "gemini", "openai") and not self.ai_api_key:
            self.ai_api_key = _env_key(self.ai_provider)

    @property
    def is_url(self) -> bool:
        return self.target.startswith(("http://", "https://"))


def _env_key(provider: str) -> str:
    env = {
        "claude": ["ANTHROPIC_API_KEY", "CLAUDE_API_KEY"],
        "gemini": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "openai": ["OPENAI_API_KEY"],
    }.get(provider, [])
    for name in env:
        val = os.environ.get(name)
        if val:
            return val
    return ""
