"""LLM provider adapters.

Every provider implements `complete(system, user) -> str`. All network calls go
through the stdlib (`urllib`) so the package has zero hard runtime dependencies;
`requests` is used when available. A provider that can't be reached raises, and
the triager falls back to the offline heuristic scorer.
"""
from __future__ import annotations

import json
import os
import urllib.request
from abc import ABC, abstractmethod
from typing import Optional


DEFAULT_MODELS = {
    "claude": "claude-3-5-sonnet-latest",
    "gemini": "gemini-1.5-flash",
    "openai": "gpt-4o-mini",
    "ollama": "llama3.1",
}


class BaseProvider(ABC):
    name = "base"

    def __init__(self, api_key: str = "", model: str = "", base_url: str = "",
                 timeout: float = 40.0):
        self.api_key = api_key
        self.model = model or DEFAULT_MODELS.get(self.name, "")
        self.base_url = base_url
        self.timeout = timeout

    @abstractmethod
    def complete(self, system: str, user: str) -> str:
        ...

    def _post_json(self, url: str, payload: dict, headers: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(url, data=data, method="POST")
        for k, v in headers.items():
            req.add_header(k, v)
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))


class ClaudeProvider(BaseProvider):
    name = "claude"

    def complete(self, system: str, user: str) -> str:
        if not self.api_key:
            raise RuntimeError("ANTHROPIC_API_KEY not set")
        url = (self.base_url or "https://api.anthropic.com").rstrip("/") + "/v1/messages"
        payload = {
            "model": self.model,
            "max_tokens": 1024,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        out = self._post_json(url, payload, headers)
        parts = out.get("content", [])
        return "".join(p.get("text", "") for p in parts if isinstance(p, dict))


class OpenAIProvider(BaseProvider):
    name = "openai"

    def complete(self, system: str, user: str) -> str:
        if not self.api_key:
            raise RuntimeError("OPENAI_API_KEY not set")
        url = (self.base_url or "https://api.openai.com").rstrip("/") + "/v1/chat/completions"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.0,
        }
        headers = {"Authorization": f"Bearer {self.api_key}"}
        out = self._post_json(url, payload, headers)
        return out["choices"][0]["message"]["content"]


class GeminiProvider(BaseProvider):
    name = "gemini"

    def complete(self, system: str, user: str) -> str:
        if not self.api_key:
            raise RuntimeError("GEMINI_API_KEY not set")
        base = (self.base_url or "https://generativelanguage.googleapis.com").rstrip("/")
        url = f"{base}/v1beta/models/{self.model}:generateContent?key={self.api_key}"
        payload = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"temperature": 0.0},
        }
        out = self._post_json(url, payload, {})
        cands = out.get("candidates", [])
        if not cands:
            return ""
        parts = cands[0].get("content", {}).get("parts", [])
        return "".join(p.get("text", "") for p in parts)


class OllamaProvider(BaseProvider):
    name = "ollama"

    def complete(self, system: str, user: str) -> str:
        base = (self.base_url or os.environ.get("OLLAMA_HOST") or "http://localhost:11434").rstrip("/")
        url = base + "/api/chat"
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "options": {"temperature": 0.0},
        }
        out = self._post_json(url, payload, {})
        return out.get("message", {}).get("content", "")


_REGISTRY = {
    "claude": ClaudeProvider,
    "anthropic": ClaudeProvider,
    "openai": OpenAIProvider,
    "gpt": OpenAIProvider,
    "gemini": GeminiProvider,
    "google": GeminiProvider,
    "ollama": OllamaProvider,
}


def build_provider(name: str, api_key: str = "", model: str = "",
                   base_url: str = "") -> Optional[BaseProvider]:
    cls = _REGISTRY.get(name.lower())
    if cls is None:
        return None
    return cls(api_key=api_key, model=model, base_url=base_url)
