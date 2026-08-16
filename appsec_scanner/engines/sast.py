"""Static Application Security Testing engine.

Walks a source tree and applies regex rule sets (secrets + dangerous patterns),
with light context heuristics (Shannon entropy, placeholder detection, comment
stripping) to keep the signal-to-noise ratio reasonable.
"""
from __future__ import annotations

import math
import os
import re
from pathlib import Path

from ..config import ScanConfig
from ..models import Finding
from .rules import ALL_RULES, PLACEHOLDER_HINTS, Rule


LANG_BY_EXT = {
    ".py": "py", ".js": "js", ".jsx": "jsx", ".ts": "ts", ".tsx": "tsx",
    ".mjs": "js", ".cjs": "js", ".java": "java", ".go": "go", ".rb": "rb",
    ".php": "php", ".c": "c", ".cpp": "cpp", ".cs": "cs", ".sh": "sh",
    ".yml": "yaml", ".yaml": "yaml", ".env": "env", ".json": "json",
    ".txt": "txt", ".html": "html", ".astro": "astro", ".vue": "vue",
}
TEXT_EXTS = set(LANG_BY_EXT) | {".cfg", ".ini", ".toml", ".md", ".conf"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class SastEngine:
    def __init__(self, config: ScanConfig):
        self.config = config
        self.findings: list[Finding] = []
        self.errors: list[str] = []
        self.stats: dict = {}

    def run(self) -> tuple[list[Finding], dict, list[str]]:
        root = Path(self.config.sast_path or self.config.target).expanduser()
        if not root.exists():
            self.errors.append(f"SAST path not found: {root}")
            return self.findings, self.stats, self.errors

        files = list(self._iter_files(root))
        self.stats["files_scanned"] = 0
        self.stats["files_total"] = len(files)
        scanned = 0
        for path in files:
            try:
                self._scan_file(path, root)
                scanned += 1
            except Exception as exc:  # noqa: BLE001
                self.errors.append(f"error scanning {path}: {exc}")
        self.stats["files_scanned"] = scanned
        return self.findings, self.stats, self.errors

    def _iter_files(self, root: Path):
        if root.is_file():
            yield root
            return
        excl = set(self.config.exclude_dirs)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in excl and not d.startswith(".git")]
            for name in filenames:
                p = Path(dirpath) / name
                ext = p.suffix.lower()
                if ext not in TEXT_EXTS and name not in (".env",):
                    continue
                try:
                    if p.stat().st_size > self.config.max_file_kb * 1024:
                        continue
                except OSError:
                    continue
                yield p

    def _scan_file(self, path: Path, root: Path) -> None:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            self.errors.append(f"unreadable {path}: {exc}")
            return
        lang = LANG_BY_EXT.get(path.suffix.lower(), "")
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        lines = text.splitlines()

        for rule in ALL_RULES:
            if rule.languages and lang and lang not in rule.languages:
                continue
            for m in rule.pattern.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                line_txt = lines[line_no - 1].strip() if line_no <= len(lines) else ""
                if self._is_noise(rule, m.group(0), line_txt):
                    continue
                conf = self._adjust_conf(rule, m.group(0), line_txt)
                self.findings.append(Finding(
                    title=rule.title,
                    category=rule.category,
                    severity=rule.severity,
                    source="sast",
                    description=rule.description,
                    location=f"{rel}:{line_no}",
                    evidence=self._redact(line_txt or m.group(0)),
                    recommendation=rule.recommendation,
                    confidence=conf,
                    metadata={"rule_id": rule.id, "language": lang},
                ))

    # -- heuristics --------------------------------------------------------
    @staticmethod
    def _is_noise(rule: Rule, match: str, line: str) -> bool:
        # Skip commented-out lines for low-value rules.
        stripped = line.lstrip()
        if rule.category != "secret" and stripped.startswith(("#", "//", "*", "/*")):
            if rule.id != "gen.todo_sec":
                return True
        if rule.id == "secret.generic_assign":
            # Reject obvious placeholders and env lookups.
            if PLACEHOLDER_HINTS.search(line):
                return True
            # Require some entropy in the quoted value.
            quoted = re.search(r"['\"]([^'\"]{8,})['\"]", line)
            if quoted and shannon_entropy(quoted.group(1)) < 3.0:
                return True
        return False

    @staticmethod
    def _adjust_conf(rule: Rule, match: str, line: str) -> float:
        conf = rule.confidence
        if rule.category == "secret":
            token = match
            q = re.search(r"['\"]([^'\"]{6,})['\"]", match) or re.search(r"['\"]([^'\"]{6,})['\"]", line)
            if q:
                token = q.group(1)
            ent = shannon_entropy(token)
            if ent > 4.0:
                conf = min(0.97, conf + 0.15)
            elif ent < 2.5:
                conf = max(0.2, conf - 0.2)
        return round(conf, 2)

    @staticmethod
    def _redact(text: str) -> str:
        # Mask the middle of long tokens so reports don't leak the secret.
        def mask(m: re.Match) -> str:
            s = m.group(0)
            if len(s) <= 8:
                return s
            return s[:4] + "…" + s[-4:]
        text = re.sub(r"[A-Za-z0-9/+=_\-]{20,}", mask, text)
        return text[:240]
