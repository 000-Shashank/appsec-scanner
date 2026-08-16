"""Top-level orchestration: run engines, triage with AI, emit reports."""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from .ai.triage import AITriager, get_provider
from .config import ScanConfig
from .engines.dast import DastEngine
from .engines.sast import SastEngine
from .models import ScanResult, utcnow_iso
from .reporting import write_html, write_json, write_pdf, write_sarif


ProgressCb = Optional[Callable[[str], None]]


class Scanner:
    def __init__(self, config: ScanConfig, progress: ProgressCb = None):
        self.config = config
        self.progress = progress or (lambda msg: None)

    def run(self) -> ScanResult:
        cfg = self.config
        result = ScanResult(target=cfg.target, started_at=utcnow_iso())

        # --- SAST ---
        if cfg.mode in ("sast", "both") and (cfg.sast_path or not cfg.is_url):
            self.progress("Running SAST (static analysis)…")
            sast = SastEngine(cfg)
            findings, stats, errors = sast.run()
            for f in findings:
                result.add(f)
            result.stats.update({f"sast_{k}": v for k, v in stats.items()})
            result.errors.extend(errors)
            self.progress(f"SAST found {len(findings)} finding(s).")

        # --- DAST ---
        if cfg.mode in ("dast", "both") and cfg.is_url:
            self.progress("Running DAST (dynamic analysis)…")
            dast = DastEngine(cfg)
            findings, stats, errors = dast.run()
            for f in findings:
                result.add(f)
            result.stats.update({f"dast_{k}": v for k, v in stats.items()})
            result.errors.extend(errors)
            self.progress(f"DAST found {len(findings)} finding(s).")

        result.dedupe()

        # --- AI triage ---
        provider = get_provider(
            cfg.ai_provider, cfg.ai_api_key, cfg.ai_model, cfg.ai_base_url)
        triager = AITriager(provider, cfg.ai_max_findings)
        if cfg.ai_provider not in ("", "none"):
            self.progress(f"AI triage via {triager.label}…")
            triager.triage(result.findings)
            result.errors.extend(triager.errors)
        result.ai_provider = triager.label

        result.sort()
        result.finished_at = utcnow_iso()
        self.progress("Scan complete.")
        return result

    def write_reports(self, result: ScanResult, out_dir: Optional[str] = None,
                      formats: Optional[list] = None) -> dict:
        out = Path(out_dir or self.config.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        writers = {
            "json": (write_json, "report.json"),
            "sarif": (write_sarif, "report.sarif"),
            "html": (write_html, "report.html"),
            "pdf": (write_pdf, "report.pdf"),
        }
        wanted = formats or list(writers)
        paths = {}
        for fmt in wanted:
            if fmt not in writers:
                continue
            fn, name = writers[fmt]
            try:
                paths[fmt] = fn(result, str(out / name))
            except Exception as exc:  # noqa: BLE001
                result.errors.append(f"failed to write {fmt} report: {exc}")
        return paths


def run_scan(config: ScanConfig, progress: ProgressCb = None) -> ScanResult:
    return Scanner(config, progress).run()
