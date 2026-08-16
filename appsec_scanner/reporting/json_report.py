"""JSON report writer."""
from __future__ import annotations

import json
from pathlib import Path

from ..models import ScanResult


def write_json(result: ScanResult, path: str) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    return str(p)
