"""PDF report writer tests — structural validity and text layout."""
from __future__ import annotations

from pathlib import Path

from appsec_scanner.models import Finding, ScanResult, Severity
from appsec_scanner.reporting.pdf_report import (
    PdfCanvas, text_width, wrap_text, write_pdf,
)


def _result(n: int = 3) -> ScanResult:
    r = ScanResult(target="http://demo.test", started_at="2026-01-01T00:00:00Z",
                   finished_at="2026-01-01T00:01:00Z", ai_provider="heuristic")
    for i in range(n):
        r.add(Finding(
            title=f"Finding {i}", category="sqli", severity=Severity.HIGH,
            source="dast", description="Long description. " * 20,
            location=f"GET http://demo.test/p{i}?a=1 [param=a]",
            evidence="payload='", recommendation="Use parameterised queries.",
            confidence=0.8, ai_verdict="true_positive",
        ))
    return r


# --- font metrics ---------------------------------------------------------
def test_text_width_scales_with_size():
    assert text_width("hello", "F1", 20) == 2 * text_width("hello", "F1", 10)


def test_bold_is_wider_than_regular():
    assert text_width("mmmm", "F2", 10) > text_width("mmmm", "F1", 10)


def test_courier_is_monospaced():
    assert text_width("iiii", "F3", 10) == text_width("mmmm", "F3", 10)


# --- wrapping -------------------------------------------------------------
def test_wrap_respects_max_width():
    lines = wrap_text("word " * 60, "F1", 10, 200)
    assert len(lines) > 1
    assert all(text_width(l, "F1", 10) <= 200 for l in lines)


def test_wrap_hard_splits_overlong_token():
    lines = wrap_text("a" * 400, "F1", 10, 100)
    assert len(lines) > 1
    assert all(text_width(l, "F1", 10) <= 100 for l in lines)


def test_wrap_empty_string():
    assert wrap_text("", "F1", 10, 100) == [""]


def test_wrap_preserves_newlines():
    assert len(wrap_text("a\nb\nc", "F1", 10, 500)) == 3


# --- document structure ---------------------------------------------------
def test_pdf_has_valid_header_and_trailer(tmp_path):
    path = write_pdf(_result(), str(tmp_path / "r.pdf"))
    data = Path(path).read_bytes()
    assert data.startswith(b"%PDF-1.4")
    assert data.rstrip().endswith(b"%%EOF")
    assert b"/Type /Catalog" in data
    assert b"startxref" in data


def test_xref_offsets_point_at_objects(tmp_path):
    """Every xref entry must land exactly on its 'N 0 obj' declaration."""
    path = write_pdf(_result(4), str(tmp_path / "r.pdf"))
    data = Path(path).read_bytes()
    tail = data[data.rindex(b"startxref"):]
    xref_pos = int(tail.split(b"\n")[1].strip())
    xref = data[xref_pos:]
    lines = xref.split(b"\n")
    count = int(lines[1].split()[1])
    for i in range(1, count):                      # skip the free entry
        offset = int(lines[2 + i].split()[0])
        assert data[offset:offset + 16].startswith(f"{i} 0 obj".encode())


def test_paginates_long_reports(tmp_path):
    path = write_pdf(_result(40), str(tmp_path / "r.pdf"))
    data = Path(path).read_bytes()
    assert data.count(b"/Type /Page\n") >= 3 or data.count(b"/Type /Page ") >= 3


def test_empty_result_still_produces_pdf(tmp_path):
    r = ScanResult(target="http://x", ai_provider="none")
    path = write_pdf(r, str(tmp_path / "empty.pdf"))
    assert Path(path).stat().st_size > 400


def test_special_characters_are_escaped(tmp_path):
    r = ScanResult(target="http://x")
    r.add(Finding(title=r"Paren ( ) and backslash \ test", category="xss",
                  severity=Severity.LOW, source="dast", location="x"))
    path = write_pdf(r, str(tmp_path / "esc.pdf"))
    # Must not raise, and must remain a well-formed document.
    assert Path(path).read_bytes().rstrip().endswith(b"%%EOF")


def test_canvas_new_page_increments_count():
    c = PdfCanvas()
    assert c.page_count == 1
    c.new_page()
    assert c.page_count == 2
