"""Dependency-free PDF report writer.

Emits a valid PDF 1.4 document using only the standard library, so `pip install
appsec-scanner` never pulls a rendering stack. Text is laid out with real
Adobe base-14 font metrics (Helvetica / Helvetica-Bold / Courier) so wrapping
is accurate rather than estimated.

If you would rather render the HTML report with a browser engine for
pixel-perfect output, that remains available separately — this writer exists so
a PDF is always obtainable offline and in CI.
"""
from __future__ import annotations

import zlib
from pathlib import Path

from ..models import ScanResult, Severity

# --- Adobe base-14 widths (units/1000), characters 32..126 ----------------
_HELV = (
    "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 "
    "556 556 556 556 556 556 556 556 556 556 278 278 584 584 584 556 1015 "
    "667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 "
    "722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 "
    "556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 556 "
    "333 500 278 556 500 722 500 500 500 334 260 334 584"
)
_HELV_BOLD = (
    "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 "
    "556 556 556 556 556 556 556 556 556 556 333 333 584 584 584 611 975 "
    "722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 "
    "722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 "
    "556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 611 "
    "389 556 333 611 556 778 556 556 500 389 280 389 584"
)


def _widths(spec: str) -> dict:
    return {i + 32: int(w) for i, w in enumerate(spec.split())}


FONT_WIDTHS = {
    "F1": _widths(_HELV),        # Helvetica
    "F2": _widths(_HELV_BOLD),   # Helvetica-Bold
    "F3": {i: 600 for i in range(32, 127)},  # Courier (monospace)
}
_FONT_NAMES = {
    "F1": "Helvetica",
    "F2": "Helvetica-Bold",
    "F3": "Courier",
}


def text_width(s: str, font: str, size: float) -> float:
    table = FONT_WIDTHS.get(font, FONT_WIDTHS["F1"])
    total = 0
    for ch in s:
        total += table.get(ord(ch), 500)
    return total * size / 1000.0


def wrap_text(s: str, font: str, size: float, max_width: float) -> list[str]:
    """Greedy word wrap using real glyph widths; hard-splits overlong tokens."""
    if not s:
        return [""]
    lines: list[str] = []
    for para in str(s).split("\n"):
        words = para.split()
        if not words:
            lines.append("")
            continue
        cur = ""
        for word in words:
            trial = f"{cur} {word}".strip()
            if text_width(trial, font, size) <= max_width:
                cur = trial
                continue
            if cur:
                lines.append(cur)
            # Token itself too wide -> hard split.
            while text_width(word, font, size) > max_width and len(word) > 1:
                cut = len(word)
                while cut > 1 and text_width(word[:cut], font, size) > max_width:
                    cut -= 1
                lines.append(word[:cut])
                word = word[cut:]
            cur = word
        if cur:
            lines.append(cur)
    return lines


def _esc(s: str) -> bytes:
    out = s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")
    return out.encode("cp1252", "replace")


class PdfCanvas:
    """Minimal PDF content-stream builder with A4 pages."""

    def __init__(self, width: float = 595.28, height: float = 841.89):
        self.width = width
        self.height = height
        self._pages: list[list[bytes]] = []
        self._cur: list[bytes] | None = None
        self.new_page()

    def new_page(self) -> None:
        self._cur = []
        self._pages.append(self._cur)

    @property
    def page_count(self) -> int:
        return len(self._pages)

    def text(self, x: float, y: float, s: str, font: str = "F1",
             size: float = 10, color: tuple = (0, 0, 0)) -> None:
        if not s:
            return
        r, g, b = color
        self._cur.append(
            b"BT /" + font.encode() + b" " + f"{size:.2f}".encode() + b" Tf "
            + f"{r:.3f} {g:.3f} {b:.3f} rg ".encode()
            + f"1 0 0 1 {x:.2f} {y:.2f} Tm (".encode() + _esc(s) + b") Tj ET\n"
        )

    def rect(self, x: float, y: float, w: float, h: float,
             color: tuple = (0, 0, 0)) -> None:
        r, g, b = color
        self._cur.append(
            f"q {r:.3f} {g:.3f} {b:.3f} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f Q\n".encode()
        )

    def line(self, x1: float, y1: float, x2: float, thickness: float = 0.7,
             color: tuple = (0.85, 0.87, 0.9)) -> None:
        self.rect(x1, y1, x2 - x1, thickness, color)

    # -- serialisation -----------------------------------------------------
    def save(self, path: str) -> str:
        buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = []

        def add_obj(num: int, body: bytes) -> None:
            offsets.append(len(buf))
            buf.extend(f"{num} 0 obj\n".encode() + body + b"\nendobj\n")

        n_pages = len(self._pages)
        first_page_id = 7
        kids = " ".join(f"{first_page_id + i * 2} 0 R" for i in range(n_pages))

        add_obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
        add_obj(2, f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>".encode())
        for i, key in enumerate(("F1", "F2", "F3")):
            add_obj(3 + i, (
                f"<< /Type /Font /Subtype /Type1 /BaseFont /{_FONT_NAMES[key]} "
                f"/Encoding /WinAnsiEncoding >>"
            ).encode())
        add_obj(6, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Oblique "
                   b"/Encoding /WinAnsiEncoding >>")

        for i, ops in enumerate(self._pages):
            page_id = first_page_id + i * 2
            content_id = page_id + 1
            add_obj(page_id, (
                f"<< /Type /Page /Parent 2 0 R "
                f"/MediaBox [0 0 {self.width:.2f} {self.height:.2f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R /F4 6 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode())
            stream = zlib.compress(b"".join(ops))
            add_obj(content_id, (
                f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n"
            ).encode() + stream + b"\nendstream")

        total = len(offsets) + 1
        xref_pos = len(buf)
        buf.extend(f"xref\n0 {total}\n".encode())
        buf.extend(b"0000000000 65535 f \n")
        for off in offsets:
            buf.extend(f"{off:010d} 00000 n \n".encode())
        buf.extend((
            f"trailer\n<< /Size {total} /Root 1 0 R "
            f"/Info << /Title (Application Security Scan Report) "
            f"/Producer (appsec-scanner) >> >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode())

        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(bytes(buf))
        return str(p)


# --- report layout --------------------------------------------------------
SEV_RGB = {
    "critical": (0.70, 0.07, 0.23),
    "high": (0.82, 0.27, 0.11),
    "medium": (0.72, 0.47, 0.12),
    "low": (0.17, 0.42, 0.69),
    "info": (0.29, 0.33, 0.41),
}
_MUTED = (0.45, 0.48, 0.53)
_FG = (0.10, 0.12, 0.16)
_LINE = (0.87, 0.89, 0.92)

MARGIN = 42.0


class PdfReportBuilder:
    def __init__(self, result: ScanResult):
        self.result = result
        self.c = PdfCanvas()
        self.y = self.c.height - MARGIN
        self.content_w = self.c.width - 2 * MARGIN

    # -- flow helpers ------------------------------------------------------
    def _space(self, need: float) -> None:
        if self.y - need < MARGIN + 24:
            self._footer()
            self.c.new_page()
            self.y = self.c.height - MARGIN

    def _footer(self) -> None:
        self.c.text(MARGIN, MARGIN - 10,
                    f"appsec-scanner  |  page {self.c.page_count}",
                    "F1", 8, _MUTED)

    def para(self, s: str, font: str = "F1", size: float = 9.5,
             color: tuple = _FG, indent: float = 0.0, leading: float = 12.0) -> None:
        for line in wrap_text(s, font, size, self.content_w - indent):
            self._space(leading)
            self.c.text(MARGIN + indent, self.y, line, font, size, color)
            self.y -= leading

    def _usable_height(self) -> float:
        return self.c.height - 2 * MARGIN - 24

    def _estimate_height(self, f, idx: int) -> float:
        """Approximate the rendered height of a finding block, for page breaks."""
        h = 14.0 + 4.0 + 10.0  # title row + trailing gap + rule
        chip_w = text_width(f.severity.value.upper(), "F2", 7.5) + 12
        h += 13.0 * max(0, len(wrap_text(f"{idx}. {f.title}", "F2", 10.5,
                                         self.content_w - chip_w - 8)) - 1)
        h += 12.0  # meta/tag line
        for txt, font, size in (
            (f.description, "F1", 9), (f"Location: {f.location}", "F3", 8),
            (f"Evidence: {f.evidence}", "F3", 8),
            (f"Fix: {f.recommendation}", "F1", 9),
            (f"AI rationale: {f.ai_rationale}", "F1", 8.5),
        ):
            if txt and not txt.endswith(": None") and txt.strip(": "):
                h += 12.0 * len(wrap_text(txt, font, size, self.content_w - 2))
        return h

    def heading(self, s: str, size: float = 12.5) -> None:
        self._space(size + 16)
        self.y -= 6
        self.c.text(MARGIN, self.y, s.upper(), "F2", size, _FG)
        self.y -= 6
        self.c.line(MARGIN, self.y, self.c.width - MARGIN)
        self.y -= 12

    # -- sections ----------------------------------------------------------
    def build(self) -> PdfCanvas:
        self._cover()
        self._summary()
        self._findings()
        self._footer()
        return self.c

    def _cover(self) -> None:
        r = self.result
        self.c.text(MARGIN, self.y, "Application Security Scan Report", "F2", 19, _FG)
        self.y -= 24
        self.c.text(MARGIN, self.y, f"Target: {r.target}", "F1", 10.5, _FG)
        self.y -= 14
        meta = (f"Started {r.started_at}   Finished {r.finished_at}   "
                f"AI triage: {r.ai_provider}")
        self.c.text(MARGIN, self.y, meta, "F1", 8.8, _MUTED)
        self.y -= 10
        self.c.line(MARGIN, self.y, self.c.width - MARGIN)
        self.y -= 18

    def _summary(self) -> None:
        s = self.result.summary()
        self.heading("Summary")

        # Severity tiles across the content width.
        tiles = list(s["by_severity"].items())
        gap = 8.0
        tw = (self.content_w - gap * (len(tiles) - 1)) / len(tiles)
        th = 44.0
        self._space(th + 12)
        top = self.y - th
        for i, (sev, count) in enumerate(tiles):
            x = MARGIN + i * (tw + gap)
            self.c.rect(x, top, tw, th, (0.97, 0.975, 0.98))
            self.c.rect(x, top, tw, 2.5, SEV_RGB[sev])
            num = str(count)
            self.c.text(x + (tw - text_width(num, "F2", 17)) / 2, top + 20,
                        num, "F2", 17, SEV_RGB[sev])
            lbl = sev.upper()
            self.c.text(x + (tw - text_width(lbl, "F1", 7.5)) / 2, top + 8,
                        lbl, "F1", 7.5, _MUTED)
        self.y = top - 16

        self.para(f"Total findings: {s['total']}    "
                  f"AI true-positive: {s['true_positives']}    "
                  f"AI false-positive: {s['false_positives']}", "F1", 9.5, _FG)
        if self.result.stats:
            stats = ", ".join(f"{k}={v}" for k, v in self.result.stats.items())
            self.para(f"Scan stats: {stats}", "F1", 8.5, _MUTED)
        self.y -= 4

    def _findings(self) -> None:
        self.heading("Findings")
        if not self.result.findings:
            self.para("No findings were produced by this scan.", "F1", 9.5, _MUTED)
            return

        for idx, f in enumerate(self.result.findings, 1):
            sev = f.severity.value
            rgb = SEV_RGB[sev]
            # Keep the whole finding on one page when it can fit on a fresh one.
            self._space(min(self._estimate_height(f, idx), self._usable_height()))

            # Severity chip.
            chip_w = text_width(sev.upper(), "F2", 7.5) + 12
            self.c.rect(MARGIN, self.y - 2, chip_w, 12, rgb)
            self.c.text(MARGIN + 6, self.y + 1.5, sev.upper(), "F2", 7.5, (1, 1, 1))

            title = f"{idx}. {f.title}"
            avail = self.content_w - chip_w - 8
            tlines = wrap_text(title, "F2", 10.5, avail)
            self.c.text(MARGIN + chip_w + 8, self.y + 1, tlines[0], "F2", 10.5, _FG)
            self.y -= 14
            for extra in tlines[1:]:
                self._space(13)
                self.c.text(MARGIN + chip_w + 8, self.y, extra, "F2", 10.5, _FG)
                self.y -= 13

            tag = f"{f.source.upper()}  ·  {f.category}"
            if f.cwe:
                tag += f"  ·  {f.cwe}"
            tag += f"  ·  confidence {f.confidence:.2f}"
            if f.ai_verdict:
                tag += f"  ·  AI: {f.ai_verdict.replace('_', ' ')}"
            self.para(tag, "F1", 8, _MUTED, indent=2)

            if f.description:
                self.para(f.description, "F1", 9, _FG, indent=2)
            if f.location:
                self.para(f"Location: {f.location}", "F3", 8, (0.2, 0.3, 0.5), indent=2)
            if f.evidence:
                self.para(f"Evidence: {f.evidence}", "F3", 8, _MUTED, indent=2)
            if f.recommendation:
                self.para(f"Fix: {f.recommendation}", "F1", 9, (0.10, 0.40, 0.25),
                          indent=2)
            if f.ai_rationale:
                self.para(f"AI rationale: {f.ai_rationale}", "F1", 8.5, _MUTED,
                          indent=2)

            self.y -= 4
            self._space(8)
            self.c.line(MARGIN, self.y, self.c.width - MARGIN, 0.5, _LINE)
            self.y -= 10


def write_pdf(result: ScanResult, path: str) -> str:
    """Render a ScanResult to a PDF file. Returns the written path."""
    return PdfReportBuilder(result).build().save(path)
