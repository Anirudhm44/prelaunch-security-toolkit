"""Minimal, dependency-free PDF writer for assessment reports (stdlib only).

Produces a valid PDF 1.4 document with Helvetica text, wrapped lines, multiple
pages, clickable URI link annotations, and a correct cross-reference table.
No external binaries or packages.
"""
from __future__ import annotations

import re
from pathlib import Path

PAGE_WIDTH = 612
PAGE_HEIGHT = 792
MARGIN_X = 48
TOP_Y = 744
BOTTOM_Y = 48
LINE_HEIGHT = 14
MAX_CHARS_PER_LINE = 96
AVG_CHAR_WIDTH = 4.6

MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
URL_RE = re.compile(r"https?://[^\s<>\[\]()]+")


def _escape(text: str) -> str:
    # Standard Helvetica / WinAnsi encoding: drop characters outside latin-1.
    safe = "".join(ch if 32 <= ord(ch) <= 126 or 160 <= ord(ch) <= 255 else "?" for ch in text)
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _plain(text: str) -> str:
    """Flatten Markdown links into readable 'label (url)' text for PDF display."""
    return MD_LINK_RE.sub(
        lambda m: m.group(1) if m.group(1) == m.group(2) else f"{m.group(1)} ({m.group(2)})",
        text,
    )


def _wrap(line: str, limit: int = MAX_CHARS_PER_LINE) -> list[str]:
    if not line:
        return [""]
    out: list[str] = []
    while len(line) > limit:
        cut = line.rfind(" ", 0, limit + 1)
        if cut < limit // 2:
            cut = limit
        out.append(line[:cut].rstrip())
        line = line[cut:].lstrip()
    out.append(line)
    return out


def _paginate(text: str) -> list[list[tuple[str, int]]]:
    pages: list[list[tuple[str, int]]] = []
    current: list[tuple[str, int]] = []
    y = TOP_Y
    for raw in _plain(text.replace("\r\n", "\n")).split("\n"):
        for wrapped in _wrap(raw):
            if y < BOTTOM_Y:
                pages.append(current)
                current = []
                y = TOP_Y
            current.append((wrapped, y))
            y -= LINE_HEIGHT
    if current or not pages:
        pages.append(current)
    return pages


def _line_links(line: str, y: int) -> list[tuple[str, float, float, float, float]]:
    """Return (url, x0, y0, x1, y1) rectangles for URLs on a rendered line."""
    links = []
    for m in URL_RE.finditer(line):
        url = m.group(0).rstrip(".,;:")
        start = m.start()
        prefix_width = min(start * AVG_CHAR_WIDTH, PAGE_WIDTH - 2 * MARGIN_X - 20)
        x0 = MARGIN_X + prefix_width
        x1 = min(PAGE_WIDTH - MARGIN_X, x0 + max(len(url) * AVG_CHAR_WIDTH, 20))
        links.append((url, x0, y - 2, x1, y + 10))
    return links


def render_pdf(text: str) -> bytes:
    """Return PDF bytes for the given plain-text or Markdown report."""
    pages = _paginate(text)
    annotations: list[bytes] = []
    page_links: list[list[int]] = []
    for lines in pages:
        refs = []
        for line, y in lines:
            for url, x0, y0, x1, y1 in _line_links(line, y):
                refs.append(4 + 2 * len(pages) + len(annotations))
                annotations.append(
                    f"<< /Type /Annot /Subtype /Link /Rect [{x0:.1f} {y0:.1f} {x1:.1f} {y1:.1f}] "
                    f"/Border [0 0 0] /A << /Type /Action /S /URI /URI ({_escape(url)}) >> >>"
                    .encode("latin-1", errors="replace")
                )
        page_links.append(refs)

    objects: list[bytes] = []

    # 1: Catalog, 2: Pages, 3: Font
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    page_refs = " ".join(f"{4 + 2 * i} 0 R" for i in range(len(pages)))
    objects.append(f"<< /Type /Pages /Kids [{page_refs}] /Count {len(pages)} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")

    for i, lines in enumerate(pages):
        page_obj = 4 + 2 * i
        content_obj = page_obj + 1
        annots = f" /Annots [{' '.join(f'{r} 0 R' for r in page_links[i])}]" if page_links[i] else ""
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj} 0 R{annots} >>".encode("ascii")
        )
        stream = ["BT", "/F1 9 Tf", f"{MARGIN_X} {TOP_Y} Td", "12 TL"]
        for idx, (line, y) in enumerate(lines):
            if idx == 0:
                stream.append(f"({_escape(line)}) Tj")
            else:
                stream.append(f"T* ({_escape(line)}) Tj")
        stream.append("ET")
        payload = ("\n".join(stream) + "\n").encode("latin-1", errors="replace")
        objects.append(
            f"<< /Length {len(payload)} >>\nstream\n".encode("ascii") + payload + b"endstream"
        )

    objects.extend(annotations)

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for idx, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")
    xref_at = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def write_pdf(text: str, path: str | Path) -> Path:
    target = Path(path)
    target.write_bytes(render_pdf(text))
    return target
