"""Text extraction, clause detection and chunking for regulatory PDFs.

Pipeline (SRS M08-02): validated PDF -> page texts (with real page numbers) -> clause
segments (clause/article id carried across page breaks) -> chunks small enough to embed,
each keeping framework, clause id, article number and page range.

Uses pypdf ("PyMuPDF or an equivalent suitable library"): pure Python, so no native
parser runs on uploaded bytes. Scanned PDFs without a text layer produce no text and are
reported as such; OCR is out of scope.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass

from pypdf import PdfReader

MAX_CHUNK_CHARS = 1200
CHUNK_OVERLAP_CHARS = 150

# One detector per clause style (catalog.Framework.clause_style). Each matches a heading
# at the start of a line and captures the clause id.
CLAUSE_PATTERNS: dict[str, re.Pattern[str]] = {
    # "Article 33", "Article (33)", "Art. 33"
    "article": re.compile(r"^\s*(?:Article|Art\.)\s*\(?(\d{1,3})\)?\b", re.IGNORECASE),
    # "AC-2", "AC-2(1)", "SI-4 SYSTEM MONITORING"
    # (?!\w) instead of \b: \b cannot match after the ")" of an enhancement.
    "nist_control": re.compile(r"^\s*([A-Z]{2}-\d{1,2}(?:\(\d{1,2}\))?)(?!\w)"),
    # "2.3", "3.1.4", "Appendix G", "TASK 2-1"
    "section": re.compile(r"^\s*(Appendix\s+[A-Z]|TASK\s+\d-\d|\d{1,2}(?:\.\d{1,2}){1,3})\b"),
    # "A.5.15", "5.1", "9.2.1"
    "iso": re.compile(r"^\s*(A\.\d{1,2}(?:\.\d{1,2})?|\d{1,2}(?:\.\d{1,2}){1,2})\s+[A-Z]"),
    # "8.3.1", "Requirement 8"
    "pci": re.compile(r"^\s*(Requirement\s+\d{1,2}|\d{1,2}(?:\.\d{1,2}){1,3})\b"),
    "generic": re.compile(
        r"^\s*(Article\s*\(?\d{1,3}\)?|Section\s+\d+(?:\.\d+)*|\d{1,2}(?:\.\d{1,2}){1,3})\b",
        re.IGNORECASE,
    ),
}
_TOC_LINE = re.compile(r"(?:\.\s?){4,}\s*\d+\s*$")
_ARTICLE_NUMBER = re.compile(r"(?:Article|Art\.)\s*\(?(\d{1,3})\)?", re.IGNORECASE)


@dataclass(frozen=True)
class PageText:
    page_number: int  # 1-based, as printed by PDF viewers
    text: str


@dataclass
class Segment:
    clause_id: str | None
    article_number: str | None
    page_start: int
    page_end: int
    text: str


@dataclass(frozen=True)
class Chunk:
    ordinal: int
    clause_id: str | None
    article_number: str | None
    page_start: int
    page_end: int
    text: str


def extract_pages(data: bytes) -> list[PageText]:
    reader = PdfReader(io.BytesIO(data), strict=False)
    pages = []
    for index, page in enumerate(reader.pages, start=1):
        text = page.extract_text() or ""
        pages.append(PageText(page_number=index, text=_normalise(text)))
    return pages


def _normalise(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


def segment_clauses(pages: list[PageText], clause_style: str) -> list[Segment]:
    pattern = CLAUSE_PATTERNS.get(clause_style, CLAUSE_PATTERNS["generic"])
    segments: list[Segment] = []
    current = Segment(None, None, pages[0].page_number if pages else 1, 1, "")
    for page in pages:
        for line in page.text.split("\n"):
            match = pattern.match(line)
            if match and not _TOC_LINE.search(line):  # a contents entry is not the clause
                if current.text.strip():
                    segments.append(current)
                clause_id = re.sub(r"\s+", " ", match.group(1)).strip()
                article = _ARTICLE_NUMBER.match(line.strip())
                if article:  # "Article (3)", "Art. 3" and "3" all become "Article 3"
                    clause_id = f"Article {article.group(1)}"
                current = Segment(
                    clause_id=clause_id,
                    article_number=article.group(1) if article else None,
                    page_start=page.page_number,
                    page_end=page.page_number,
                    text="",
                )
            current.text += line + "\n"
            current.page_end = page.page_number
    if current.text.strip():
        segments.append(current)
    return segments


def chunk_segments(segments: list[Segment]) -> list[Chunk]:
    chunks: list[Chunk] = []
    for segment in segments:
        text = segment.text.strip()
        start = 0
        while start < len(text):
            end = min(len(text), start + MAX_CHUNK_CHARS)
            if end < len(text):  # prefer to cut at a sentence or line boundary
                cut = max(text.rfind(". ", start, end), text.rfind("\n", start, end))
                if cut > start + MAX_CHUNK_CHARS // 2:
                    end = cut + 1
            piece = text[start:end].strip()
            if piece:
                chunks.append(
                    Chunk(
                        ordinal=len(chunks),
                        clause_id=segment.clause_id,
                        article_number=segment.article_number,
                        page_start=segment.page_start,
                        page_end=segment.page_end,
                        text=piece,
                    )
                )
            if end >= len(text):
                break
            start = max(end - CHUNK_OVERLAP_CHARS, start + 1)
    return chunks
