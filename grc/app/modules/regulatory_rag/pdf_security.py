"""Validation of uploaded PDFs before any parsing that matters.

Uploaded documents are untrusted. We accept only files that:
- are within the size limit and start with the PDF header (not just a .pdf name);
- open with pypdf (a pure-Python parser: no native code runs on attacker bytes);
- are not encrypted;
- have between 1 and MAX_PAGES pages;
- contain no active content: JavaScript, launch/URI-on-open actions, embedded files,
  rich media or XFA forms. Names are checked after decoding PDF #xx escapes, so
  `/J#61vaScript` is caught too.
The original bytes are stored under a random name and never executed or rendered by GRC.
"""

from __future__ import annotations

import hashlib
import io
import re
from dataclasses import dataclass

from pypdf import PdfReader
from pypdf.errors import PdfReadError

MAX_PAGES = 1500
ACTIVE_CONTENT_NAMES = (
    b"/JavaScript",
    b"/JS",
    b"/Launch",
    b"/EmbeddedFile",
    b"/EmbeddedFiles",
    b"/RichMedia",
    b"/XFA",
    b"/OpenAction",
    b"/AA",
    b"/SubmitForm",
    b"/ImportData",
)
_NAME_RE = re.compile(rb"/[A-Za-z0-9#]+")
_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")


class PdfRejected(ValueError):
    """The upload is refused; the message is safe to show to the uploader."""


@dataclass(frozen=True)
class ValidatedPdf:
    data: bytes
    sha256: str
    page_count: int


def _decoded_names(data: bytes) -> set[bytes]:
    names = set()
    for match in _NAME_RE.finditer(data):
        names.add(_HEX_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), match.group(0)))
    return names


def _catalog_active_keys(reader: PdfReader) -> list[str]:
    """Active-content entries in the document catalog (also catches compressed objects)."""
    found = []
    root = reader.trailer.get("/Root")
    root = root.get_object() if root is not None else {}
    for key in ("/OpenAction", "/AA", "/AcroForm"):
        if key in root:
            if key == "/AcroForm" and "/XFA" not in root[key].get_object():
                continue
            found.append(key)
    names = root.get("/Names")
    if names is not None:
        names = names.get_object()
        for key in ("/JavaScript", "/EmbeddedFiles"):
            if key in names:
                found.append(key)
    for page in reader.pages:
        if "/AA" in page:
            found.append("/AA (page)")
            break
    return found


def validate_pdf(data: bytes, max_bytes: int) -> ValidatedPdf:
    if not data:
        raise PdfRejected("The file is empty")
    if len(data) > max_bytes:
        raise PdfRejected(f"The file is larger than {max_bytes // 1_000_000} MB")
    if not data[:1024].lstrip().startswith(b"%PDF-"):
        raise PdfRejected("The file is not a PDF (missing %PDF header)")

    names = _decoded_names(data)
    active = sorted(n.decode("latin-1") for n in names if n in ACTIVE_CONTENT_NAMES)
    if active:
        raise PdfRejected(f"The PDF contains active content, which is not allowed: {active}")

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            raise PdfRejected("Encrypted or password-protected PDFs are not accepted")
        page_count = len(reader.pages)
        catalog_active = _catalog_active_keys(reader)
    except PdfRejected:
        raise
    except (PdfReadError, ValueError, KeyError, TypeError, OSError) as exc:
        raise PdfRejected("The PDF could not be parsed safely") from exc

    if catalog_active:
        raise PdfRejected(
            f"The PDF contains active content, which is not allowed: {catalog_active}"
        )
    if page_count < 1:
        raise PdfRejected("The PDF has no pages")
    if page_count > MAX_PAGES:
        raise PdfRejected(f"The PDF has more than {MAX_PAGES} pages")
    return ValidatedPdf(data=data, sha256=hashlib.sha256(data).hexdigest(), page_count=page_count)
