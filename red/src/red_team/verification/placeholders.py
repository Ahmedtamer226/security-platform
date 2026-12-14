"""``{{sN.name}}`` extraction and resolution for PoC replay (R1).

A step's ``extract`` maps names to restricted JSONPaths into that step's JSON
response. Later steps (and the control check) use the values through
``{{sN.name}}`` placeholders (STD s.5, s.6.2). The PoC model already checks that
every placeholder names a declared dependency which extracts that name; the replay
plan re-checks it (:mod:`red_team.verification.replay`).

Rules for extracted values:

* scalar only: a string, or an integer or float rendered with ``str``. Booleans,
  ``null``, objects, lists and absent paths are refused (``extraction_failed``);
* at most :data:`MAX_VALUE_LENGTH` characters, and no control characters, so a value
  can never inject a header line or a request line;
* every value goes into the run's :class:`~red_team.reporting.export_guard.SecretStore`
  (in memory only), so the export guard can later refuse any finding that carries it.

Rendering:

* URL: the replay plan refuses placeholders anywhere in a URL, because request URLs
  are logged and an extracted value may be a secret. :func:`render_url` still
  percent-encodes with no safe characters (defence in depth), so a value could never
  change the scheme, host, path structure or query structure;
* headers: a substituted value must be printable ASCII (``unsafe_header_value``
  otherwise), because a header that cannot be encoded fails inside ``httpx`` with an
  error object that holds the whole header;
* body strings: substituted as is (body objects are copied, never mutated).

Errors carry a code, never a value.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any, Final
from urllib.parse import quote

from red_team.models.poc import PLACEHOLDER_RE, PocStep
from red_team.reporting.export_guard import SecretStore
from red_team.verification.jsonpath import MISSING, evaluate

MAX_VALUE_LENGTH: Final = 4096
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_HEADER_SAFE_RE = re.compile(r"[\x20-\x7e]+")

Values = Mapping[tuple[str, str], str]


class PlaceholderError(Exception):
    """Extraction or rendering failed; ``code`` is fixed text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def extract_values(step: PocStep, document: Any, secrets: SecretStore) -> dict[str, str]:
    """The values ``step.extract`` names in ``document`` (its parsed JSON response)."""
    found: dict[str, str] = {}
    for name, path in step.extract.items():
        value = evaluate(document, path)
        if value is MISSING or isinstance(value, bool) or not isinstance(value, str | int | float):
            raise PlaceholderError("extraction_failed")
        text = value if isinstance(value, str) else str(value)
        if not text or len(text) > MAX_VALUE_LENGTH or _CONTROL_RE.search(text):
            raise PlaceholderError("extraction_failed")
        secrets.add(text)
        found[name] = text
    return found


def _plain(value: str) -> str:
    return value


def _url_part(value: str) -> str:
    return quote(value, safe="")


def _header_part(value: str) -> str:
    if not _HEADER_SAFE_RE.fullmatch(value):
        raise PlaceholderError("unsafe_header_value")
    return value


def _substitute(text: str, values: Values, transform: Callable[[str], str]) -> str:
    def replace(match: re.Match[str]) -> str:
        value = values.get((match[1], match[2]))
        if value is None:
            raise PlaceholderError("placeholder_missing")
        return transform(value)

    return PLACEHOLDER_RE.sub(replace, text)


def render_url(url: str, values: Values) -> str:
    return _substitute(url, values, _url_part)


def render_headers(headers: Mapping[str, str], values: Values) -> dict[str, str]:
    """Headers with placeholders resolved; each substituted value must be printable ASCII."""
    return {name: _substitute(value, values, _header_part) for name, value in headers.items()}


def render_body(body: Any, values: Values) -> Any:
    """A copy of ``body`` with placeholders in string values (not keys) resolved."""
    if isinstance(body, str):
        return _substitute(body, values, _plain)
    if isinstance(body, dict):
        return {key: render_body(item, values) for key, item in body.items()}
    if isinstance(body, list):
        return [render_body(item, values) for item in body]
    return body
