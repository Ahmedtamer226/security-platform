"""Restricted JSONPath for PoC ``extract``, ``expected.json_path`` and assertions (R1).

PoC paths only ever name one value, so the evaluator supports exactly that and no
more. No new dependency, no expression language, nothing that can loop or fan out.

Grammar (whole string)::

    path     := "$" segment*
    segment  := "." name | "[" index "]" | "['" key "']"
    name     := [A-Za-z_][A-Za-z0-9_-]*
    index    := 0 | [1-9][0-9]{0,5}           (non-negative, no leading zeros)
    key      := 1-128 characters, none of  '  \\  or a control character

Refused: wildcards, recursive descent (``..``), filters, slices, unions, negative
indexes, scripts, and anything else. At most :data:`MAX_SEGMENTS` segments and the
contract's 512 characters. ``$`` alone names the whole document.

Lookup is total: a name only matches an object key, an index only a list position,
and anything else is :data:`MISSING` (never an exception, never a default value).
"""

from __future__ import annotations

import re
from typing import Any, Final

MAX_PATH_LENGTH: Final = 512  # the shared schema's maxLength for json_path
MAX_SEGMENTS: Final = 32

_SEGMENT_RE = re.compile(
    r"\.(?P<name>[A-Za-z_][A-Za-z0-9_-]*)"
    r"|\[(?P<index>0|[1-9][0-9]{0,5})\]"
    r"|\['(?P<key>[^'\\\x00-\x1f\x7f]{1,128})'\]"
)


class JsonPathError(ValueError):
    """The path is outside the supported subset (raised when the PoC is planned)."""


class _Missing:
    __slots__ = ()

    def __repr__(self) -> str:
        return "MISSING"


#: The value at a path that does not exist (distinct from JSON ``null``).
MISSING: Final = _Missing()

Segment = str | int


def parse_json_path(path: object) -> tuple[Segment, ...]:
    """Parse ``path`` into segments, or raise :class:`JsonPathError`."""
    if not isinstance(path, str) or not path.startswith("$"):
        raise JsonPathError("JSONPath must be a string starting with '$'")
    if len(path) > MAX_PATH_LENGTH:
        raise JsonPathError(f"JSONPath longer than {MAX_PATH_LENGTH} characters")
    segments: list[Segment] = []
    pos = 1
    while pos < len(path):
        match = _SEGMENT_RE.match(path, pos)
        if match is None:
            raise JsonPathError(f"unsupported JSONPath syntax at position {pos}")
        if match["index"] is not None:
            segments.append(int(match["index"]))
        else:
            segments.append(match["name"] or match["key"])
        if len(segments) > MAX_SEGMENTS:
            raise JsonPathError(f"JSONPath has more than {MAX_SEGMENTS} segments")
        pos = match.end()
    return tuple(segments)


def lookup(document: Any, segments: tuple[Segment, ...]) -> Any:
    """The value at ``segments`` in a parsed JSON document, or :data:`MISSING`."""
    node = document
    for segment in segments:
        if isinstance(segment, int):
            if not isinstance(node, list) or segment >= len(node):
                return MISSING
            node = node[segment]
        else:
            if not isinstance(node, dict) or segment not in node:
                return MISSING
            node = node[segment]
    return node


def evaluate(document: Any, path: str) -> Any:
    """``lookup(document, parse_json_path(path))``."""
    return lookup(document, parse_json_path(path))
