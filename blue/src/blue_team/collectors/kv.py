"""Shared ``key=value`` tokenizer for FortiGate and auditd lines.

Handles quoted values with spaces (``devname="fw edge"``) and bare values.
"""

from __future__ import annotations

import re

_KV_RE = re.compile(r'(\w[\w.\-]*)=("([^"]*)"|\'([^\']*)\'|(\S+))')


def parse_kv(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _KV_RE.finditer(line):
        key = m.group(1)
        if m.group(3) is not None:
            val = m.group(3)
        elif m.group(4) is not None:
            val = m.group(4)
        else:
            val = m.group(5)
        out.setdefault(key, val)
    return out


def to_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None
