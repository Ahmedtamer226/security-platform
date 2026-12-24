"""Containment rule matching + nginx rendering (stdlib only, shared with the lab proxy).

This one file is the single source of truth for "is this request blocked?":

* the lab proxy container copies it and renders nginx config from ``containment.json``;
* Blue's retest (M07-04) uses the same :func:`blocked` to know what the proxy does.

Rule actions:

* ``block_ip`` / ``isolate_host``: every request from that source IP -> 403
* ``virtual_patch`` with ``mode``:

  - ``payload`` (default): requests under the path whose raw URI carries attack
    payloads (SQLi/XSS/SSRF/traversal, plain or percent-encoded) -> 403
  - ``exact``: the exact exploited path (from a Red PoC) -> 403 for any query

Benign requests to other paths, and benign requests to a payload-patched path, still pass,
so a PoC's control check can prove the application is healthy after the patch.
"""

from __future__ import annotations

import re

#: Same pattern in Python and in nginx (case-insensitive). Matches raw and %-encoded forms.
PAYLOAD_REGEX = (
    r"(<|%3c|'|%27|\"|%22|union(\s|%20|\+)+select|sleep(\(|%28)|javascript(:|%3a)|onerror|onload"
    r"|169\.254\.169\.254|file(:|%3a)//|gopher(:|%3a)|\.\./|%2e%2e)"
)
_PAYLOAD_RE = re.compile(PAYLOAD_REGEX, re.I)
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{0,252}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~/-]{0,200}$")
_IP_RE = re.compile(r"^[0-9a-fA-F:.]{2,45}$")


def split_target(value: str) -> tuple[str, str]:
    host, _, path = value.partition("|")
    if not _HOST_RE.match(host) or not _PATH_RE.match(path):
        raise ValueError(f"bad virtual-patch target {value!r}")
    return host, path


def blocked(rules: list[dict], *, src_ip: str, host: str, request_uri: str) -> str | None:
    """Return the ID of the first rule that blocks this request, or None."""
    path = request_uri.split("?", 1)[0]
    for r in rules:
        action = r.get("action")
        if action in ("block_ip", "isolate_host") and r.get("value") == src_ip:
            return r["rule_id"]
        if action == "virtual_patch":
            r_host, r_path = split_target(r["value"])
            if r_host != host.split(":")[0]:
                continue
            if r.get("mode", "payload") == "exact":
                if path.rstrip("/") == r_path.rstrip("/"):
                    return r["rule_id"]
            elif path.startswith(r_path) and _PAYLOAD_RE.search(request_uri):
                return r["rule_id"]
    return None


def render_nginx(doc: dict) -> str:
    """nginx ``http``-level include for the lab proxy. Values are re-validated here."""
    ips = []
    vp_lines = []
    for r in doc.get("rules", []):
        if r.get("action") in ("block_ip", "isolate_host"):
            if _IP_RE.match(str(r.get("value", ""))):
                ips.append(f"    {r['value']} 1;  # {r['rule_id']} incident {r.get('incident_id', '')[:8]}")
        elif r.get("action") == "virtual_patch":
            host, path = split_target(r["value"])
            esc = re.escape(path).replace("/", r"\/")
            if r.get("mode", "payload") == "exact":
                vp_lines.append(f'    "~^{host}:{esc}/?(\\?.*)?$" 1;  # {r["rule_id"]} exact')
            else:
                vp_lines.append(f'    "~*^{host}:{esc}.*{PAYLOAD_REGEX}" 1;  # {r["rule_id"]} payload')
    return "\n".join([
        f"# generated from containment.json revision {doc.get('revision', 0)} - do not edit",
        "geo $remote_addr $blue_blocked_ip {",
        "    default 0;",
        *ips,
        "}",
        "map \"$host:$request_uri\" $blue_vpatch {",
        "    default 0;",
        *vp_lines,
        "}",
        "",
    ])
