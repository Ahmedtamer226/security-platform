"""API-03 submission with an on-disk retry queue (M04-04, ADR-004 step 8). Red-internal.

:func:`submit_finding` posts the export-guarded finding bytes once. A 201 or 409 is a
terminal success. A 4xx (schema invalid, not verified, ...) is a terminal rejection and is
*not* queued: re-sending the same bytes would fail the same way, so it is surfaced. Only an
unavailable GRC (every attempt a timeout, connection error or 5xx) lands the bytes in the
:class:`FindingQueue` for a later :func:`flush_queue`.

The queue stores the finding JSON that the export guard already produced and nothing else.
The service token is an HTTP header, never part of a Finding, so it is never written to the
queue; and neither this module nor :class:`~red_team.grc.client.GrcClient` ever logs it.
"""

from __future__ import annotations

import logging
from pathlib import Path

from red_team.grc.client import GrcClient, GrcRejectedError, GrcUnavailableError, PostOutcome
from red_team.reporting.export_guard import check_before_send

log = logging.getLogger(__name__)

_QUEUE_SUFFIX = ".json"
_REJECTED_DIR = "rejected"


class FindingQueue:
    """A directory of export-guarded finding payloads awaiting a resend.

    One file per finding, named ``<finding_id>.json``, so re-queuing the same finding
    overwrites rather than duplicates. A payload GRC rejected (4xx) is moved to a
    ``rejected/`` subdirectory so a poison payload cannot loop forever.
    """

    def __init__(self, directory: str | Path) -> None:
        self._dir = Path(directory)
        self._dir.mkdir(parents=True, exist_ok=True)

    def enqueue(self, data: bytes) -> Path:
        """Write ``data`` to the queue, keyed by its ``finding_id``. Returns the path."""
        finding = check_before_send(data)  # also guarantees the bytes are a valid Finding
        path = self._dir / f"{finding.finding_id}{_QUEUE_SUFFIX}"
        path.write_bytes(data)
        return path

    def pending(self) -> list[Path]:
        """Queued payloads, oldest-named first (the ``rejected/`` subdir is excluded)."""
        return sorted(p for p in self._dir.glob(f"*{_QUEUE_SUFFIX}") if p.is_file())

    def discard(self, path: Path) -> None:
        path.unlink(missing_ok=True)

    def reject(self, path: Path) -> Path:
        """Move a payload GRC refused into ``rejected/`` so it is not retried forever."""
        dest_dir = self._dir / _REJECTED_DIR
        dest_dir.mkdir(exist_ok=True)
        dest = dest_dir / path.name
        path.replace(dest)
        return dest


def submit_finding(client: GrcClient, queue: FindingQueue, data: bytes) -> PostOutcome | None:
    """Post ``data`` once; on an unavailable GRC, queue it and return ``None``.

    Returns the :class:`PostOutcome` on 201/409. Lets a :class:`GrcRejectedError` (4xx)
    propagate - a rejected payload is a Red bug to fix, not something to resend.
    """
    try:
        return client.post_finding(data)
    except GrcUnavailableError:
        path = queue.enqueue(data)
        log.warning("grc_api03 outcome=queued path=%s", path.name)
        return None


def flush_queue(client: GrcClient, queue: FindingQueue) -> int:
    """Try to resend every queued payload. Returns how many GRC accepted.

    Each payload is re-checked with the export guard before it leaves. On the first
    unavailable response the flush stops (GRC is still down); a 4xx moves that payload to
    ``rejected/`` and the flush continues.
    """
    accepted = 0
    for path in queue.pending():
        data = path.read_bytes()
        check_before_send(data)
        try:
            client.post_finding(data)
        except GrcUnavailableError:
            log.warning("grc_api03 flush stopped: GRC still unavailable")
            break
        except GrcRejectedError:
            queue.reject(path)
            continue
        queue.discard(path)
        accepted += 1
    return accepted


__all__ = ["FindingQueue", "PostOutcome", "flush_queue", "submit_finding"]
