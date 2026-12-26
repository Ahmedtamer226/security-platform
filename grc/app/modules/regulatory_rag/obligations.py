"""M08-02: structured obligations from clause text. Pure, rule-based, no model.

A sentence carrying a duty word becomes {type, actor, duty, sentence, clause, pages}.
It is an automatic reading of the text: a person must check it before relying on it.
"""

from __future__ import annotations

import re

_MODAL = re.compile(
    r"\b(?P<modal>shall not|must not|may not|is prohibited from|are prohibited from"
    r"|shall|must|is required to|are required to|should)\b",
    re.IGNORECASE,
)
_PROHIBITIONS = ("shall not", "must not", "may not", "is prohibited from", "are prohibited from")
_SENTENCE = re.compile(r"(?<=[.;])\s+(?=[A-Z(\[\d])")
_LEAD = re.compile(r"^(?:\(?[\da-z]{1,3}[.)]\s*|Article\s*\(?\d+\)?\s*)+", re.IGNORECASE)
_PRONOUNS = {"it", "they", "this", "which", "that", "he", "she", "there"}


def join_chunks(texts: list[str], max_overlap: int = 400) -> str:
    """Rebuild a clause from its overlapping chunks."""
    joined = ""
    for text in texts:
        overlap = next(
            (n for n in range(min(max_overlap, len(joined), len(text)), 19, -1)
             if joined.endswith(text[:n])),
            0,
        )
        joined += text[overlap:] if overlap else ("\n" if joined else "") + text
    return joined


def _actor(before: str) -> str | None:
    subject = _LEAD.sub("", before.split(",")[-1].strip()).strip(" :-")
    words = subject.split()
    if not words or len(words) > 8 or words[-1].lower() in _PRONOUNS:
        return None
    return subject


def extract(text: str) -> list[dict]:
    found = []
    for sentence in _SENTENCE.split(" ".join(text.split())):
        match = _MODAL.search(sentence)
        if not match:
            continue
        modal = match["modal"].lower()
        duty = sentence[match.end() :].strip(" :")
        if len(duty) < 8:
            continue
        found.append(
            {
                "type": "prohibition"
                if modal in _PROHIBITIONS
                else "recommendation"
                if modal == "should"
                else "obligation",
                "modal": modal,
                "actor": _actor(sentence[: match.start()]),
                "duty": duty[:600],
                "sentence": sentence[:800],
            }
        )
    return found
