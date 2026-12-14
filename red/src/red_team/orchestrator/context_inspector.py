"""M03-02 reflection and parser-context inspector (SRS M03-02, P1).

"Analyze server responses to identify exact sink context (HTML tag vs. JS string vs.
SQL clause vs. URL parser) and dynamically mutate payloads to bypass basic filters."

Pure, offline analysis of a response body the engine already holds. Nothing here makes
a request; it is fed captured text and a *marker* (a unique alphanumeric canary the
engine injected) and reports, deterministically:

* :func:`inspect_reflections` - every place the marker came back, each classified by its
  :class:`SinkContext` (HTML text, a quoted/unquoted attribute, a ``<script>`` string,
  raw script, a comment, RCDATA, CSS), with the enclosing tag and attribute and whether
  that attribute is URL-bearing;
* :func:`observe_filtering` - given a probe built by :func:`build_probe`, which special
  characters survived the round trip literally, which came back HTML-encoded, which were
  stripped, and which were otherwise altered. This is how "basic filters" are detected;
* :func:`detect_sql_errors` - database error signatures in the body, i.e. the reflection
  landed in a SQL clause (error-based context), with the DBMS each signature names;
* :func:`recommend_breakout` - for a reflection, the *structural* escape a payload would
  need (the characters that must survive to leave the current context), and, when the
  filtering observation is supplied, whether that escape is still feasible and which
  required characters are missing. It returns the shape of the break-out, not a weaponised
  payload: the engines in M02 compose the concrete payload from it.

The HTML/JS scanner is a compact, documented approximation, not a full HTML5 tokenizer:
it handles the sink contexts the capstone targets on ordinary responses. The marker must
be alphanumeric so it never perturbs the surrounding structure.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

MARKER_RE: Final = re.compile(r"[A-Za-z0-9]{4,64}")
#: tags whose content is not parsed as HTML
_RAWTEXT_TAGS: Final = frozenset({"script", "style", "title", "textarea"})
#: attributes whose value a browser treats as a URL
_URL_ATTRS: Final = frozenset(
    {
        "href",
        "src",
        "action",
        "formaction",
        "data",
        "poster",
        "cite",
        "background",
        "longdesc",
        "usemap",
        "xlink:href",
        "srcset",
    }
)
DEFAULT_SPECIALS: Final = ("<", ">", '"', "'", "`", "/", "=", ";", "(", ")", "{", "}", ":", " ")
EXCERPT_RADIUS: Final = 24


class SinkContext(StrEnum):
    HTML_TEXT = "html_text"  # between tags
    ATTR_DOUBLE = "attr_double"  # inside attr="..."
    ATTR_SINGLE = "attr_single"  # inside attr='...'
    ATTR_UNQUOTED = "attr_unquoted"  # inside attr=...
    TAG_NAME = "tag_name"  # attribute-name position inside <...>
    HTML_COMMENT = "html_comment"  # inside <!-- ... -->
    SCRIPT_TEXT = "script_text"  # raw JS, already executable
    SCRIPT_STRING_DOUBLE = "script_string_double"
    SCRIPT_STRING_SINGLE = "script_string_single"
    SCRIPT_TEMPLATE = "script_template"  # inside a `...` template literal
    STYLE_TEXT = "style_text"  # inside <style>
    RCDATA = "rcdata"  # inside <title>/<textarea>


class FilterOutcome(StrEnum):
    SURVIVED = "survived"  # came back literally
    ENCODED = "encoded"  # came back HTML-entity encoded
    STRIPPED = "stripped"  # removed entirely
    ALTERED = "altered"  # changed some other way
    UNKNOWN = "unknown"  # not enough markers to tell


#: Known HTML-entity encodings of each special, lower-cased for comparison.
_ENTITIES: Final[dict[str, frozenset[str]]] = {
    "<": frozenset({"&lt;", "&#60;", "&#x3c;"}),
    ">": frozenset({"&gt;", "&#62;", "&#x3e;"}),
    '"': frozenset({"&quot;", "&#34;", "&#x22;"}),
    "'": frozenset({"&#39;", "&#x27;", "&apos;"}),
    "`": frozenset({"&#96;", "&#x60;"}),
    "/": frozenset({"&#47;", "&#x2f;", "&sol;"}),
    "=": frozenset({"&#61;", "&#x3d;", "&equals;"}),
    "(": frozenset({"&#40;", "&#x28;"}),
    ")": frozenset({"&#41;", "&#x29;"}),
    ";": frozenset({"&#59;", "&#x3b;"}),
}


@dataclass(frozen=True, slots=True)
class Reflection:
    """One place the marker was reflected, and the sink context around it."""

    context: SinkContext
    start: int
    tag: str  # enclosing tag, lower-case, or "" in top-level text
    attribute: str  # enclosing attribute name, lower-case, or ""
    url_attribute: bool  # the attribute's value is treated as a URL
    excerpt: str  # a short window of the body around the marker


@dataclass(frozen=True, slots=True)
class SqlErrorSignal:
    dbms: str
    snippet: str


@dataclass(frozen=True, slots=True)
class BreakoutPlan:
    """What it would take to leave ``context`` and reach executable ground."""

    context: SinkContext
    strategy: str  # short structural label, e.g. "close_double_quoted_attribute"
    required_chars: frozenset[str]  # characters that must survive for this strategy
    feasible: bool | None  # None when no filtering observation was supplied
    missing_chars: frozenset[str] = field(default_factory=frozenset)
    note: str = ""


# ---- reflection classification --------------------------------------------------------


def inspect_reflections(body: str, marker: str) -> tuple[Reflection, ...]:
    """Classify every occurrence of ``marker`` in ``body``."""
    _require_marker(marker)
    if not isinstance(body, str):
        raise TypeError("body must be str")
    out: list[Reflection] = []
    for m in re.finditer(re.escape(marker), body):
        context, tag, attr = _context_at(body, m.start())
        url_attr = bool(attr) and attr in _URL_ATTRS and context in _ATTR_CONTEXTS
        lo, hi = max(0, m.start() - EXCERPT_RADIUS), m.end() + EXCERPT_RADIUS
        out.append(Reflection(context, m.start(), tag, attr, url_attr, body[lo:hi]))
    return tuple(out)


_ATTR_CONTEXTS: Final = frozenset(
    {SinkContext.ATTR_DOUBLE, SinkContext.ATTR_SINGLE, SinkContext.ATTR_UNQUOTED}
)


def _require_marker(marker: str) -> None:
    if not isinstance(marker, str) or MARKER_RE.fullmatch(marker) is None:
        raise ValueError("marker must be 4-64 alphanumeric characters")


def _context_at(body: str, target: int) -> tuple[SinkContext, str, str]:  # noqa: C901, PLR0912, PLR0915
    """Replay a small HTML/JS scanner up to ``target`` and report the context there."""
    state = "text"
    cur_tag = ""  # tag name currently being read or whose attrs we are in
    attr = ""  # attribute name currently being read
    raw_tag = ""  # the rawtext tag we are inside (script/style/title/textarea)
    i, n = 0, len(body)
    while i < target:
        c = body[i]
        if state == "text":
            if body.startswith("<!--", i):
                state, i = "comment", i + 4
            elif c == "<" and i + 1 < n and body[i + 1].isalpha():
                state, cur_tag, i = "tag_name", "", i + 1
            elif c == "<" and body.startswith("</", i) and i + 2 < n and body[i + 2].isalpha():
                state, cur_tag, i = "close_tag", "", i + 2
            else:
                i += 1
        elif state == "comment":
            if body.startswith("-->", i):
                state, i = "text", i + 3
            else:
                i += 1
        elif state in ("tag_name", "close_tag"):
            if c.isspace() or c == "/":
                state = "before_attr" if state == "tag_name" else "ignore_tag"
                i += 1
            elif c == ">":
                state, raw_tag = _enter_body(cur_tag) if state == "tag_name" else ("text", "")
                i += 1
            else:
                cur_tag += c.lower()
                i += 1
        elif state == "ignore_tag":  # inside a closing tag, skip to '>'
            state, i = ("text", i + 1) if c == ">" else ("ignore_tag", i + 1)
        elif state == "before_attr":
            if c == ">":
                state, raw_tag = _enter_body(cur_tag)
                i += 1
            elif c.isspace() or c == "/":
                i += 1
            else:
                state, attr = "attr_name", c.lower()
                i += 1
        elif state == "attr_name":
            if c == "=":
                state, i = "before_value", i + 1
            elif c == ">":
                state, raw_tag = _enter_body(cur_tag)
                i += 1
            elif c.isspace():
                state, i = "after_attr_name", i + 1
            else:
                attr, i = attr + c.lower(), i + 1
        elif state == "after_attr_name":
            if c == "=":
                state, i = "before_value", i + 1
            elif c == ">":
                state, raw_tag = _enter_body(cur_tag)
                i += 1
            elif c.isspace():
                i += 1
            else:
                state, attr = "attr_name", c.lower()
                i += 1
        elif state == "before_value":
            if c == '"':
                state, i = "value_dq", i + 1
            elif c == "'":
                state, i = "value_sq", i + 1
            elif c == ">":
                state, raw_tag = _enter_body(cur_tag)
                i += 1
            elif c.isspace():
                i += 1
            else:
                state = "value_unq"  # c is the first value char; re-read it
        elif state == "value_dq":
            state, i = ("before_attr", i + 1) if c == '"' else ("value_dq", i + 1)
            if state == "before_attr":
                attr = ""
        elif state == "value_sq":
            state, i = ("before_attr", i + 1) if c == "'" else ("value_sq", i + 1)
            if state == "before_attr":
                attr = ""
        elif state == "value_unq":
            if c == ">":
                state, raw_tag = _enter_body(cur_tag)
                attr, i = "", i + 1
            elif c.isspace():
                state, attr, i = "before_attr", "", i + 1
            else:
                i += 1
        elif state == "rawtext":
            i, state = _scan_rawtext(body, i, raw_tag)
            if state == "closing":  # hit </raw_tag
                state, raw_tag = "ignore_tag", ""
        elif state in ("js_dq", "js_sq", "js_tpl"):
            i, state = _scan_js_string(body, i, state)
        else:  # pragma: no cover - defensive
            i += 1
    return _context_of(state, raw_tag), (raw_tag or cur_tag), attr


def _enter_body(tag: str) -> tuple[str, str]:
    t = tag.lower()
    return ("rawtext", t) if t in _RAWTEXT_TAGS else ("text", "")


def _scan_rawtext(body: str, i: int, raw_tag: str) -> tuple[int, str]:
    """One step inside a rawtext element; returns (new_index, new_state)."""
    if body[i : i + 2 + len(raw_tag)].lower() == "</" + raw_tag:
        return i + 2, "closing"
    if raw_tag == "script":
        if body[i] == '"':
            return i + 1, "js_dq"
        if body[i] == "'":
            return i + 1, "js_sq"
        if body[i] == "`":
            return i + 1, "js_tpl"
    return i + 1, "rawtext"


def _scan_js_string(body: str, i: int, state: str) -> tuple[int, str]:
    closer = {"js_dq": '"', "js_sq": "'", "js_tpl": "`"}[state]
    c = body[i]
    if c == "\\":  # escape: skip the next char
        return i + 2, state
    if c == closer:
        return i + 1, "rawtext"
    return i + 1, state


def _context_of(state: str, raw_tag: str) -> SinkContext:
    if state == "comment":
        return SinkContext.HTML_COMMENT
    if state in (
        "tag_name",
        "close_tag",
        "ignore_tag",
        "before_attr",
        "attr_name",
        "after_attr_name",
    ):
        return SinkContext.TAG_NAME
    if state == "before_value":
        return SinkContext.ATTR_UNQUOTED
    simple = {
        "value_dq": SinkContext.ATTR_DOUBLE,
        "value_sq": SinkContext.ATTR_SINGLE,
        "value_unq": SinkContext.ATTR_UNQUOTED,
        "js_dq": SinkContext.SCRIPT_STRING_DOUBLE,
        "js_sq": SinkContext.SCRIPT_STRING_SINGLE,
        "js_tpl": SinkContext.SCRIPT_TEMPLATE,
    }
    if state in simple:
        return simple[state]
    if state == "rawtext":
        return {
            "script": SinkContext.SCRIPT_TEXT,
            "style": SinkContext.STYLE_TEXT,
        }.get(raw_tag, SinkContext.RCDATA)
    return SinkContext.HTML_TEXT


# ---- basic-filter observation ---------------------------------------------------------


def build_probe(marker: str, specials: tuple[str, ...] = DEFAULT_SPECIALS) -> str:
    """A probe the engine sends: the marker fences each special so each can be read back.

    ``marker + s1 + marker + s2 + ... + marker``. After reflection, the text between
    consecutive marker occurrences is what the server did to that one special character.
    """
    _require_marker(marker)
    if not specials or any(len(s) != 1 for s in specials) or len(set(specials)) != len(specials):
        raise ValueError("specials must be distinct single characters")
    return marker + "".join(s + marker for s in specials)


def observe_filtering(
    body: str, marker: str, specials: tuple[str, ...] = DEFAULT_SPECIALS
) -> dict[str, FilterOutcome]:
    """Classify what happened to each special in a reflected :func:`build_probe` output."""
    _require_marker(marker)
    if not specials or any(len(s) != 1 for s in specials):
        raise ValueError("specials must be single characters")
    indices = [m.start() for m in re.finditer(re.escape(marker), body)]
    if len(indices) < 2:
        return dict.fromkeys(specials, FilterOutcome.UNKNOWN)
    gaps = [body[indices[k] + len(marker) : indices[k + 1]] for k in range(len(indices) - 1)]
    out: dict[str, FilterOutcome] = {}
    for pos, special in enumerate(specials):
        out[special] = (
            _classify_gap(gaps[pos], special) if pos < len(gaps) else FilterOutcome.UNKNOWN
        )
    return out


def _classify_gap(gap: str, special: str) -> FilterOutcome:
    if gap == special:
        return FilterOutcome.SURVIVED
    if gap == "":
        return FilterOutcome.STRIPPED
    if gap.lower() in _ENTITIES.get(special, frozenset()):
        return FilterOutcome.ENCODED
    return FilterOutcome.ALTERED


def surviving_chars(outcomes: dict[str, FilterOutcome]) -> frozenset[str]:
    """The characters that came back literally."""
    return frozenset(c for c, o in outcomes.items() if o is FilterOutcome.SURVIVED)


# ---- SQL error context ----------------------------------------------------------------


_SQL_ERRORS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("mysql", re.compile(r"you have an error in your sql syntax", re.I)),
    ("mysql", re.compile(r"warning:\s*mysqli?", re.I)),
    ("mysql", re.compile(r"check the manual that corresponds to your (?:mysql|mariadb)", re.I)),
    ("postgres", re.compile(r"pg_query\(\)|pg_exec\(\)", re.I)),
    ("postgres", re.compile(r"unterminated quoted string at or near", re.I)),
    ("postgres", re.compile(r"syntax error at or near", re.I)),
    ("mssql", re.compile(r"unclosed quotation mark after the character string", re.I)),
    ("mssql", re.compile(r"microsoft (?:ole db|sql server)|incorrect syntax near", re.I)),
    ("oracle", re.compile(r"ora-\d{5}|quoted string not properly terminated", re.I)),
    ("sqlite", re.compile(r"sqlite3?::|sqlite_error|unrecognized token", re.I)),
)


def detect_sql_errors(body: str) -> tuple[SqlErrorSignal, ...]:
    """Database error signatures in ``body``: the reflection reached a SQL clause."""
    if not isinstance(body, str):
        raise TypeError("body must be str")
    seen: set[tuple[str, str]] = set()
    out: list[SqlErrorSignal] = []
    for dbms, pattern in _SQL_ERRORS:
        m = pattern.search(body)
        if m is None:
            continue
        key = (dbms, m.group(0).lower())
        if key not in seen:
            seen.add(key)
            out.append(SqlErrorSignal(dbms, m.group(0)))
    return tuple(out)


# ---- break-out recommendation ---------------------------------------------------------

#: Primary structural escape per context: the characters that must survive, and a label.
_BREAKOUT: Final[dict[SinkContext, tuple[str, frozenset[str], str]]] = {
    SinkContext.HTML_TEXT: ("inject_element", frozenset("<>"), "open a new element"),
    SinkContext.ATTR_DOUBLE: (
        "close_double_quoted_attribute",
        frozenset('"'),
        "close the quote, then add an event-handler attribute",
    ),
    SinkContext.ATTR_SINGLE: (
        "close_single_quoted_attribute",
        frozenset("'"),
        "close the quote, then add an event-handler attribute",
    ),
    SinkContext.ATTR_UNQUOTED: (
        "append_attribute",
        frozenset(" "),
        "a space alone adds an event-handler attribute; no quote or angle bracket needed",
    ),
    SinkContext.TAG_NAME: (
        "append_attribute",
        frozenset({" ", "="}),
        "add an attribute in tag-name position",
    ),
    SinkContext.HTML_COMMENT: ("close_comment", frozenset("-<>"), "close the comment, then a tag"),
    SinkContext.SCRIPT_TEXT: (
        "run_inline",
        frozenset(),
        "already executable script; no escape needed",
    ),
    SinkContext.SCRIPT_STRING_DOUBLE: (
        "close_js_double_string",
        frozenset('"'),
        "close the string, then a statement",
    ),
    SinkContext.SCRIPT_STRING_SINGLE: (
        "close_js_single_string",
        frozenset("'"),
        "close the string, then a statement",
    ),
    SinkContext.SCRIPT_TEMPLATE: (
        "close_js_template",
        frozenset("`"),
        "close the template literal, or use a ${} substitution",
    ),
    SinkContext.STYLE_TEXT: (
        "close_style",
        frozenset("</>"),
        "close the style element, then a tag",
    ),
    SinkContext.RCDATA: ("close_rcdata", frozenset("</>"), "close the element, then a tag"),
}


def recommend_breakout(
    reflection: Reflection, surviving: frozenset[str] | set[str] | None = None
) -> tuple[BreakoutPlan, ...]:
    """Structural escape(s) for ``reflection``'s context, feasibility judged by ``surviving``.

    The first plan is the primary one. A URL-bearing attribute gets an extra
    ``javascript_uri`` plan that does not need to leave the attribute at all.
    Returns the shape of the escape, never a finished payload.
    """
    if not isinstance(reflection, Reflection):
        raise TypeError("recommend_breakout needs a Reflection")
    strategy, required, note = _BREAKOUT[reflection.context]
    plans = [_plan(reflection.context, strategy, required, note, surviving)]
    if reflection.url_attribute:
        plans.append(
            _plan(
                reflection.context,
                "javascript_uri",
                frozenset(":"),
                "the value is a URL: a javascript: scheme runs without leaving the attribute",
                surviving,
            )
        )
    return tuple(plans)


def _plan(
    context: SinkContext,
    strategy: str,
    required: frozenset[str],
    note: str,
    surviving: frozenset[str] | set[str] | None,
) -> BreakoutPlan:
    if surviving is None:
        return BreakoutPlan(context, strategy, required, None, frozenset(), note)
    missing = frozenset(required) - frozenset(surviving)
    return BreakoutPlan(context, strategy, required, not missing, missing, note)
