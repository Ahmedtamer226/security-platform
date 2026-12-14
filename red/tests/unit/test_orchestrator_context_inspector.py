"""M03-02 reflection and parser-context inspector. Pure analysis of synthetic bodies."""

from __future__ import annotations

import pytest

from red_team.orchestrator.context_inspector import (
    DEFAULT_SPECIALS,
    BreakoutPlan,
    FilterOutcome,
    Reflection,
    SinkContext,
    build_probe,
    detect_sql_errors,
    inspect_reflections,
    observe_filtering,
    recommend_breakout,
    surviving_chars,
)

M = "CANARY7x"


def ctx(body: str, marker: str = M) -> SinkContext:
    reflections = inspect_reflections(body, marker)
    assert len(reflections) == 1
    return reflections[0].context


# ---- marker and input validation ----------------------------------------------------------


@pytest.mark.parametrize("marker", ["", "abc", "x" * 65, "has space", "a-b", "<script>", 7, None])
def test_the_marker_must_be_short_and_alphanumeric(marker) -> None:
    with pytest.raises(ValueError, match="alphanumeric"):
        inspect_reflections("body", marker)
    with pytest.raises(ValueError, match="alphanumeric"):
        build_probe(marker)


def test_non_string_bodies_are_refused() -> None:
    with pytest.raises(TypeError, match="body"):
        inspect_reflections(b"bytes", M)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="body"):
        detect_sql_errors(b"bytes")  # type: ignore[arg-type]


def test_a_marker_that_never_appears_gives_no_reflections() -> None:
    assert inspect_reflections("<p>nothing here</p>", M) == ()


# ---- context classification ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (f"<div>hello {M} world</div>", SinkContext.HTML_TEXT),
        (f"plain {M} no tags", SinkContext.HTML_TEXT),
        (f'<input value="{M}">', SinkContext.ATTR_DOUBLE),
        (f"<input value='{M}'>", SinkContext.ATTR_SINGLE),
        (f"<input value={M}>", SinkContext.ATTR_UNQUOTED),
        (f"<input value={M} class=x>", SinkContext.ATTR_UNQUOTED),
        (f"<div {M}>", SinkContext.TAG_NAME),
        (f"<div data-x {M}=y>", SinkContext.TAG_NAME),
        (f"<!-- note {M} -->", SinkContext.HTML_COMMENT),
        (f"<script>var a = {M};</script>", SinkContext.SCRIPT_TEXT),
        (f'<script>var a = "{M}";</script>', SinkContext.SCRIPT_STRING_DOUBLE),
        (f"<script>var a = '{M}';</script>", SinkContext.SCRIPT_STRING_SINGLE),
        (f"<script>var a = `{M}`;</script>", SinkContext.SCRIPT_TEMPLATE),
        (f"<style>.a {{ color: {M} }}</style>", SinkContext.STYLE_TEXT),
        (f"<title>{M}</title>", SinkContext.RCDATA),
        (f"<textarea>{M}</textarea>", SinkContext.RCDATA),
    ],
)
def test_each_sink_context_is_identified(body, expected) -> None:
    assert ctx(body) == expected


def test_rawtext_elements_resume_html_parsing_after_they_close() -> None:
    assert ctx(f"<script>var a=1;</script><p>{M}</p>") == SinkContext.HTML_TEXT
    assert ctx(f"<style>.a{{}}</style><b>{M}</b>") == SinkContext.HTML_TEXT
    assert ctx(f"<textarea>x</textarea><i>{M}</i>") == SinkContext.HTML_TEXT
    # a case-mismatched closing tag still ends the element
    assert ctx(f"<SCRIPT>a=1;</SCRIPT><p>{M}</p>") == SinkContext.HTML_TEXT


def test_angle_brackets_inside_a_script_string_do_not_open_a_tag() -> None:
    assert ctx(f'<script>var a = "<b>{M}";</script>') == SinkContext.SCRIPT_STRING_DOUBLE


def test_an_escaped_quote_does_not_close_a_js_string() -> None:
    assert ctx(f'<script>var a = "x\\"{M}";</script>') == SinkContext.SCRIPT_STRING_DOUBLE
    assert ctx(f'<script>var a = "x\\\\";{M}</script>') == SinkContext.SCRIPT_TEXT


def test_closing_tags_in_text_are_skipped() -> None:
    assert ctx(f"<b>bold</b> then {M}") == SinkContext.HTML_TEXT


def test_the_enclosing_tag_and_attribute_are_reported() -> None:
    r = inspect_reflections(f'<a class="x" href="{M}">link</a>', M)[0]
    assert r.tag == "a" and r.attribute == "href" and r.url_attribute is True
    s = inspect_reflections(f'<img alt="{M}">', M)[0]
    assert s.tag == "img" and s.attribute == "alt" and s.url_attribute is False


@pytest.mark.parametrize("attr", ["href", "src", "action", "formaction", "data", "poster"])
def test_url_bearing_attributes_are_flagged(attr) -> None:
    assert inspect_reflections(f'<x {attr}="{M}">', M)[0].url_attribute is True


def test_a_url_attribute_flag_needs_an_attribute_value_context() -> None:
    # same name in text or tag-name position is not a URL sink
    assert inspect_reflections(f"<p>href {M}</p>", M)[0].url_attribute is False


@pytest.mark.parametrize(
    "prefix",
    [
        "<!-- a comment -->",  # comment close reached
        "<br >",  # '>' in before-attr (trailing space)
        "<div a b=c>",  # after-attr-name then another attr
        "<input value=x>",  # unquoted value closed by '>'
        "<input value=x class=y>",  # unquoted value closed by space
        "<input value='q'>",  # single-quoted value closed
        "<input value=''>",  # empty single-quoted value
        "<input value=>",  # before-value closed immediately by '>'
        "<input value= >",  # before-value closed by space then '>'
        "<div hidden>",  # bare attr name closed by '>'
        "<div hidden >",  # bare attr name, space, then '>'
        "<div hidden  >",  # bare attr name, extra spaces, then '>'
        "<div a =b>",  # attr name, space, then '=' value
        "<div data-x data-y>",  # bare attr name then another attr name
    ],
)
def test_the_scanner_resumes_text_after_every_tag_shape(prefix) -> None:
    # the marker lands in plain text after each construct is fully parsed
    assert ctx(f"{prefix}<p>{M}</p>") == SinkContext.HTML_TEXT


def test_observe_filtering_rejects_multi_character_specials() -> None:
    with pytest.raises(ValueError, match="single character"):
        observe_filtering(f"{M}x{M}", M, ("ab",))
    with pytest.raises(ValueError, match="single character"):
        observe_filtering(f"{M}x{M}", M, ())


def test_several_reflections_are_each_classified_in_order() -> None:
    body = f'<p>{M}</p><input value="{M}"><script>x="{M}"</script>'
    contexts = [r.context for r in inspect_reflections(body, M)]
    assert contexts == [
        SinkContext.HTML_TEXT,
        SinkContext.ATTR_DOUBLE,
        SinkContext.SCRIPT_STRING_DOUBLE,
    ]


def test_reflection_records_position_and_excerpt() -> None:
    body = f"<div>left {M} right</div>"
    r = inspect_reflections(body, M)[0]
    assert r.start == body.index(M)
    assert M in r.excerpt and "left" in r.excerpt and "right" in r.excerpt


def test_reflections_are_frozen() -> None:
    r = inspect_reflections(f"<p>{M}</p>", M)[0]
    with pytest.raises((AttributeError, TypeError)):
        r.context = SinkContext.SCRIPT_TEXT  # type: ignore[misc]


# ---- basic-filter observation -------------------------------------------------------------


def test_build_probe_fences_every_special_with_the_marker() -> None:
    probe = build_probe(M, ("<", ">"))
    assert probe == f"{M}<{M}>{M}"


@pytest.mark.parametrize("specials", [(), ("ab",), ("<", "<"), ("",)])
def test_build_probe_rejects_bad_special_sets(specials) -> None:
    with pytest.raises(ValueError, match="distinct single character|single character"):
        build_probe(M, specials)


def test_characters_that_survive_are_reported() -> None:
    probe = build_probe(M, ("<", '"', "'"))
    outcomes = observe_filtering(probe, M, ("<", '"', "'"))  # reflected verbatim
    assert outcomes == dict.fromkeys(("<", '"', "'"), FilterOutcome.SURVIVED)
    assert surviving_chars(outcomes) == frozenset({"<", '"', "'"})


def test_html_encoding_stripping_and_alteration_are_distinguished() -> None:
    specials = ("<", ">", '"', "'", "/")
    # a filter that HTML-encodes < > " ', strips /, and leaves nothing else
    reflected = f"{M}&lt;{M}&gt;{M}&#34;{M}&#x27;{M}{M}"
    outcomes = observe_filtering(reflected, M, specials)
    assert outcomes == {
        "<": FilterOutcome.ENCODED,
        ">": FilterOutcome.ENCODED,
        '"': FilterOutcome.ENCODED,
        "'": FilterOutcome.ENCODED,
        "/": FilterOutcome.STRIPPED,
    }
    assert surviving_chars(outcomes) == frozenset()


def test_an_unexpected_transformation_is_altered() -> None:
    outcomes = observe_filtering(f"{M}[x]{M}", M, ("<",))
    assert outcomes == {"<": FilterOutcome.ALTERED}


def test_too_few_markers_is_unknown_not_a_false_survival() -> None:
    assert observe_filtering("no markers at all", M, ("<", ">")) == {
        "<": FilterOutcome.UNKNOWN,
        ">": FilterOutcome.UNKNOWN,
    }
    # only the first special can be read; the rest are unknown
    partial = observe_filtering(f"{M}<{M}", M, ("<", ">"))
    assert partial == {"<": FilterOutcome.SURVIVED, ">": FilterOutcome.UNKNOWN}


def test_the_default_special_set_round_trips() -> None:
    probe = build_probe(M)
    outcomes = observe_filtering(probe, M)
    assert set(outcomes) == set(DEFAULT_SPECIALS)
    assert all(o is FilterOutcome.SURVIVED for o in outcomes.values())


# ---- SQL error context --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "dbms"),
    [
        ("You have an error in your SQL syntax; check the manual", "mysql"),
        ("Warning: mysqli_query() expects", "mysql"),
        ('Unterminated quoted string at or near "\'"', "postgres"),
        ("Unclosed quotation mark after the character string", "mssql"),
        ("Incorrect syntax near 'x'.", "mssql"),
        ("ORA-01756: quoted string not properly terminated", "oracle"),
        ("SQLITE_ERROR: unrecognized token", "sqlite"),
    ],
)
def test_database_error_signatures_name_the_dbms(body, dbms) -> None:
    signals = detect_sql_errors(body)
    assert any(s.dbms == dbms for s in signals)
    assert all(s.snippet in body for s in signals)


def test_a_clean_body_shows_no_sql_error() -> None:
    assert detect_sql_errors("<html><body>Welcome back</body></html>") == ()


def test_each_dbms_signature_is_reported_once() -> None:
    body = "ORA-00933 and also ORA-00933 again"
    signals = detect_sql_errors(body)
    assert len([s for s in signals if s.dbms == "oracle"]) == 1


# ---- break-out recommendation -------------------------------------------------------------


def test_recommend_breakout_needs_a_reflection() -> None:
    with pytest.raises(TypeError, match="Reflection"):
        recommend_breakout("not a reflection")  # type: ignore[arg-type]


def reflect(body: str) -> Reflection:
    return inspect_reflections(body, M)[0]


@pytest.mark.parametrize(
    ("body", "strategy", "required"),
    [
        (f"<p>{M}</p>", "inject_element", frozenset("<>")),
        (f'<input value="{M}">', "close_double_quoted_attribute", frozenset('"')),
        (f"<input value='{M}'>", "close_single_quoted_attribute", frozenset("'")),
        (f"<input value={M}>", "append_attribute", frozenset(" ")),
        (f"<script>a={M}</script>", "run_inline", frozenset()),
        (f'<script>a="{M}"</script>', "close_js_double_string", frozenset('"')),
        (f"<script>a=`{M}`</script>", "close_js_template", frozenset("`")),
        (f"<!-- {M} -->", "close_comment", frozenset("-<>")),
        (f"<textarea>{M}</textarea>", "close_rcdata", frozenset("</>")),
    ],
)
def test_each_context_has_the_expected_primary_breakout(body, strategy, required) -> None:
    plan = recommend_breakout(reflect(body))[0]
    assert plan.strategy == strategy and plan.required_chars == required
    assert plan.feasible is None  # no filtering observation supplied


def test_feasibility_is_judged_against_the_surviving_characters() -> None:
    r = reflect(f'<input value="{M}">')
    ok = recommend_breakout(r, surviving={'"', ">", "<"})[0]
    assert ok.feasible is True and ok.missing_chars == frozenset()
    blocked = recommend_breakout(r, surviving={"<", ">"})[0]  # the quote was filtered
    assert blocked.feasible is False and blocked.missing_chars == frozenset('"')
    # an empty survival set is still a judgement, not "unknown"
    assert recommend_breakout(r, surviving=frozenset())[0].feasible is False


def test_raw_script_context_is_always_feasible_it_needs_no_escape() -> None:
    plan = recommend_breakout(reflect(f"<script>a={M}</script>"), surviving=frozenset())[0]
    assert plan.required_chars == frozenset() and plan.feasible is True


def test_unquoted_attribute_breakout_needs_only_a_space() -> None:
    plan = recommend_breakout(reflect(f"<input value={M}>"), surviving={" "})[0]
    assert plan.feasible is True and plan.strategy == "append_attribute"


def test_a_url_attribute_offers_a_javascript_uri_alternative() -> None:
    plans = recommend_breakout(reflect(f'<a href="{M}">x</a>'), surviving={":"})
    assert [p.strategy for p in plans] == ["close_double_quoted_attribute", "javascript_uri"]
    js = plans[1]
    assert js.required_chars == frozenset(":") and js.feasible is True
    # the quote was filtered, but the javascript: route does not need it
    assert plans[0].feasible is False and js.feasible is True


def test_a_non_url_attribute_has_only_the_primary_plan() -> None:
    assert len(recommend_breakout(reflect(f'<img alt="{M}">'))) == 1


def test_breakout_plans_are_frozen() -> None:
    plan = recommend_breakout(reflect(f"<p>{M}</p>"))[0]
    assert isinstance(plan, BreakoutPlan)
    with pytest.raises((AttributeError, TypeError)):
        plan.feasible = True  # type: ignore[misc]
