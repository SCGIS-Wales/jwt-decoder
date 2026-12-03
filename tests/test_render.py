import json
import re

import pytest

from jwtscope.config import Config, load_config
from jwtscope.render import (
    VERIFY_NOTE,
    _fill,
    escape_control,
    readable_time,
    render_json,
    render_text,
    use_colour,
)
from jwtscope.report import Report, build_report
from jwtscope.tokens import parse_token

from .conftest import NOW, NOW_EPOCH, build, make_token


def test_json_output_round_trips(report: Report) -> None:
    assert json.loads(render_json(report)) == report


def test_json_key_order_is_stable(report: Report) -> None:
    assert list(json.loads(render_json(report))) == [
        "schema_version",
        "kind",
        "header",
        "algorithm",
        "claims",
        "payload_text",
        "times",
        "status",
        "signature",
        "encryption",
        "inner",
        "profile",
        "summary",
        "claim_info",
        "warnings",
    ]


def test_text_states_verification_and_expiry(report: Report) -> None:
    text = render_text(report, colour=False, width=100)
    assert text.splitlines()[0].endswith("signature not checked (decode only)")
    assert "Issuer" in text
    assert "ACTIVE, expires in 58 min" in text
    assert "RSASSA-PKCS1-v1_5" in text


def test_plain_text_has_no_ansi_codes(report: Report) -> None:
    assert "\x1b" not in render_text(report, colour=False, width=100)


def test_colour_text_has_ansi_codes(report: Report) -> None:
    assert "\x1b[" in render_text(report, colour=True, width=100)


def test_claim_values_cannot_inject_escape_sequences(cfg: Config) -> None:
    report = build(cfg, {"sub": "\x1b[2J\x1b[31mspoofed", "\x1b]0;x": 1, "exp": 1796219880})
    text = render_text(report, colour=False, width=100)
    assert "\x1b" not in text
    assert "\\u001b[2J" in text


def test_escape_control_handles_format_characters() -> None:
    assert escape_control("a‮b\x07") == "a\\u202eb\\u0007"


def test_long_values_wrap_without_loss(cfg: Config) -> None:
    groups = [f"group-{n:04d}" for n in range(200)]
    text = render_text(build(cfg, {"groups": groups, "exp": 1796219880}), colour=False, width=80)
    assert all(len(line) <= 80 for line in text.splitlines())
    assert "".join(text.split()).count("group-") == 200


def test_unbroken_long_value_wraps_without_loss(cfg: Config) -> None:
    value = "x" * 500
    text = render_text(build(cfg, {"blob": value}), colour=False, width=60)
    assert all(len(line) <= 60 for line in text.splitlines())
    assert "".join(text.split()).count("x") >= 500


def test_long_claim_name_gets_its_own_line(cfg: Config) -> None:
    name = "a_really_long_custom_claim_name_that_exceeds"
    text = render_text(build(cfg, {name: "v", "s": "w"}), colour=False, width=80)
    assert name in text


def test_nested_values_render_as_trees(cfg: Config) -> None:
    text = render_text(build(cfg, {"cnf": {"jkt": "abc"}}), colour=False, width=100)
    assert "jkt: abc" in text


def test_expired_and_not_yet_valid_status_lines(cfg: Config) -> None:
    expired = render_text(build(cfg, {"exp": NOW_EPOCH - 60}), colour=False, width=100)
    assert "EXPIRED 1 min ago" in expired
    assert "Expired 1 min ago" in expired
    future = build(cfg, {"nbf": NOW_EPOCH + 120, "exp": NOW_EPOCH + 600})
    assert "NOT YET VALID, becomes valid in 2 min" in render_text(future, colour=False, width=100)


def test_out_of_range_time_is_marked(cfg: Config) -> None:
    text = render_text(build(cfg, {"exp": 10**30}), colour=False, width=100)
    assert "out of range" in text


def test_jwe_banner(cfg: Config) -> None:
    head = make_token({"alg": "RSA-OAEP", "enc": "A256GCM"}, {}).split(".")[0]
    report = build_report(parse_token(f"{head}.a.b.c.d", 65536), cfg, NOW, NOW.tzinfo)  # type: ignore[arg-type]
    text = render_text(report, colour=False, width=100)
    assert "payload is encrypted" in text.splitlines()[0]
    assert "claims are encrypted" in text


def test_payload_text_section(cfg: Config) -> None:
    parsed = parse_token(make_token({"alg": "HS256"}, b"plain words\nsecond"), 65536)
    report = build_report(parsed, cfg, NOW, NOW.tzinfo)  # type: ignore[arg-type]
    text = render_text(report, colour=False, width=100)
    assert "Payload" in text
    assert "plain words" in text


def test_warnings_section(cfg: Config) -> None:
    text = render_text(build(cfg, {"sub": "a"}), colour=False, width=100)
    assert "Warnings" in text
    assert "no exp" in text


def test_verified_banner_and_checks(report: Report) -> None:
    report["signature"] = {
        "present": True,
        "verified": True,
        "detail": "RS256, kid k1",
        "checks": {"signature": "ok", "aud": "not checked"},
    }
    text = render_text(report, colour=False, width=100)
    assert "signature VERIFIED (RS256, kid k1)" in text.splitlines()[0]
    assert "Checks" in text


@pytest.mark.parametrize(
    ("setting", "isatty", "env", "expected"),
    [
        ("auto", True, {}, True),
        ("auto", False, {}, False),
        ("auto", True, {"NO_COLOR": "1"}, False),
        ("auto", True, {"NO_COLOR": ""}, True),
        ("always", False, {}, True),
        ("never", True, {}, False),
    ],
)
def test_use_colour(setting: str, isatty: bool, env: dict[str, str], expected: bool) -> None:
    assert use_colour(setting, isatty=isatty, env=env) is expected


# ---- value layout ----

from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from jwtscope.render import CUSTOM_CLAIM, TREE_DEPTH, format_value  # noqa: E402


@pytest.mark.parametrize(
    ("value", "lines"),
    [
        ("text", ["text"]),
        ("", ['""']),
        (5, ["5"]),
        (1.5, ["1.5"]),
        (True, ["true"]),
        (None, ["null"]),
        ([], ["[]"]),
        ({}, ["{}"]),
        (["a", "b"], ["a, b"]),
        ([1, True, None], ["1, true, null"]),
        (["a, b", "c"], ["- a, b", "- c"]),
        ([{"a": 1}, "x"], ["- a: 1", "- x"]),
        ({"a": [1, 2], "b": {"c": "d"}}, ["a: 1, 2", "b:", "  c: d"]),
        ({"a": []}, ["a: []"]),
        ([["a", "b"], ["c"]], ["- a, b", "- c"]),
        ([[{"a": 1}]], ["- - a: 1"]),
    ],
)
def test_format_value_layout(value: object, lines: list[str]) -> None:
    assert format_value(value, 40) == lines


def test_long_lists_put_one_member_per_line() -> None:
    value = [f"group-{n}" for n in range(10)]
    assert format_value(value, 30) == [f"- group-{n}" for n in range(10)]


def test_trees_stop_at_depth_four_then_use_compact_json() -> None:
    value = {"l1": {"l2": {"l3": {"l4": {"l5": 1}}}}}
    assert TREE_DEPTH == 4
    assert format_value(value, 60) == [
        "l1:",
        "  l2:",
        "    l3:",
        '      l4: {"l5":1}',
    ]


def test_long_names_in_trees_get_their_own_line() -> None:
    name = "https://example.com/claims/a-very-long-namespaced-claim"
    lines = format_value({name: "v"}, 24)
    assert all(len(line) <= 24 for line in lines)
    assert "".join("".join(lines).split()) == "".join(f"{name}:v".split())


def test_format_value_escapes_control_characters() -> None:
    assert format_value({"\x1b[31m": ["‮", "\x07"]}, 60) == ["\\u001b[31m: \\u202e, \\u0007"]


def test_custom_claims_are_labelled_and_values_described(cfg: Config) -> None:
    text = render_text(
        build(cfg, {"azpacr": "2", "costCentre": 4711, "extn.dept": "x", "exp": NOW_EPOCH + 60}),
        colour=False,
        width=120,
    )
    assert "Client authentication method: certificate" in text
    assert text.count(CUSTOM_CLAIM) == 2
    assert "extn.dept" in text


def test_iso_time_claims_are_dated_with_a_note(cfg: Config) -> None:
    text = render_text(
        build(cfg, {"auth_time": "2026-12-02T12:00:00Z", "exp": NOW_EPOCH + 60}),
        colour=False,
        width=120,
    )
    assert "Authenticated at, 1 h ago (ISO 8601 text, not a NumericDate)" in text


def test_summary_can_be_left_out(cfg: Config) -> None:
    report = build(cfg, {"iss": "https://accounts.google.com", "exp": NOW_EPOCH + 60})
    assert "Summary" in render_text(report, colour=False, width=100)
    assert re.search(r"^  Issuer +Google$", render_text(report, colour=False, width=100), re.M)
    assert "  Token  " not in render_text(report, colour=False, width=100)
    assert "Summary" not in render_text(report, colour=False, width=100, show_summary=False)


def test_colour_dims_notes_without_touching_values(cfg: Config) -> None:
    report = build(cfg, {"Issuer": "Issuer", "exp": NOW_EPOCH + 60})
    text = render_text(report, colour=True, width=100)
    assert "\x1b[2mcustom claim\x1b[0m" in text


JSON_LEAF = (
    st.none()
    | st.booleans()
    | st.integers(min_value=-(10**30), max_value=10**30)
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=80)
)
JSON_VALUE = st.recursive(
    JSON_LEAF,
    lambda inner: (
        st.lists(inner, max_size=6) | st.dictionaries(st.text(max_size=30), inner, max_size=6)
    ),
    max_leaves=30,
)


def _leaf_texts(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for item in value for text in _leaf_texts(item)]
    if isinstance(value, dict):
        return [t for k, v in value.items() for t in (k, *_leaf_texts(v))]
    return []


def _squeezed(text: str) -> str:
    return "".join(text.split())


@settings(max_examples=150, deadline=None)
@given(
    claims=st.dictionaries(st.text(max_size=60), JSON_VALUE, max_size=6),
    width=st.integers(min_value=60, max_value=160),
)
def test_render_never_fails_truncates_or_leaks_controls(
    claims: dict[str, object], width: int
) -> None:
    import unicodedata

    cfg = load_config(env={})
    report = build(cfg, claims)
    text = render_text(report, colour=False, width=width)
    _banner, *rest = text.split("\n")
    assert all(len(line) <= width for line in rest), "a line is wider than the terminal"
    assert not any(
        unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Cs") for ch in text.replace("\n", "")
    )
    flat = _squeezed(text)
    for leaf in [*claims, *_leaf_texts(claims)]:
        shown = _squeezed(escape_control(leaf))
        as_json = _squeezed(escape_control(json.dumps(leaf, ensure_ascii=False)[1:-1]))
        assert shown in flat or as_json in flat, f"{leaf!r} is missing"


def test_wrapping_keeps_placeholders_whole() -> None:
    text = "jwtd verify --oidc https://login.example/<your tenant id>/v2.0 --aud <your API>"
    lines = _fill(text, 50)
    assert " ".join(lines) == text
    assert not any(line.endswith(("<your", "<your tenant")) for line in lines)
    assert any("https://login.example/<your tenant id>/v2.0" in line for line in lines)
    assert lines[-1] == "<your API>"


def test_wrapping_leaves_text_with_the_glue_character_alone() -> None:
    text = "a\x1fb <c d>"
    assert " ".join(_fill(text, 80)) == text


def _with_header(cfg: Config, header: dict[str, object], claims: dict[str, object]) -> Report:
    parsed = parse_token(make_token({"alg": "RS256", **header}, claims), 65536)
    return build_report(parsed, cfg, NOW, NOW.tzinfo)  # type: ignore[arg-type]


def test_small_clock_skew_is_explained_not_flagged(cfg: Config) -> None:
    ahead = NOW_EPOCH + 24
    report = build(cfg, {"iat": ahead, "nbf": ahead, "exp": ahead + 3600})
    text = render_text(report, colour=False, width=120)
    assert "NOT YET VALID" not in text
    assert "ACTIVE, expires in 1 h 24 s" in text
    assert "issued 24 s ahead of this computer's clock, within the 1 min allowance" in text
    assert "Issued at, just now" in text
    assert "Warnings" not in text


def test_clock_note_is_absent_without_skew(report: Report) -> None:
    assert "ahead of this computer's clock" not in render_text(report, colour=False, width=120)


def test_unchecked_signature_is_a_caution_not_an_alarm(report: Report) -> None:
    banner = render_text(report, colour=True, width=100).splitlines()[0]
    assert "\x1b[33m" in banner  # yellow
    assert "\x1b[31m" not in banner  # never red for a plain decode


def test_list_claims_show_their_label_and_count_on_the_first_line(cfg: Config) -> None:
    groups = [f"group-{n:02d}" for n in range(1, 20)]
    report = build(cfg, {"groups": groups, "exp": NOW_EPOCH + 600})
    lines = render_text(report, colour=False, width=100).splitlines()
    first = next(line for line in lines if line.lstrip().startswith("groups"))
    assert "group-01" in first
    assert first.rstrip().endswith("Groups, 19 values")
    assert sum("group-" in line for line in lines) == 19


def test_equal_kid_and_x5t_are_shown_once(cfg: Config) -> None:
    report = _with_header(cfg, {"x5t": "thumb", "kid": "thumb"}, {"exp": NOW_EPOCH + 600})
    header = render_text(report, colour=False, width=100).split("Claims")[0]
    assert "x5t  thumb" not in header
    assert re.search(
        r"kid  thumb  Key ID; x5t \(certificate thumbprint\) has the same value", header
    )
    assert report["header"]["x5t"] == "thumb"  # the report itself keeps every member


def test_different_kid_and_x5t_are_both_shown(cfg: Config) -> None:
    report = _with_header(cfg, {"x5t": "thumb", "kid": "key-1"}, {"exp": NOW_EPOCH + 600})
    header = render_text(report, colour=False, width=100).split("Claims")[0]
    assert "x5t  thumb" in header
    assert "has the same value" not in header


@pytest.mark.parametrize(
    ("iso", "text"),
    [
        ("2026-12-03T09:45:02+00:00", "2026-12-03 09:45:02 UTC"),
        ("2026-12-03T09:45:02.501000+00:00", "2026-12-03 09:45:02 UTC"),
        ("2026-07-03T10:45:02+01:00", "2026-07-03 10:45:02 +01:00"),
    ],
)
def test_readable_time(iso: str, text: str) -> None:
    assert readable_time(iso) == text


def test_verify_hint_with_placeholders_says_where_values_come_from(cfg: Config) -> None:
    claims = {
        "iss": "http://adfs.example.com/adfs/services/trust",
        "aud": "https://api.example.com",
        "exp": NOW_EPOCH + 600,
    }
    report = _with_header(cfg, {"kid": "k"}, claims)
    text = render_text(report, colour=False, width=120)
    assert "jwtd verify --oidc https://<your AD FS host>/adfs" in text
    assert VERIFY_NOTE in text
    assert "adfs.example.com/adfs --aud" not in text  # never filled in from the token
