import json

import pytest

from jwtscope.config import Config
from jwtscope.render import escape_control, render_json, render_text, use_colour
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
        "warnings",
    ]


def test_text_states_verification_and_expiry(report: Report, glossary: dict[str, str]) -> None:
    text = render_text(report, glossary, colour=False, width=100)
    assert text.splitlines()[0].endswith("signature NOT verified (decode only)")
    assert "Issuer" in text
    assert "ACTIVE, expires in 58 min" in text
    assert "RSASSA-PKCS1-v1_5" in text


def test_plain_text_has_no_ansi_codes(report: Report, glossary: dict[str, str]) -> None:
    assert "\x1b" not in render_text(report, glossary, colour=False, width=100)


def test_colour_text_has_ansi_codes(report: Report, glossary: dict[str, str]) -> None:
    assert "\x1b[" in render_text(report, glossary, colour=True, width=100)


def test_claim_values_cannot_inject_escape_sequences(cfg: Config, glossary: dict[str, str]) -> None:
    report = build(cfg, {"sub": "\x1b[2J\x1b[31mspoofed", "\x1b]0;x": 1, "exp": 1796219880})
    text = render_text(report, glossary, colour=False, width=100)
    assert "\x1b" not in text
    assert "\\u001b[2J" in text


def test_escape_control_handles_format_characters() -> None:
    assert escape_control("a‮b\x07") == "a\\u202eb\\u0007"


def test_long_values_wrap_without_loss(cfg: Config, glossary: dict[str, str]) -> None:
    groups = [f"group-{n:04d}" for n in range(200)]
    text = render_text(
        build(cfg, {"groups": groups, "exp": 1796219880}), glossary, colour=False, width=80
    )
    assert all(len(line) <= 80 for line in text.splitlines())
    assert "".join(text.split()).count("group-") == 200


def test_unbroken_long_value_wraps_without_loss(cfg: Config, glossary: dict[str, str]) -> None:
    value = "x" * 500
    text = render_text(build(cfg, {"blob": value}), glossary, colour=False, width=60)
    assert all(len(line) <= 60 for line in text.splitlines())
    assert "".join(text.split()).count("x") >= 500


def test_long_claim_name_gets_its_own_line(cfg: Config, glossary: dict[str, str]) -> None:
    name = "a_really_long_custom_claim_name_that_exceeds"
    text = render_text(build(cfg, {name: "v", "s": "w"}), glossary, colour=False, width=80)
    assert name in text


def test_nested_values_render_as_compact_json(cfg: Config, glossary: dict[str, str]) -> None:
    text = render_text(build(cfg, {"cnf": {"jkt": "abc"}}), glossary, colour=False, width=100)
    assert '{"jkt":"abc"}' in text


def test_expired_and_not_yet_valid_status_lines(cfg: Config, glossary: dict[str, str]) -> None:
    expired = render_text(build(cfg, {"exp": NOW_EPOCH - 60}), glossary, colour=False, width=100)
    assert "EXPIRED 1 min ago" in expired
    assert "Expired 1 min ago" in expired
    future = build(cfg, {"nbf": NOW_EPOCH + 120, "exp": NOW_EPOCH + 600})
    assert "NOT YET VALID, valid from in 2 min" in render_text(
        future, glossary, colour=False, width=100
    )


def test_out_of_range_time_is_marked(cfg: Config, glossary: dict[str, str]) -> None:
    text = render_text(build(cfg, {"exp": 10**30}), glossary, colour=False, width=100)
    assert "out of range" in text


def test_jwe_banner(cfg: Config, glossary: dict[str, str]) -> None:
    head = make_token({"alg": "RSA-OAEP", "enc": "A256GCM"}, {}).split(".")[0]
    report = build_report(parse_token(f"{head}.a.b.c.d", 65536), cfg, NOW, NOW.tzinfo)  # type: ignore[arg-type]
    text = render_text(report, glossary, colour=False, width=100)
    assert "payload is encrypted" in text.splitlines()[0]
    assert "claims are encrypted" in text


def test_payload_text_section(cfg: Config, glossary: dict[str, str]) -> None:
    parsed = parse_token(make_token({"alg": "HS256"}, b"plain words\nsecond"), 65536)
    report = build_report(parsed, cfg, NOW, NOW.tzinfo)  # type: ignore[arg-type]
    text = render_text(report, glossary, colour=False, width=100)
    assert "Payload" in text
    assert "plain words" in text


def test_warnings_section(cfg: Config, glossary: dict[str, str]) -> None:
    text = render_text(build(cfg, {"sub": "a"}), glossary, colour=False, width=100)
    assert "Warnings" in text
    assert "no exp" in text


def test_verified_banner_and_checks(report: Report, glossary: dict[str, str]) -> None:
    report["signature"] = {
        "present": True,
        "verified": True,
        "detail": "RS256, kid k1",
        "checks": {"signature": "ok", "aud": "not checked"},
    }
    text = render_text(report, glossary, colour=False, width=100)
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
