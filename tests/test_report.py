from datetime import UTC
from typing import Any

import pytest

from jwtscope.config import Config, load_algorithm_glossary
from jwtscope.errors import ConfigError
from jwtscope.report import build_report, humanize_delta, parse_timezone
from jwtscope.tokens import parse_token

from .conftest import NOW, NOW_EPOCH, build, make_token


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0, "0 s"),
        (59, "59 s"),
        (3480, "58 min"),
        (11520, "3 h 12 min"),
        (187200, "2 d 4 h"),
        (-60, "1 min"),
    ],
)
def test_humanize_delta(seconds: int, text: str) -> None:
    assert humanize_delta(seconds) == text


def test_active_token(cfg: Config) -> None:
    report = build(cfg, {"exp": NOW_EPOCH + 3480})
    assert report["status"] == {"state": "active", "seconds_to_expiry": 3480}
    assert report["times"]["exp"]["iso"] == "2026-12-02T13:58:00+00:00"
    assert report["times"]["exp"]["relative"] == "in 58 min"
    assert report["signature"] == {
        "present": True,
        "state": "not_checked",
        "verified": False,
        "detail": "not checked",
        "checks": {},
        "alg": None,
        "kid": None,
    }


def test_expired_token(cfg: Config) -> None:
    report = build(cfg, {"exp": NOW_EPOCH - 11520})
    assert report["status"]["state"] == "expired"
    assert report["times"]["exp"]["relative"] == "3 h 12 min ago"


def test_expiry_at_now_is_expired(cfg: Config) -> None:
    report = build(cfg, {"exp": NOW_EPOCH})
    assert report["status"]["state"] == "expired"
    assert report["times"]["exp"]["relative"] == "now"


def test_not_yet_valid_token(cfg: Config) -> None:
    report = build(cfg, {"nbf": NOW_EPOCH + 60, "exp": NOW_EPOCH + 600})
    assert report["status"]["state"] == "not_yet_valid"


def test_token_without_expiry(cfg: Config) -> None:
    report = build(cfg, {"sub": "a"})
    assert report["status"] == {"state": "no_expiry", "seconds_to_expiry": None}
    assert any("no exp" in w for w in report["warnings"])


def test_non_numeric_exp_gives_unknown_state(cfg: Config) -> None:
    assert build(cfg, {"exp": "soon"})["status"]["state"] == "unknown"


@pytest.mark.parametrize("value", [10**30, 1796217241204])
def test_out_of_range_time_does_not_crash(cfg: Config, value: int) -> None:
    report = build(cfg, {"exp": value})
    assert report["times"]["exp"]["iso"] is None
    assert any("out of range" in w and "milliseconds" in w for w in report["warnings"])


@pytest.mark.parametrize("value", ["soon", True, None, [1]])
def test_time_claim_that_is_not_a_number(cfg: Config, value: object) -> None:
    report = build(cfg, {"exp": value})
    assert "exp" not in report["times"]
    assert any("not a number" in w for w in report["warnings"])


def test_float_time_claims_are_accepted(cfg: Config) -> None:
    report = build(cfg, {"exp": NOW_EPOCH + 60.5})
    assert report["status"]["state"] == "active"


def test_configured_time_claims_are_all_described(cfg: Config) -> None:
    report = build(cfg, {"exp": 1796220000, "auth_time": 1796212800})
    assert set(report["times"]) == {"exp", "auth_time"}


def test_fixed_offset_timezone(cfg: Config) -> None:
    report = build(cfg, {"exp": NOW_EPOCH}, tz=parse_timezone("+02:00"))
    assert report["times"]["exp"]["iso"] == "2026-12-02T15:00:00+02:00"


def test_negative_offset_and_local_timezones() -> None:
    assert parse_timezone("-05:30").utcoffset(None).total_seconds() == -19800  # type: ignore[union-attr]
    assert parse_timezone("UTC") is UTC
    assert parse_timezone("local") is not None


@pytest.mark.parametrize("name", ["mars", "+25:00", "+01:75", "0200"])
def test_bad_timezone(name: str) -> None:
    with pytest.raises(ConfigError):
        parse_timezone(name)


def test_payload_text_gives_unknown_state(cfg: Config) -> None:
    parsed = parse_token(make_token({"alg": "HS256"}, b"hello"), 65536)
    report = build_report(parsed, cfg, NOW, UTC)
    assert report["status"]["state"] == "unknown"
    assert report["payload_text"] == "hello"


@pytest.mark.parametrize(
    ("alg", "fragment"),
    [
        ("ES256K", "secp256k1"),
        ("PS512", "RSASSA-PSS"),
        ("EdDSA", "EdDSA"),
        ("Ed448", "Ed448"),
        ("HS384", "HMAC"),
        ("ML-DSA-65", "post-quantum"),
    ],
)
def test_algorithm_is_described(cfg: Config, alg: str, fragment: str) -> None:
    parsed = parse_token(make_token({"alg": alg}, {}), 65536)
    report = build_report(parsed, cfg, NOW, UTC, load_algorithm_glossary())
    assert fragment in (report["algorithm"]["description"] or "")


def test_unregistered_algorithm_is_flagged(cfg: Config) -> None:
    parsed = parse_token(make_token({"alg": "XS999"}, {}), 65536)
    report = build_report(parsed, cfg, NOW, UTC, load_algorithm_glossary())
    assert any("not a registered JWS" in w for w in report["warnings"])


@pytest.mark.parametrize(
    ("header", "fragment"),
    [
        ({"alg": "ECDH-ES+A256KW", "enc": "A256GCM"}, "ECDH-ES"),
        ({"alg": "PBES2-HS512+A256KW", "enc": "A256CBC-HS512"}, "PBES2"),
        ({"alg": "dir", "enc": "A128CBC-HS256"}, "Direct"),
    ],
)
def test_jwe_algorithms_are_described(cfg: Config, header: dict[str, Any], fragment: str) -> None:
    head = make_token(header, {}).split(".")[0]
    parsed = parse_token(f"{head}.a.b.c.d", 65536)
    report = build_report(parsed, cfg, NOW, UTC, load_algorithm_glossary())
    assert report["kind"] == "jwe"
    assert report["status"]["state"] == "unknown"
    assert fragment in (report["algorithm"]["description"] or "")


def test_unregistered_jwe_algorithms_are_flagged(cfg: Config) -> None:
    head = make_token({"alg": "X", "enc": "Y"}, {}).split(".")[0]
    parsed = parse_token(f"{head}.a.b.c.d", 65536)
    report = build_report(parsed, cfg, NOW, UTC, load_algorithm_glossary())
    assert any("JWE alg" in w for w in report["warnings"])
    assert any("JWE enc" in w for w in report["warnings"])
