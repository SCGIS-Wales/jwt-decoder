import contextlib
import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from jwtscope.errors import TokenFormatError
from jwtscope.tokens import (
    NumberRangeError,
    b64url_decode,
    extract_token,
    loads_json,
    parse_token,
    prepare_token,
    strip_invisible,
)

from .conftest import b64, make_token

PASTE_SHAPES = [
    "Bearer {t}",
    "bearer   {t}",
    "Authorization: Bearer {t}",
    "authorization:bearer {t}",
    "DPoP {t}",
    '"{t}"',
    "'{t}'",
    "`{t}`",
    "  {t}\r\n",
    "﻿{t}",
]


@pytest.mark.parametrize("shape", PASTE_SHAPES)
def test_extract_token_unwraps_common_paste_shapes(shape: str, token: str) -> None:
    assert extract_token(shape.format(t=token)) == token


def test_extract_token_rejoins_a_token_wrapped_across_lines(token: str) -> None:
    wrapped = "\n".join(token[i : i + 40] for i in range(0, len(token), 40))
    assert extract_token(wrapped) == token


@pytest.mark.parametrize("key", ["access_token", "id_token", "token"])
def test_extract_token_reads_a_token_response_document(token: str, key: str) -> None:
    raw = json.dumps({"token_type": "Bearer", "expires_in": 3599, key: token})
    assert extract_token(raw) == token


@pytest.mark.parametrize("raw", ["{not json", "[1, 2]", '{"other": 1}'])
def test_extract_token_leaves_other_json_alone(raw: str) -> None:
    assert extract_token(raw) == raw.replace(" ", "")


def test_parse_reads_header_and_payload(token: str) -> None:
    parsed = parse_token(token, 65536)
    assert parsed["kind"] == "jws"
    assert parsed["header"] == {"alg": "RS256", "typ": "JWT", "kid": "a1"}
    assert parsed["payload"] == {"iss": "https://issuer.example", "sub": "abc"}
    assert parsed["signature_present"] is True
    assert parsed["warnings"] == []


def test_parse_tolerates_padding_and_standard_alphabet(token: str) -> None:
    head, body, sig = token.split(".")
    padded = f"{head}{'=' * (-len(head) % 4)}.{body}{'=' * (-len(body) % 4)}.{sig}"
    assert parse_token(padded, 65536)["payload"] == {"iss": "https://issuer.example", "sub": "abc"}


def test_parse_flags_unsigned_tokens() -> None:
    parsed = parse_token(make_token({"alg": "none"}, {"sub": "a"}, signature=""), 65536)
    assert parsed["signature_present"] is False
    assert any("unsigned" in w for w in parsed["warnings"])


def test_parse_flags_empty_signature_and_missing_alg() -> None:
    parsed = parse_token(make_token({"typ": "JWT"}, {"sub": "a"}, signature=""), 65536)
    assert any("no alg" in w for w in parsed["warnings"])
    assert any("signature segment is empty" in w for w in parsed["warnings"])


def test_parse_reports_critical_and_rfc7797_headers() -> None:
    parsed = parse_token(make_token({"alg": "HS256", "b64": False, "crit": ["b64"]}, {}), 65536)
    assert any("RFC 7797" in w for w in parsed["warnings"])
    assert any("critical" in w for w in parsed["warnings"])


def test_parse_recognizes_jwe() -> None:
    header = make_token({"alg": "RSA-OAEP", "enc": "A256GCM"}, {}).split(".")[0]
    parsed = parse_token(f"{header}.a.b.c.d", 65536)
    assert parsed["kind"] == "jwe"
    assert parsed["payload"] is None
    assert any("encrypted" in w for w in parsed["warnings"])


def test_parse_explains_opaque_tokens() -> None:
    with pytest.raises(TokenFormatError, match="not a JWT") as info:
        parse_token("3f9a8b7c6d5e4f3a2b1c", 65536)
    assert "3f9a8b7c6d5e4f3a2b1c" not in str(info.value)


def test_parse_keeps_a_payload_that_is_not_an_object() -> None:
    parsed = parse_token(make_token({"alg": "HS256"}, b"[1,2]"), 65536)
    assert parsed["payload"] is None
    assert parsed["payload_text"] == "[1,2]"


def test_parse_keeps_broken_json_payload_as_text() -> None:
    parsed = parse_token(make_token({"alg": "HS256"}, b"{nope"), 65536)
    assert parsed["payload_text"] == "{nope"


def test_parse_shows_binary_payload_as_hex() -> None:
    parsed = parse_token(make_token({"alg": "HS256", "zip": "DEF"}, b"\xff\xfe"), 65536)
    assert parsed["payload_text"] == "fffe"
    assert any("compressed" in w for w in parsed["warnings"])


def test_parse_warns_on_duplicate_claims() -> None:
    parsed = parse_token(make_token({"alg": "HS256"}, b'{"sub":"a","sub":"b"}'), 65536)
    assert any("duplicate" in w for w in parsed["warnings"])
    assert parsed["payload"] == {"sub": "b"}


def test_parse_enforces_the_size_limit(token: str) -> None:
    with pytest.raises(TokenFormatError, match="limit"):
        parse_token(token, 10)


@pytest.mark.parametrize(
    "bad",
    [
        "",
        ".a.b",
        f"{b64(b'[1]')}.e30.c2ln",
        f"{b64(b'not json')}.e30.c2ln",
        f"{b64(bytes([0xFF]))}.e30.c2ln",
        "e30.e30.!!!",
        "e30.e30.a",
        "e30.e30.c2ln.x",
    ],
)
def test_parse_rejects_malformed_tokens(bad: str) -> None:
    with pytest.raises(TokenFormatError):
        parse_token(bad, 65536)


def test_b64url_decode_rejects_foreign_characters() -> None:
    with pytest.raises(TokenFormatError):
        b64url_decode("a*b")


@given(st.text())
def test_parse_never_raises_anything_but_token_format_error(text: str) -> None:
    with contextlib.suppress(TokenFormatError):
        parse_token(extract_token(text), 65536)


@given(st.binary(), st.binary(), st.binary())
def test_parse_handles_arbitrary_segments(head: bytes, body: bytes, sig: bytes) -> None:
    with contextlib.suppress(TokenFormatError):
        parse_token(f"{b64(head)}.{b64(body)}.{b64(sig)}", 65536)


def test_parse_plaintext_reads_claims_within_the_limit() -> None:
    from jwtscope.tokens import parse_plaintext

    parsed = parse_plaintext(b'{"sub": "a"}', 64)
    assert (parsed["kind"], parsed["header"], parsed["payload"]) == ("jwe", {}, {"sub": "a"})
    assert parsed["signature_present"] is False
    with pytest.raises(TokenFormatError, match=r"decrypted content is 12 bytes, above .* of 8"):
        parse_plaintext(b'{"sub": "a"}', 8)


# ---- strict JSON numbers, nesting and invisible characters ----

DEEP = "[" * 100_000


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("NaN", "NaN is not a JSON number"),
        ("[Infinity]", "Infinity is not a JSON number"),
        ('{"exp": -Infinity}', "-Infinity is not a JSON number"),
        ("1e400", "the number 1e400 is out of range"),
    ],
)
def test_loads_json_refuses_numbers_json_cannot_hold(text: str, message: str) -> None:
    with pytest.raises(NumberRangeError, match=message):
        loads_json(text)


def test_loads_json_keeps_big_integers_and_refuses_unclosed_nesting() -> None:
    assert loads_json("[123456789012345678901234567890, 1.5]") == [
        123456789012345678901234567890,
        1.5,
    ]
    with pytest.raises(ValueError):
        loads_json(DEEP)


@pytest.mark.parametrize("levels", [101, 100_000])
def test_loads_json_refuses_deep_nesting_whatever_the_stack(levels: int) -> None:
    with pytest.raises(ValueError, match=r"nested too deeply \(more than 100 levels\)"):
        loads_json("[" * levels + "]" * levels)
    with pytest.raises(ValueError, match="nested too deeply"):
        loads_json('{"a":' * levels + "1" + "}" * levels)


def test_loads_json_accepts_nesting_up_to_the_limit() -> None:
    assert loads_json("[" * 100 + "]" * 100) is not None
    value = loads_json('{"a":' * 99 + "[1]" + "}" * 99)
    for _ in range(99):
        value = value["a"]
    assert value == [1]
    assert loads_json('"[[["') == "[[["


def test_loads_json_reports_a_recursion_error_as_too_deep(monkeypatch: pytest.MonkeyPatch) -> None:
    def overflow(*args: object, **kwargs: object) -> None:
        raise RecursionError

    monkeypatch.setattr("jwtscope.tokens.json.loads", overflow)
    with pytest.raises(ValueError, match="nested too deeply"):
        loads_json("[]")


def test_payload_with_a_non_finite_number_is_named() -> None:
    token = make_token({"alg": "HS256"}, b'{"exp": NaN}')
    parsed = parse_token(token, 65536)
    assert parsed["payload"] is None
    assert "payload looks like JSON but does not parse" in parsed["warnings"]
    head = b64(b'{"alg": "HS256", "n": 1e999}')
    with pytest.raises(TokenFormatError, match="header is not valid JSON: the number 1e999"):
        parse_token(f"{head}.e30.", 65536)


def test_deeply_nested_token_parts_are_refused_cleanly() -> None:
    with pytest.raises(TokenFormatError, match="header is not valid JSON"):
        parse_token(f"{b64(DEEP.encode())}.e30.", 10**7)
    parsed = parse_token(make_token({"alg": "HS256"}, ('{"a":' + DEEP).encode()), 10**7)
    assert parsed["payload"] is None


def test_token_response_document_too_deep_is_left_alone() -> None:
    raw = "{" + '"a":{' * 100_000
    assert extract_token(raw) == raw


@pytest.mark.parametrize(
    ("raw", "clean", "removed"),
    [
        ("abc", "abc", 0),
        ("a\u200bb\u00adc\ufeff", "abc", 3),
        ("\u2060\u200c\u200d\u180e", "", 4),
    ],
)
def test_strip_invisible(raw: str, clean: str, removed: int) -> None:
    assert strip_invisible(raw) == (clean, removed)


def test_prepare_token_reports_what_it_removed(token: str) -> None:
    assert prepare_token(token) == (token, [])
    bare, warnings = prepare_token("Bearer \u200b" + token + "\u200b")
    assert bare == token
    assert warnings == [
        "removed 2 invisible characters (zero width spaces, soft hyphens or byte order "
        "marks) that copying added to the token"
    ]
