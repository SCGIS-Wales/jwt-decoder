import pytest

from jwtscope.redact import REDACTED, redact

from .conftest import make_token


def test_compact_jws_is_redacted(token: str) -> None:
    text = f"Got unexpected extra argument ({token})"
    assert redact(text) == f"Got unexpected extra argument ({REDACTED})"


def test_jwe_shape_is_redacted() -> None:
    head = make_token({"alg": "RSA-OAEP", "enc": "A256GCM"}, {}).split(".")[0]
    jwe = f"{head}.ZW5jcnlwdGVka2V5.aXY.Y2lwaGVydGV4dA.dGFn"
    assert redact(f"x {jwe} y") == f"x {REDACTED} y"


def test_token_with_an_empty_signature_is_redacted() -> None:
    assert redact(make_token({"alg": "none"}, {"sub": "a"}, signature="")) == REDACTED


def test_long_base64_runs_are_redacted() -> None:
    run = "Ab3+/" * 20
    assert redact(f"secret {run}== end") == f"secret {REDACTED} end"
    assert redact("x" * 99) == "x" * 99


@pytest.mark.parametrize(
    "text",
    [
        "https://login.microsoftonline.com/common/v2.0",
        "jwtscope 1.0.0",
        "keys/public.pem",
        "enterprise.registration.windows.net",
        "unknown command 'verfy'; did you mean 'verify'?",
    ],
)
def test_ordinary_text_is_kept(text: str) -> None:
    assert redact(text) == text
