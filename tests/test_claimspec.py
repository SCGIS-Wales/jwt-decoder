import re

import pytest

from jwtscope.claimspec import ClaimRequirement, parse_requirement, split_assignment
from jwtscope.errors import ConfigError

DEEP = "[" * 100_000


@pytest.mark.parametrize(
    ("text", "parts"),
    [
        ("tid", None),
        ("scp=orders.read", ("scp", "orders.read", False)),
        ("acct:=0", ("acct", "0", True)),
        ("extn.dept=sales", ("extn.dept", "sales", False)),
        ("a=b=c", ("a", "b=c", False)),
        (
            "http://schemas.example.com/claims/x=y",
            ("http://schemas.example.com/claims/x", "y", False),
        ),
        ("=x", ("", "x", False)),
        (":=1", ("", "1", True)),
    ],
)
def test_split_assignment(text: str, parts: tuple[str, str, bool] | None) -> None:
    assert split_assignment(text) == parts


@pytest.mark.parametrize(
    ("text", "requirement"),
    [
        ("tid", ClaimRequirement(name="tid", mode="present", value=None)),
        ("  tid  ", ClaimRequirement(name="tid", mode="present", value=None)),
        ("scp=orders.read", ClaimRequirement(name="scp", mode="equals", value="orders.read")),
        ("ver=1.0", ClaimRequirement(name="ver", mode="equals", value="1.0")),
        ("acct:=0", ClaimRequirement(name="acct", mode="json", value=0)),
        ('roles:=["Admin"]', ClaimRequirement(name="roles", mode="json", value=["Admin"])),
        ("mfa:=true", ClaimRequirement(name="mfa", mode="json", value=True)),
    ],
)
def test_parse_requirement(text: str, requirement: ClaimRequirement) -> None:
    assert parse_requirement(text) == requirement


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "a claim requirement needs a claim name"),
        ("   ", "a claim requirement needs a claim name"),
        ("=x", "claim requirement '=x' has no claim name before the ="),
        (":=1", "claim requirement ':=1' has no claim name before the ="),
        ("acct:=", "claim requirement acct:= needs a JSON value, for example acct:=true"),
        ("acct:=[1", "acct:= needs a JSON value"),
        ("acct:=NaN", "acct:= needs a JSON value"),
        ("acct:=1e400", "acct:= needs a JSON value"),
        ("acct:=" + DEEP, "acct:= needs a JSON value"),
    ],
)
def test_parse_requirement_refuses(text: str, message: str) -> None:
    with pytest.raises(ConfigError, match=re.escape(message)):
        parse_requirement(text)
