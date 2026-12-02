"""Claim requirements: ``NAME`` (present), ``NAME=TEXT`` (equal, or a member) and
``NAME:=JSON`` (equal as JSON).

Shared by ``--require-claim``, ``verify.required_claims`` and the MCP tools. It needs no
cryptography, so configuration can validate requirements in the base install.
"""

from typing import Any, Literal, TypedDict

from jwtscope.errors import ConfigError
from jwtscope.tokens import loads_json


class ClaimRequirement(TypedDict):
    """A claim the token must carry: present, equal to (or containing) text, or equal JSON."""

    name: str
    mode: Literal["present", "equals", "json"]
    value: Any


def split_assignment(text: str) -> tuple[str, str, bool] | None:
    """Split ``NAME=TEXT`` or ``NAME:=JSON`` at the first ``=``.

    Returns ``(name, value, is_json)``, or None when there is no ``=``. Names are never
    split on dots, so ``extn.dept`` and URI claim names stay whole.
    """
    index = text.find("=")
    if index < 0:
        return None
    is_json = index > 0 and text[index - 1] == ":"
    name = text[: index - 1] if is_json else text[:index]
    return name, text[index + 1 :], is_json


def parse_requirement(text: str) -> ClaimRequirement:
    """Parse ``NAME``, ``NAME=TEXT`` or ``NAME:=JSON`` into a requirement."""
    parts = split_assignment(text)
    if parts is None:
        name = text.strip()
        if not name:
            raise ConfigError("a claim requirement needs a claim name")
        return ClaimRequirement(name=name, mode="present", value=None)
    name, value, is_json = parts
    if not name:
        raise ConfigError(f"claim requirement {text!r} has no claim name before the =")
    if not is_json:
        return ClaimRequirement(name=name, mode="equals", value=value)
    try:
        parsed = loads_json(value)
    except ValueError:
        raise ConfigError(
            f"claim requirement {name}:= needs a JSON value, for example {name}:=true"
        ) from None
    return ClaimRequirement(name=name, mode="json", value=parsed)
