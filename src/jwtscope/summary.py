"""The Summary rows and the per claim information of a report.

Everything here is driven by data: claim labels, value descriptions, issuer profiles and
the summary claims of ``profiles.yaml``. Nothing is specific to one identity provider, and
claims are never dropped, reordered or retyped.
"""

from collections.abc import Mapping, Sequence
from typing import Any, Final, TypedDict

from jwtscope.config import Knowledge, value_key
from jwtscope.profiles import ProfileMatch, first_kind

SOURCE_PACKAGED: Final = "jwtscope"
SOURCE_CONFIGURATION: Final = "configuration"
DEFAULT_KIND: Final = "token"
VERIFY_LABEL: Final = "Verify with"


class SummaryRow(TypedDict):
    label: str
    text: str


class ClaimInfo(TypedDict):
    """What is known about one claim: its label, where the label came from, and its value."""

    label: str | None
    known: bool
    value_note: str | None
    source: str | None


def _is_scalar(value: object) -> bool:
    return isinstance(value, str | int | float | bool)


def describe_value(name: str, value: Any, knowledge: Knowledge) -> str | None:
    """Describe a claim value from the value tables, or None when nothing is known."""
    table = knowledge["claim_values"].get(name)
    if not table:
        return None
    if isinstance(value, list):
        notes = [table[value_key(v)] for v in value if _is_scalar(v) and value_key(v) in table]
        return ", ".join(dict.fromkeys(notes)) or None
    return table.get(value_key(value)) if _is_scalar(value) else None


def describe_claims(claims: Mapping[str, Any], knowledge: Knowledge) -> dict[str, ClaimInfo]:
    """Label every claim and describe its value; claims nobody knows are custom claims."""
    info: dict[str, ClaimInfo] = {}
    for name, value in claims.items():
        custom = knowledge["custom_labels"].get(name)
        packaged = knowledge["claim_labels"].get(name)
        label = custom or packaged
        if custom:
            source: str | None = SOURCE_CONFIGURATION
        else:
            source = SOURCE_PACKAGED if packaged else None
        info[name] = ClaimInfo(
            label=label,
            known=label is not None,
            value_note=describe_value(name, value, knowledge),
            source=source,
        )
    return info


def _text(value: Any) -> str | None:
    """A short text form: text as is, a list of values joined with commas."""
    if isinstance(value, str):
        return value or None
    if isinstance(value, list) and value and all(_is_scalar(v) for v in value):
        return ", ".join(str(v) for v in value)
    if _is_scalar(value):
        return str(value)
    return None


def _items(value: Any) -> list[str]:
    """The members of a list claim, or the words of a space separated one such as ``scp``."""
    if isinstance(value, list):
        return [str(v) for v in value if _is_scalar(v)]
    if isinstance(value, str):
        return value.split()
    return []


def _first(claims: Mapping[str, Any], names: Sequence[str]) -> tuple[str, Any] | None:
    for name in names:
        value = claims.get(name)
        if value not in (None, "", []):
            return name, value
    return None


def _described(found: tuple[str, Any] | None, knowledge: Knowledge) -> str | None:
    if found is None:
        return None
    name, value = found
    return describe_value(name, value, knowledge) or _text(value)


def _user(claims: Mapping[str, Any], knowledge: Knowledge) -> str | None:
    wanted = knowledge["summary_claims"]
    found = _first(claims, wanted["user"])
    user = _text(found[1]) if found else None
    if user is None:
        return None
    details = (_text(claims.get(name)) for name in wanted["user_detail"])
    detail = next((d for d in details if d and d != user), None)
    if detail:
        user = f"{user} ({detail})"
    method = _described(_first(claims, wanted["user_method"]), knowledge)
    return f"{user}, signed in with {method}" if method else user


def _client(claims: Mapping[str, Any], knowledge: Knowledge) -> str | None:
    wanted = knowledge["summary_claims"]
    found = _first(claims, wanted["client"])
    client = _text(found[1]) if found else None
    if client is None:
        return None
    method = _described(_first(claims, wanted["client_method"]), knowledge)
    return f"{client}, client authentication: {method}" if method else client


def _granted(claims: Mapping[str, Any], knowledge: Knowledge) -> str | None:
    parts: list[str] = []
    for label, names in knowledge["summary_claims"]["granted"].items():
        found = _first(claims, names)
        items = _items(found[1]) if found else []
        if items:
            parts.append(f"{label} {', '.join(items)}")
    return "; ".join(parts) or None


def _token(
    header: Mapping[str, Any],
    claims: Mapping[str, Any],
    match: ProfileMatch | None,
    knowledge: Knowledge,
) -> str | None:
    """What kind of token it is and for whom; None when neither is known."""
    kind = (match["token_kind"] if match else None) or first_kind(
        knowledge["token_kinds"], header, claims
    )
    audience = (match["audience"] if match else None) or _text(claims.get("aud"))
    if audience:
        return f"{kind or DEFAULT_KIND} for {audience}"
    return kind


def build_summary(
    header: Mapping[str, Any],
    claims: Mapping[str, Any] | None,
    match: ProfileMatch | None,
    knowledge: Knowledge,
    *,
    lifetime: str | None,
) -> list[SummaryRow]:
    """The Summary rows for a token whose claims are readable; empty otherwise."""
    if claims is None:
        return []
    issuer = match["issuer"] if match else None
    raw_issuer = claims.get("iss")
    rows = [
        ("Issuer", issuer or (raw_issuer if isinstance(raw_issuer, str) else None)),
        ("Token", _token(header, claims, match, knowledge)),
        ("User", _user(claims, knowledge)),
        ("Client", _client(claims, knowledge)),
        ("Granted", _granted(claims, knowledge)),
        ("Lifetime", lifetime),
        *(("Note", note) for note in (match["notes"] if match else [])),
        (VERIFY_LABEL, match["verify_hint"] if match else None),
    ]
    return [SummaryRow(label=label, text=text) for label, text in rows if text]
