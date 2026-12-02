"""Issuer profiles: recognise who issued a token and what to say about it.

Profiles are data: the packaged ``profiles.yaml`` and the ``profiles`` list of the
configuration, which is tried first. They only describe a token; nothing here decides
whether a token is trusted. The comment at the top of ``profiles.yaml`` explains the
rule language.
"""

import functools
import re
from collections.abc import Mapping, Sequence
from importlib import resources
from typing import Any, Final, TypedDict, cast

import yaml

from jwtscope.errors import ConfigError

TARGETS: Final = ("claim", "header")
TESTS: Final = ("present", "equals", "one_of", "pattern", "contains")
_RULE_KEYS: Final = frozenset((*TARGETS, *TESTS, "ignore_case"))
_CONDITION_KEYS: Final = ("match", "any_of")
_PROFILE_KEYS: Final = frozenset(
    (
        "id",
        "name",
        "match",
        "any_of",
        "capture",
        "issuer_text",
        "audience",
        "token_kinds",
        "notes",
        "verify_hint",
        "verify_failure_note",
        "tenant_issuers",
        "warn_unpinned_issuer",
    )
)
_TEXT_KEYS: Final = ("issuer_text", "verify_hint", "verify_failure_note", "warn_unpinned_issuer")
_PLACEHOLDER: Final = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_MISSING: Final = object()

Profile = Mapping[str, Any]
Captures = dict[str, str]

TENANT_ID: Final = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE
)


class ProfileMatch(TypedDict):
    """The profile that describes a token, with its text filled in from the token."""

    id: str
    name: str
    captures: dict[str, str]
    issuer: str | None
    audience: str | None
    token_kind: str | None
    notes: list[str]
    verify_hint: str | None
    verify_failure_note: str | None
    unpinned_issuer_warning: str | None


# Validation -------------------------------------------------------------------------------


def _fail(where: str, problem: str) -> ConfigError:
    return ConfigError(f"{where} {problem}")


def _is_scalar(value: object) -> bool:
    return isinstance(value, str | int | float | bool)


def _check_rule(rule: object, where: str) -> None:
    if not isinstance(rule, Mapping):
        raise _fail(where, "must be a mapping such as {claim: iss, pattern: '...'}")
    unknown = sorted(set(rule) - _RULE_KEYS)
    if unknown:
        raise _fail(where, f"has unknown keys: {', '.join(map(str, unknown))}")
    targets = [t for t in TARGETS if t in rule]
    if len(targets) != 1 or not isinstance(rule[targets[0]], str) or not rule[targets[0]]:
        raise _fail(where, "must name exactly one claim or header member")
    tests = [t for t in TESTS if t in rule]
    if len(tests) != 1:
        raise _fail(where, f"must have exactly one test: {', '.join(TESTS)}")
    test, value = tests[0], rule[tests[0]]
    if test == "present" and not isinstance(value, bool):
        raise _fail(where, "present must be true or false")
    if test == "equals" and not _is_scalar(value):
        raise _fail(where, "equals must be text, a number or true or false")
    if test == "one_of" and not (
        isinstance(value, list) and value and all(_is_scalar(v) for v in value)
    ):
        raise _fail(where, "one_of must be a non-empty list of values")
    if test in ("pattern", "contains") and not isinstance(value, str):
        raise _fail(where, f"{test} must be text")
    if test == "pattern":
        try:
            re.compile(value)
        except re.error as exc:
            raise _fail(where, f"pattern is not a valid regular expression: {exc}") from None
    if not isinstance(rule.get("ignore_case", False), bool):
        raise _fail(where, "ignore_case must be true or false")


def _check_rules(rules: object, where: str) -> None:
    if not isinstance(rules, list):
        raise _fail(where, "must be a list of rules")
    for index, rule in enumerate(rules):
        _check_rule(rule, f"{where}[{index}]")


def _check_conditions(entry: Mapping[str, Any], where: str, *, required: bool) -> None:
    for key in _CONDITION_KEYS:
        if key in entry:
            _check_rules(entry[key], f"{where}.{key}")
    if required and not any(entry.get(key) for key in _CONDITION_KEYS):
        raise _fail(where, "needs match or any_of rules")


def _check_text(value: object, where: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise _fail(where, "must be text")


def _check_entries(entries: object, where: str, *, plain_text: bool) -> None:
    """Check ``token_kinds`` or ``notes``: text with optional conditions."""
    if not isinstance(entries, list):
        raise _fail(where, "must be a list")
    for index, entry in enumerate(entries):
        place = f"{where}[{index}]"
        if plain_text and isinstance(entry, str):
            _check_text(entry, place)
            continue
        if not isinstance(entry, Mapping) or "text" not in entry:
            raise _fail(place, "must have text")
        unknown = sorted(set(entry) - {"text", *_CONDITION_KEYS})
        if unknown:
            raise _fail(place, f"has unknown keys: {', '.join(map(str, unknown))}")
        _check_text(entry["text"], f"{place}.text")
        _check_conditions(entry, place, required=not plain_text)


def check_profile(profile: object, where: str) -> None:
    """Raise :class:`ConfigError` naming the first problem in one profile."""
    if not isinstance(profile, Mapping):
        raise _fail(where, "must be a mapping")
    unknown = sorted(set(profile) - _PROFILE_KEYS)
    if unknown:
        raise _fail(where, f"has unknown keys: {', '.join(map(str, unknown))}")
    for key in ("id", "name"):
        if key not in profile:
            raise _fail(where, f"needs {key}")
        _check_text(profile[key], f"{where}.{key}")
    _check_conditions(profile, where, required=True)
    if "capture" in profile:
        _check_rules(profile["capture"], f"{where}.capture")
    for key in _TEXT_KEYS:
        if key in profile:
            _check_text(profile[key], f"{where}.{key}")
    audience = profile.get("audience")
    if audience is not None:
        if not isinstance(audience, Mapping) or set(audience) != {"pattern", "text"}:
            raise _fail(f"{where}.audience", "must have exactly pattern and text")
        _check_rule({"claim": "aud", "pattern": audience["pattern"]}, f"{where}.audience")
        _check_text(audience["text"], f"{where}.audience.text")
    if "token_kinds" in profile:
        _check_entries(profile["token_kinds"], f"{where}.token_kinds", plain_text=False)
    if "notes" in profile:
        _check_entries(profile["notes"], f"{where}.notes", plain_text=True)
    issuers = profile.get("tenant_issuers", [])
    if not isinstance(issuers, list) or not all(
        isinstance(i, str) and "{tenant}" in i for i in issuers
    ):
        raise _fail(f"{where}.tenant_issuers", "must be a list of text containing {tenant}")


def check_profiles(profiles: object, where: str = "profiles") -> None:
    """Raise :class:`ConfigError` for the first problem in a list of profiles."""
    if not isinstance(profiles, list):
        raise _fail(where, "must be a list of profiles")
    seen: set[str] = set()
    for index, profile in enumerate(profiles):
        check_profile(profile, f"{where}[{index}]")
        identifier = cast(Profile, profile)["id"]
        if identifier in seen:
            raise _fail(f"{where}[{index}].id", f"repeats {identifier!r}")
        seen.add(identifier)


# Packaged data ------------------------------------------------------------------------------


@functools.cache
def _packaged() -> Mapping[str, Any]:
    text = resources.files("jwtscope").joinpath("profiles.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    check_profiles(data["profiles"], "profiles.yaml profiles")
    _check_entries(data["token_kinds"], "profiles.yaml token_kinds", plain_text=False)
    return cast(Mapping[str, Any], data)


def load_profiles(extra: Sequence[Profile] = ()) -> list[Profile]:
    """Return the profiles to try: ``extra`` (from configuration) first, then the packaged ones.

    The packaged profiles are shared; treat them as read only.
    """
    return [*extra, *_packaged()["profiles"]]


def load_summary_claims() -> Mapping[str, Any]:
    """Return the claims that feed each Summary row (read only)."""
    return cast(Mapping[str, Any], _packaged()["summary_claims"])


def load_token_kinds() -> list[Mapping[str, Any]]:
    """Return the generic token kind rules (read only)."""
    return cast(list[Mapping[str, Any]], _packaged()["token_kinds"])


# Matching -----------------------------------------------------------------------------------


def _value(
    rule: Mapping[str, Any], header: Mapping[str, Any], claims: Mapping[str, Any] | None
) -> Any:
    if "header" in rule:
        return header.get(rule["header"], _MISSING)
    return _MISSING if claims is None else claims.get(rule["claim"], _MISSING)


def _same(actual: object, expected: object, ignore_case: bool) -> bool:
    if isinstance(actual, str) and isinstance(expected, str):
        return actual.casefold() == expected.casefold() if ignore_case else actual == expected
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    return actual == expected


def rule_holds(
    rule: Mapping[str, Any], header: Mapping[str, Any], claims: Mapping[str, Any] | None
) -> Captures | None:
    """Return the captures of ``rule`` when it holds for the token, else None."""
    value = _value(rule, header, claims)
    if "present" in rule:
        return {} if (value is not _MISSING) is rule["present"] else None
    if value is _MISSING:
        return None
    members = value if isinstance(value, list) else [value]
    ignore_case = bool(rule.get("ignore_case", False))
    if "equals" in rule:
        return {} if any(_same(m, rule["equals"], ignore_case) for m in members) else None
    if "one_of" in rule:
        options = rule["one_of"]
        return {} if any(_same(m, o, ignore_case) for m in members for o in options) else None
    if "contains" in rule:
        words = [w for m in members if isinstance(m, str) for w in (m.split() or [m])]
        if not isinstance(value, list):
            members = words
        return {} if any(_same(m, rule["contains"], ignore_case) for m in members) else None
    flags = re.IGNORECASE if ignore_case else 0
    for member in members:
        if isinstance(member, str):
            found = re.fullmatch(rule["pattern"], member, flags)
            if found is not None:
                return {k: v for k, v in found.groupdict().items() if v is not None}
    return None


def conditions_hold(
    entry: Mapping[str, Any], header: Mapping[str, Any], claims: Mapping[str, Any] | None
) -> Captures | None:
    """Every ``match`` rule holds and, when ``any_of`` is given, one of those holds."""
    captures: Captures = {}
    for rule in entry.get("match", []):
        found = rule_holds(rule, header, claims)
        if found is None:
            return None
        captures = {**found, **captures}
    alternatives = entry.get("any_of", [])
    if not alternatives:
        return captures
    for rule in alternatives:
        found = rule_holds(rule, header, claims)
        if found is not None:
            return {**found, **captures}
    return None


def fill(template: str, captures: Mapping[str, str]) -> str | None:
    """Replace ``{name}`` placeholders; None when a placeholder has no value."""
    missing = [name for name in _PLACEHOLDER.findall(template) if name not in captures]
    if missing:
        return None
    return _PLACEHOLDER.sub(lambda m: captures[m.group(1)], template)


def first_kind(
    kinds: Sequence[Mapping[str, Any]],
    header: Mapping[str, Any],
    claims: Mapping[str, Any] | None,
    captures: Mapping[str, str] | None = None,
) -> str | None:
    """Return the text of the first token kind whose conditions hold."""
    for kind in kinds:
        found = conditions_hold(kind, header, claims)
        if found is not None:
            return fill(kind["text"], {**found, **(captures or {})})
    return None


def _notes(
    profile: Profile,
    captures: Mapping[str, str],
    header: Mapping[str, Any],
    claims: Mapping[str, Any] | None,
) -> list[str]:
    notes: list[str] = []
    for note in profile.get("notes", []):
        if isinstance(note, str):
            text = fill(note, captures)
        else:
            found = conditions_hold(note, header, claims)
            text = None if found is None else fill(note["text"], {**found, **captures})
        if text is not None and text not in notes:
            notes.append(text)
    return notes


def _audience(
    profile: Profile, captures: Mapping[str, str], claims: Mapping[str, Any] | None
) -> str | None:
    spec = profile.get("audience")
    if spec is None:
        return None
    found = rule_holds({"claim": "aud", "pattern": spec["pattern"]}, {}, claims)
    return None if found is None else fill(spec["text"], {**found, **captures})


def _text(profile: Profile, key: str, captures: Mapping[str, str]) -> str | None:
    template = profile.get(key)
    return None if template is None else fill(template, captures)


def describe(
    profile: Profile,
    captures: Captures,
    header: Mapping[str, Any],
    claims: Mapping[str, Any] | None,
) -> ProfileMatch:
    """Fill in a profile's text for one token."""
    for rule in profile.get("capture", []):
        for name, value in (rule_holds(rule, header, claims) or {}).items():
            captures.setdefault(name, value)
    return ProfileMatch(
        id=profile["id"],
        name=profile["name"],
        captures=captures,
        issuer=_text(profile, "issuer_text", captures),
        audience=_audience(profile, captures, claims),
        token_kind=first_kind(profile.get("token_kinds", []), header, claims, captures),
        notes=_notes(profile, captures, header, claims),
        verify_hint=_text(profile, "verify_hint", captures),
        verify_failure_note=_text(profile, "verify_failure_note", captures),
        unpinned_issuer_warning=_text(profile, "warn_unpinned_issuer", captures),
    )


def match_profile(
    profiles: Sequence[Profile], header: Mapping[str, Any], claims: Mapping[str, Any] | None
) -> ProfileMatch | None:
    """Return the first profile that matches the token, described, or None."""
    for profile in profiles:
        captures = conditions_hold(profile, header, claims)
        if captures is not None:
            return describe(profile, captures, header, claims)
    return None


def tenant_id(text: str) -> str:
    """A Microsoft Entra tenant ID in lower case; ValueError explains what one looks like."""
    value = text.strip()
    if not TENANT_ID.fullmatch(value):
        raise ValueError(
            f"{text!r} is not a tenant ID: use the Directory (tenant) ID, a GUID such as "
            "00000000-0000-0000-0000-000000000000, not a domain name"
        )
    return value.lower()


def issuers_for_tenant(profiles: Sequence[Profile], tenant: str) -> list[str]:
    """Every issuer that the profiles name for ``tenant`` (for ``--tenant``)."""
    issuers: list[str] = []
    for profile in profiles:
        for template in profile.get("tenant_issuers", []):
            issuer = fill(template, {"tenant": tenant})
            if issuer is not None and issuer not in issuers:
                issuers.append(issuer)
    return issuers
