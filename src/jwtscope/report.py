"""Time analysis, token state and report building. Pure: never reads the clock.

Schema 2 adds ``encryption``, ``inner``, ``profile``, ``summary`` and ``claim_info``.
For an encrypted token the report describes the token as a whole: ``header`` is the
outer (JWE) header, while the claims, times, status and summary come from the decrypted
claims, and ``signature`` describes the signed (JWS) layer inside, if there is one.
``claims`` always holds the claims exactly as issued.
"""

from collections.abc import Mapping, Sequence
from datetime import datetime, tzinfo
from typing import Any, Final, Literal, TypedDict, TypeGuard

from jwtscope.config import Config, Knowledge, load_knowledge
from jwtscope.profiles import ProfileMatch, match_profile
from jwtscope.summary import ClaimInfo, SummaryRow, build_summary, describe_claims
from jwtscope.timezones import parse_timezone
from jwtscope.tokens import ParsedToken

__all__ = ["parse_timezone"]

SCHEMA_VERSION: Final = 2
ISO_TEXT_NOTE: Final = "ISO 8601 text, not a NumericDate"
NOT_CHECKED: Final = "not checked"
OK: Final = "ok"

_UNITS: Final = (("d", 86400), ("h", 3600), ("min", 60), ("s", 1))
# Moments a token names in its own past. One that lies ahead of this computer's clock by no
# more than the allowance (verify.leeway_seconds) is clock skew, so it reads "just now".
_ISSUE_TIMES: Final = frozenset(("iat", "nbf", "auth_time"))
JUST_NOW: Final = "just now"

State = Literal["active", "expired", "not_yet_valid", "no_expiry", "unknown"]
SignatureState = Literal["not_checked", "verified", "failed"]


class TimeInfo(TypedDict):
    epoch: int | float
    iso: str | None
    relative: str | None
    note: str | None


class TokenStatus(TypedDict):
    """The token's state. ``clock_ahead_seconds`` is how far its iat or nbf lies ahead of
    this computer's clock, when that is within the allowance ``leeway_seconds``."""

    state: State
    seconds_to_expiry: int | None
    clock_ahead_seconds: int | None
    leeway_seconds: int


class SignatureInfo(TypedDict):
    present: bool
    state: SignatureState
    verified: bool
    detail: str
    checks: dict[str, str]
    alg: str | None
    kid: str | None


class VerifyResult(TypedDict):
    """The outcome of a verification: ``detail`` names the key or the reason it failed."""

    verified: bool
    detail: str
    checks: dict[str, str]
    alg: str | None
    kid: str | None


class EncryptionInfo(TypedDict):
    """The encrypted (JWE) layer: its algorithms and whether it was opened."""

    decrypted: bool
    alg: str | None
    enc: str | None
    kid: str | None
    detail: str


class AlgorithmInfo(TypedDict):
    alg: str | None
    enc: str | None
    description: str | None


class InnerInfo(TypedDict):
    """The signed token inside an encrypted one (a nested JWT)."""

    header: dict[str, Any]
    algorithm: AlgorithmInfo


class ProfileInfo(TypedDict):
    """The issuer profile that describes the token. It never decides trust."""

    id: str
    name: str
    captures: dict[str, str]
    notes: list[str]
    verify_hint: str | None


class Report(TypedDict):
    schema_version: int
    kind: str
    header: dict[str, Any]
    algorithm: AlgorithmInfo
    claims: dict[str, Any] | None
    payload_text: str | None
    times: dict[str, TimeInfo]
    status: TokenStatus
    signature: SignatureInfo
    encryption: EncryptionInfo | None
    inner: InnerInfo | None
    profile: ProfileInfo | None
    summary: list[SummaryRow]
    claim_info: dict[str, ClaimInfo]
    warnings: list[str]


def humanize_delta(seconds: int) -> str:
    """Describe a duration with its two largest units, for example ``3 h 12 min``."""
    remaining = abs(int(seconds))
    if remaining == 0:
        return "0 s"
    parts: list[str] = []
    for unit, size in _UNITS:
        count, remaining = divmod(remaining, size)
        if count:
            parts.append(f"{count} {unit}")
    return " ".join(parts[:2])


def _relative(delta: int) -> str:
    if delta == 0:
        return "now"
    return f"in {humanize_delta(delta)}" if delta > 0 else f"{humanize_delta(delta)} ago"


def describe_time(value: int | float, now: datetime, tz: tzinfo) -> TimeInfo | None:
    """Return the absolute and relative form of an epoch value, or None when out of range."""
    try:
        moment = datetime.fromtimestamp(value, tz=tz)
    except (OverflowError, OSError, ValueError):
        return None
    delta = int(value - now.timestamp())
    return TimeInfo(epoch=value, iso=moment.isoformat(), relative=_relative(delta), note=None)


def _is_number(value: object) -> TypeGuard[int | float]:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _from_iso_text(value: str, now: datetime, tz: tzinfo) -> TimeInfo | None:
    """Date an ISO 8601 string such as AD FS 2012 R2's ``auth_time``; None when it is not one."""
    try:
        moment = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    epoch = moment.timestamp()
    info = describe_time(epoch, now, tz)
    return None if info is None else {**info, "note": ISO_TEXT_NOTE}


def _within_allowance(info: TimeInfo, stamp: float, leeway: int) -> bool:
    """True when a dated moment lies ahead of ``stamp`` by no more than ``leeway`` seconds."""
    return info["iso"] is not None and 0 < info["epoch"] - stamp <= leeway


def analyse_times(
    claims: Mapping[str, Any], names: list[str], now: datetime, tz: tzinfo, *, leeway: int = 0
) -> tuple[dict[str, TimeInfo], list[str]]:
    """Describe each configured time claim present in ``claims``. An issue time ahead of
    ``now`` by at most ``leeway`` seconds is clock skew and reads ``just now``."""
    stamp = now.timestamp()
    times: dict[str, TimeInfo] = {}
    warnings: list[str] = []
    for name in names:
        if name not in claims:
            continue
        value = claims[name]
        if isinstance(value, str) and (dated := _from_iso_text(value, now, tz)) is not None:
            times[name] = dated
            continue
        if not _is_number(value):
            warnings.append(f"{name} is not a number ({type(value).__name__}); it cannot be dated")
            continue
        info = describe_time(value, now, tz)
        if info is None:
            warnings.append(
                f"{name} is out of range for a date; it may be in milliseconds instead of seconds"
            )
            times[name] = TimeInfo(epoch=value, iso=None, relative=None, note=None)
            continue
        times[name] = info
    for name in _ISSUE_TIMES & times.keys():
        if _within_allowance(times[name], stamp, leeway):
            times[name] = {**times[name], "relative": JUST_NOW}
    issued = times.get("iat")
    if issued is not None and issued["iso"] is not None and issued["epoch"] > stamp + leeway:
        beyond = f", beyond the {humanize_delta(leeway)} clock allowance" if leeway else ""
        warnings.append(
            f"iat is in the future ({issued['relative']}){beyond}; the issuer's clock may be ahead"
        )
    return times, warnings


def lifetime_text(times: Mapping[str, TimeInfo]) -> str | None:
    """Describe how long the token lives: ``1 h, issued 1 min ago, expires in 59 min``."""
    exp, iat = times.get("exp"), times.get("iat")
    parts: list[str] = []
    if exp and iat and exp["iso"] and iat["iso"] and exp["epoch"] >= iat["epoch"]:
        parts.append(humanize_delta(int(exp["epoch"] - iat["epoch"])))
    if iat and iat["relative"]:
        parts.append(f"issued {iat['relative']}")
    if exp and exp["relative"]:
        word = "expired" if exp["relative"].endswith("ago") else "expires"
        parts.append(f"{word} {exp['relative']}")
    return ", ".join(parts) or None


def _seconds_between(value: int | float, stamp: float) -> int | None:
    """Whole seconds from ``stamp`` to ``value``; None when ``value`` is beyond any date."""
    try:
        return int(value - stamp)
    except (OverflowError, ValueError):
        return None


def clock_ahead(claims: Mapping[str, Any], stamp: float, leeway: int) -> int | None:
    """Whole seconds by which iat or nbf lies ahead of ``stamp``, when within ``leeway``."""
    ahead = [
        int(value - stamp)
        for name in ("iat", "nbf")
        if _is_number(value := claims.get(name)) and 0 < value - stamp <= leeway
    ]
    return max(ahead, default=None)


def token_status(
    claims: Mapping[str, Any] | None, now: datetime, leeway: int = 0
) -> tuple[TokenStatus, list[str]]:
    """Work out whether a token is active, expired, not yet valid or without expiry.

    A not before time at most ``leeway`` seconds ahead is clock skew: the token is valid,
    as every verifier that allows that much skew will find. Expiry is reported as it is.
    """

    def status(state: State, seconds: int | None, ahead: int | None = None) -> TokenStatus:
        return TokenStatus(
            state=state, seconds_to_expiry=seconds, clock_ahead_seconds=ahead, leeway_seconds=leeway
        )

    if claims is None:
        return status("unknown", None), []
    stamp = now.timestamp()
    nbf, exp = claims.get("nbf"), claims.get("exp")
    seconds = _seconds_between(exp, stamp) if _is_number(exp) else None
    if _is_number(nbf) and nbf > stamp + leeway:
        return status("not_yet_valid", seconds), []
    ahead = clock_ahead(claims, stamp, leeway)
    if seconds is not None:
        return status("expired" if seconds <= 0 else "active", seconds, ahead), []
    if "exp" in claims:
        return status("unknown", None, ahead), []
    warning = "token has no exp claim; it never expires on its own"
    return status("no_expiry", None, ahead), [warning]


def describe_algorithm(
    header: Mapping[str, Any], kind: str, glossary: Mapping[str, Mapping[str, str]]
) -> tuple[AlgorithmInfo, list[str]]:
    """Name the algorithm in ``header`` and warn when it is not a registered JOSE algorithm."""
    alg = header.get("alg")
    enc = header.get("enc")
    alg_text = alg if isinstance(alg, str) else None
    enc_text = enc if isinstance(enc, str) else None
    warnings: list[str] = []
    if kind == "jwe":
        alg_desc = glossary.get("jwe_alg", {}).get(alg_text or "")
        enc_desc = glossary.get("jwe_enc", {}).get(enc_text or "")
        parts = [d for d in (alg_desc, enc_desc) if d]
        description = "; ".join(parts) if parts else None
        if alg_text and not alg_desc:
            warnings.append(f"key management algorithm {alg_text!r} is not a registered JWE alg")
        if enc_text and not enc_desc:
            warnings.append(f"content encryption {enc_text!r} is not a registered JWE enc")
    else:
        description = glossary.get("jws", {}).get(alg_text or "")
        if alg_text and not description:
            warnings.append(f"algorithm {alg_text!r} is not a registered JWS algorithm")
    return AlgorithmInfo(alg=alg_text, enc=enc_text, description=description), warnings


UNSIGNED_WARNING: Final = (
    "token is encrypted but not signed; anyone holding the recipient's public key could "
    "have made it"
)
ENCRYPTED_PREFIX: Final = "payload is encrypted (JWE"


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _not_checked(present: bool, detail: str = "not checked") -> SignatureInfo:
    return SignatureInfo(
        present=present,
        state="not_checked",
        verified=False,
        detail=detail,
        checks={},
        alg=None,
        kid=None,
    )


def _profile_info(match: ProfileMatch | None) -> ProfileInfo | None:
    if match is None:
        return None
    return ProfileInfo(
        id=match["id"],
        name=match["name"],
        captures=dict(match["captures"]),
        notes=list(match["notes"]),
        verify_hint=match["verify_hint"],
    )


def _assemble(
    parsed: ParsedToken,
    cfg: Config,
    now: datetime,
    tz: tzinfo,
    knowledge: Knowledge,
    *,
    header: dict[str, Any],
    signed_header: Mapping[str, Any],
    algorithm: AlgorithmInfo,
    signature: SignatureInfo,
    encryption: EncryptionInfo | None,
    inner: InnerInfo | None,
    warnings: list[str],
) -> Report:
    claims = parsed["payload"]
    leeway = cfg["verify"]["leeway_seconds"]
    times: dict[str, TimeInfo] = {}
    if claims is not None:
        times, time_warnings = analyse_times(claims, cfg["time_claims"], now, tz, leeway=leeway)
        warnings.extend(time_warnings)
    status, status_warnings = token_status(claims, now, leeway)
    warnings.extend(status_warnings)
    match = match_profile(knowledge["profiles"], signed_header, claims)
    summary = build_summary(signed_header, claims, match, knowledge, lifetime=lifetime_text(times))
    return Report(
        schema_version=SCHEMA_VERSION,
        kind=parsed["kind"] if encryption is None else "jwe",
        header=header,
        algorithm=algorithm,
        claims=claims,
        payload_text=parsed["payload_text"],
        times=times,
        status=status,
        signature=signature,
        encryption=encryption,
        inner=inner,
        profile=_profile_info(match),
        summary=summary,
        claim_info=describe_claims(claims or {}, knowledge),
        warnings=warnings,
    )


def build_report(
    parsed: ParsedToken,
    cfg: Config,
    now: datetime,
    tz: tzinfo,
    knowledge: Knowledge | None = None,
) -> Report:
    """Build the report for a parsed token at the instant ``now``."""
    known = knowledge if knowledge is not None else load_knowledge(cfg)
    warnings = list(parsed["warnings"])
    header = parsed["header"]
    algorithm, alg_warnings = describe_algorithm(header, parsed["kind"], known["algorithms"])
    warnings.extend(alg_warnings)
    encryption = None
    if parsed["kind"] == "jwe":
        encryption = EncryptionInfo(
            decrypted=False,
            alg=_text(header.get("alg")),
            enc=_text(header.get("enc")),
            kid=_text(header.get("kid")),
            detail="not decrypted",
        )
    return _assemble(
        parsed,
        cfg,
        now,
        tz,
        known,
        header=header,
        signed_header=header,
        algorithm=algorithm,
        signature=_not_checked(parsed["signature_present"]),
        encryption=encryption,
        inner=None,
        warnings=warnings,
    )


def build_decrypted_report(
    outer: ParsedToken,
    content: ParsedToken,
    cfg: Config,
    now: datetime,
    tz: tzinfo,
    knowledge: Knowledge | None = None,
    *,
    nested: bool,
    key_detail: str,
    notes: Sequence[str] = (),
) -> Report:
    """Build the report for a decrypted token.

    ``content`` is the inner signed token of a nested JWT, or the decrypted claims
    when the token was only encrypted. The signature is never reported as verified
    here; :func:`apply_verification` does that once a signature is checked.
    """
    known = knowledge if knowledge is not None else load_knowledge(cfg)
    glossary = known["algorithms"]
    header = outer["header"]
    algorithm, warnings = describe_algorithm(header, "jwe", glossary)
    warnings = [w for w in outer["warnings"] if not w.startswith(ENCRYPTED_PREFIX)] + warnings
    warnings.extend(notes)
    inner = None
    if nested:
        inner_algorithm, inner_warnings = describe_algorithm(content["header"], "jws", glossary)
        inner = InnerInfo(header=content["header"], algorithm=inner_algorithm)
        warnings.extend(content["warnings"] + inner_warnings)
        signature = _not_checked(content["signature_present"])
    else:
        warnings.extend(content["warnings"])
        warnings.append(UNSIGNED_WARNING)
        signature = _not_checked(False, "token is encrypted but not signed")
    encryption = EncryptionInfo(
        decrypted=True,
        alg=_text(header.get("alg")),
        enc=_text(header.get("enc")),
        kid=_text(header.get("kid")),
        detail=f"decrypted with {key_detail}",
    )
    return _assemble(
        content,
        cfg,
        now,
        tz,
        known,
        header=header,
        signed_header=content["header"] if nested else header,
        algorithm=algorithm,
        signature=signature,
        encryption=encryption,
        inner=inner,
        warnings=warnings,
    )


def verification_notes(report: Report, knowledge: Knowledge) -> list[str]:
    """Warnings that depend on how a verification went, from the token's issuer profile.

    A signature that checks out while the issuer was not checked is not enough when the
    issuer signs for many tenants with the same keys (Microsoft Entra ID); a Microsoft Graph
    token fails everywhere except at Graph, and saying so saves a long search.
    """
    inner = report["inner"]
    header = inner["header"] if inner is not None else report["header"]
    match = match_profile(knowledge["profiles"], header, report["claims"])
    if match is None:
        return []
    checks = report["signature"]["checks"]
    notes: list[str] = []
    signature = checks.get("signature", NOT_CHECKED)
    if signature not in (OK, NOT_CHECKED) and match["verify_failure_note"]:
        notes.append(match["verify_failure_note"])
    if signature == OK and checks.get("iss") == NOT_CHECKED and match["unpinned_issuer_warning"]:
        notes.append(match["unpinned_issuer_warning"])
    return notes


def apply_verification(report: Report, result: VerifyResult) -> Report:
    """Return a copy of ``report`` that carries the outcome of a verification."""
    signature = SignatureInfo(
        present=report["signature"]["present"],
        state="verified" if result["verified"] else "failed",
        verified=result["verified"],
        detail=result["detail"],
        checks=dict(result["checks"]),
        alg=result["alg"],
        kid=result["kid"],
    )
    return {**report, "signature": signature}
