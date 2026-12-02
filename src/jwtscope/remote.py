"""Keys from OpenID Connect discovery or a JWKS URL, with a cache on disk.

The URL always comes from the user, never from a token. The cache holds public documents
only: the issuer and key set location of a discovery document, and key sets that carry no
private or symmetric key material. Its files can be read only by their owner, and a file
that another user could have written is ignored.
"""

import contextlib
import hashlib
import json
import os
import sys
import tempfile
import time
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final, TypedDict, cast
from urllib.parse import urlsplit

from jwtscope.config import Config, FetchConfig
from jwtscope.constants import APP_NAME, ENV_CACHE_DIR
from jwtscope.errors import FetchError, KeyMaterialError
from jwtscope.fetch import build_opener, check_url, context_from_env, fetch_json
from jwtscope.keys import KeySet
from jwtscope.report import humanize_delta
from jwtscope.tokens import loads_json

DISCOVERY_PATH: Final = "/.well-known/openid-configuration"
TENANT_PLACEHOLDER: Final = "{tenantid}"
MULTI_TENANT_SEGMENTS: Final = ("common", "organizations", "consumers")
SECRET_MEMBERS: Final = ("d", "p", "q", "dp", "dq", "qi", "oth", "priv", "k")
DISCOVERY_MEMBERS: Final = ("issuer", "jwks_uri", "access_token_issuer")
CACHE_DIR_MODE: Final = 0o700
_CACHE_OVERHEAD_BYTES: Final = 4096


class Fetcher(TypedDict):
    """What every fetch needs, gathered once per command."""

    settings: FetchConfig
    max_bytes: int
    cache_dir: Path | None
    opener: urllib.request.OpenerDirector
    clock: Callable[[], float]
    sleep: Callable[[float], None]


class CacheEntry(TypedDict):
    url: str
    fetched_at: float
    ttl: int
    document: dict[str, Any]


class Discovery(TypedDict):
    """The parts of an OpenID Connect discovery document that verification uses."""

    issuer: str
    jwks_uri: str
    access_token_issuer: str | None
    templated: bool


def default_cache_dir(env: Mapping[str, str], platform: str = sys.platform) -> Path | None:
    """The per user cache folder (``JWTSCOPE_CACHE_DIR`` overrides it); None without a home."""
    override = env.get(ENV_CACHE_DIR, "").strip()
    if override:
        return Path(override).expanduser()
    try:
        home = Path.home()
    except RuntimeError:
        return None
    if platform == "win32":
        local = env.get("LOCALAPPDATA", "").strip()
        return (Path(local) if local else home / "AppData" / "Local") / APP_NAME / "Cache"
    if platform == "darwin":
        return home / "Library" / "Caches" / APP_NAME
    xdg = env.get("XDG_CACHE_HOME", "").strip()
    return (Path(xdg) if xdg else home / ".cache") / APP_NAME


def make_fetcher(
    cfg: Config,
    env: Mapping[str, str],
    *,
    opener: urllib.request.OpenerDirector | None = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> Fetcher:
    """A fetcher for ``cfg`` that trusts the operating system's roots, or ``SSL_CERT_FILE``."""
    return Fetcher(
        settings=cfg["fetch"],
        max_bytes=cfg["limits"]["max_fetch_bytes"],
        cache_dir=default_cache_dir(env),
        opener=opener or build_opener(context_from_env(env)),
        clock=clock,
        sleep=sleep,
    )


def cache_file(cache_dir: Path, url: str) -> Path:
    """The cache file for ``url``: named by a hash, so a URL never becomes a path."""
    return cache_dir / f"{hashlib.sha256(url.encode('utf-8')).hexdigest()[:32]}.json"


def _owned_privately(path: Path) -> bool:
    """True unless another user owns ``path`` or could have written it (POSIX only)."""
    if os.name != "posix":
        return True
    info = path.stat()
    return info.st_uid == os.getuid() and not info.st_mode & 0o022


def read_cache(path: Path, url: str, max_bytes: int) -> CacheEntry | None:
    """The cached copy of ``url``, or None when there is none that can be trusted."""
    try:
        if not _owned_privately(path):
            return None
        with path.open("rb") as stream:
            entry = loads_json(stream.read(max_bytes + _CACHE_OVERHEAD_BYTES))
    except (OSError, ValueError):
        return None
    valid = (
        isinstance(entry, dict)
        and entry.get("url") == url
        and isinstance(entry.get("document"), dict)
        and isinstance(entry.get("fetched_at"), int | float)
        and not isinstance(entry.get("fetched_at"), bool)
        and isinstance(entry.get("ttl"), int)
        and not isinstance(entry.get("ttl"), bool)
    )
    return cast(CacheEntry, entry) if valid else None


def write_cache(path: Path, entry: CacheEntry) -> str | None:
    """Write ``entry`` atomically, readable only by its owner; a warning when that fails."""
    try:
        path.parent.mkdir(mode=CACHE_DIR_MODE, parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(dir=path.parent, prefix=".", suffix=".tmp")
        temporary = Path(name)
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(entry, stream, ensure_ascii=False)
            temporary.replace(path)
        except BaseException:
            with contextlib.suppress(OSError):
                temporary.unlink()
            raise
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        return f"could not cache {entry['url']} in {path.parent}: {reason}"
    return None


def cached_document(
    url: str,
    fetcher: Fetcher,
    *,
    refresh: bool = False,
    check: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], list[str], float]:
    """Return ``(document, warnings, fetched_at)`` for ``url``: from the cache while it is
    fresh, otherwise fetched and checked with ``check``. When fetching fails, a cached copy
    up to ``fetch.max_stale_seconds`` old is used with a warning."""
    path = cache_file(fetcher["cache_dir"], url) if fetcher["cache_dir"] else None
    entry = read_cache(path, url, fetcher["max_bytes"]) if path else None
    now = fetcher["clock"]()
    age = now - entry["fetched_at"] if entry else 0.0
    if entry is not None and not refresh and 0 <= age < entry["ttl"]:
        return entry["document"], [], entry["fetched_at"]
    try:
        fetched = fetch_json(
            url,
            fetcher["settings"],
            max_bytes=fetcher["max_bytes"],
            opener=fetcher["opener"],
            sleep=fetcher["sleep"],
            clock=fetcher["clock"],
        )
    except FetchError as exc:
        if entry is not None and 0 <= age <= fetcher["settings"]["max_stale_seconds"]:
            note = f"{exc}; using the copy fetched {humanize_delta(int(age))} ago"
            return entry["document"], [note], entry["fetched_at"]
        raise
    document = check(fetched["document"], url) if check else fetched["document"]
    configured = fetcher["settings"]["cache_ttl_seconds"]
    served = fetched["max_age"]
    ttl = configured if served is None else min(served, configured)
    warnings: list[str] = []
    if path is not None and ttl > 0:
        problem = write_cache(path, CacheEntry(url=url, fetched_at=now, ttl=ttl, document=document))
        warnings.extend([problem] if problem else [])
    return document, warnings, now


def issuer_and_discovery_url(issuer_url: str) -> tuple[str, str]:
    """The issuer URL and its discovery document URL; the full discovery URL is accepted."""
    text = issuer_url.strip()
    try:
        check_url(text)
    except ValueError as exc:
        raise FetchError(str(exc)) from None
    issuer = text.removesuffix(DISCOVERY_PATH)
    return issuer, issuer.rstrip("/") + DISCOVERY_PATH


def _same_issuer(declared: str, expected: str) -> bool:
    return declared.rstrip("/") == expected.rstrip("/")


def issuer_template_matches(declared: str, expected: str) -> bool:
    """True for a multi tenant Microsoft Entra ID document: ``.../common/v2.0`` names the
    issuer ``.../{tenantid}/v2.0``, which proves only the form of a tenant's issuer."""
    return TENANT_PLACEHOLDER in declared and any(
        _same_issuer(declared.replace(TENANT_PLACEHOLDER, segment), expected)
        for segment in MULTI_TENANT_SEGMENTS
    )


def discovery_members(document: dict[str, Any], url: str) -> dict[str, Any]:
    """Keep the members verification uses, after checking them."""
    issuer = document.get("issuer")
    if not isinstance(issuer, str) or not issuer:
        raise FetchError(f"{url} is not a discovery document: it names no issuer")
    jwks_uri = document.get("jwks_uri")
    try:
        check_url(jwks_uri if isinstance(jwks_uri, str) else "")
    except ValueError:
        raise FetchError(f"{url} names no HTTPS jwks_uri") from None
    token_issuer = document.get("access_token_issuer")
    if token_issuer is not None and not isinstance(token_issuer, str):
        raise FetchError(f"{url} has an access_token_issuer that is not text")
    return {name: document[name] for name in DISCOVERY_MEMBERS if name in document}


def discover(issuer_url: str, fetcher: Fetcher) -> tuple[Discovery, list[str]]:
    """Read an issuer's discovery document. Its ``issuer`` must equal ``issuer_url``, as
    OpenID Connect Discovery 1.0 section 4.3 requires, or be the Microsoft Entra ID
    ``{tenantid}`` template of a ``common``, ``organizations`` or ``consumers`` URL."""
    expected, url = issuer_and_discovery_url(issuer_url)
    document, warnings, _ = cached_document(url, fetcher, check=discovery_members)
    declared = str(document["issuer"])
    templated = issuer_template_matches(declared, expected)
    if not templated and not _same_issuer(declared, expected):
        raise FetchError(
            f"the discovery document of {expected} names the issuer {declared}, and OpenID "
            "Connect Discovery requires them to match; to use its keys anyway, pass its "
            f"jwks_uri {document['jwks_uri']} to --jwks-url and pin the issuer with --iss or "
            "--tenant"
        )
    found = Discovery(
        issuer=declared,
        jwks_uri=str(document["jwks_uri"]),
        access_token_issuer=document.get("access_token_issuer") or None,
        templated=templated,
    )
    return found, warnings


def pinned_issuers(discovery: Discovery) -> list[str]:
    """The issuers a discovery document vouches for: its ``issuer`` and, for AD FS, its
    ``access_token_issuer``; none for a ``{tenantid}`` template, which pins no tenant."""
    if discovery["templated"]:
        return []
    named = (discovery["issuer"], discovery["access_token_issuer"])
    return list(dict.fromkeys(issuer for issuer in named if issuer))


def public_key_set(document: dict[str, Any], url: str) -> dict[str, Any]:
    """Check that ``document`` is a key set with no private or symmetric key material.

    A set that publishes such material is refused whole: whoever holds it can sign.
    """
    members = document.get("keys")
    if not isinstance(members, list):
        raise FetchError(f"{url} is not a key set: it has no keys list")
    for index, member in enumerate(members, start=1):
        if isinstance(member, dict) and any(name in member for name in SECRET_MEMBERS):
            raise KeyMaterialError(
                f"{url} publishes private or symmetric key material (key {index}); "
                "none of its keys can be trusted"
            )
    return {"keys": members}


def _kids(key_set: KeySet) -> set[str]:
    return {entry["kid"] for entry in key_set["keys"] if entry["kid"]}


def load_remote_keys(url: str, fetcher: Fetcher, *, kid: str | None) -> KeySet:
    """The verification keys published at ``url``. When the token's ``kid`` is not among
    them, the issuer may have rotated its keys: they are fetched again, at most once every
    ``fetch.min_refresh_interval_seconds``."""
    from jwtscope import keys

    try:
        check_url(url)
    except ValueError as exc:
        raise FetchError(str(exc)) from None
    started = fetcher["clock"]()
    document, warnings, fetched_at = cached_document(url, fetcher, check=public_key_set)
    key_set = keys.parse_key_document(document, url, "verify", allow_oct=False)
    interval = fetcher["settings"]["min_refresh_interval_seconds"]
    # Only a copy read from the cache can be refreshed: one fetched just now is current, and
    # a stale copy is used because fetching failed moments ago.
    from_cache = fetched_at < started and not warnings
    if kid and kid not in _kids(key_set) and from_cache:
        age = fetcher["clock"]() - fetched_at
        if age >= interval:
            document, more, _ = cached_document(url, fetcher, refresh=True, check=public_key_set)
            key_set = keys.parse_key_document(document, url, "verify", allow_oct=False)
            warnings.extend(more)
        else:
            warnings.append(
                f"{url} has no key with the token's kid; its keys were fetched "
                f"{humanize_delta(int(age))} ago and are fetched again at most every "
                f"{interval} s (fetch.min_refresh_interval_seconds)"
            )
    return KeySet(keys=key_set["keys"], warnings=[*warnings, *key_set["warnings"]])


def url_allowed(url: str, prefixes: Sequence[str]) -> bool:
    """True when ``url`` is an HTTPS URL on the host and port of one of ``prefixes`` and
    under its path, compared segment by segment: ``https://a.example/x`` allows
    ``https://a.example/x/y`` but neither ``https://a.example/xy`` nor
    ``https://a.example.evil/``."""
    try:
        target = urlsplit(url)
        target_port = target.port or 443
        for prefix in prefixes:
            allowed = urlsplit(prefix)
            same_origin = (
                target.scheme == allowed.scheme == "https"
                and target.hostname is not None
                and target.hostname == allowed.hostname
                and target_port == (allowed.port or 443)
            )
            base = allowed.path.rstrip("/")
            path = target.path or "/"
            if same_origin and (path == base or path.startswith(f"{base}/")):
                return True
    except ValueError:
        return False
    return False
