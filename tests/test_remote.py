import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from jwtscope import remote
from jwtscope.config import Config, FetchConfig
from jwtscope.errors import FetchError, KeyMaterialError
from jwtscope.fetch import build_opener, make_ssl_context
from jwtscope.remote import (
    CacheEntry,
    Discovery,
    Fetcher,
    cache_file,
    cached_document,
    default_cache_dir,
    discover,
    load_remote_keys,
    pinned_issuers,
    read_cache,
    url_allowed,
    write_cache,
)

from . import idp
from .https_server import Reply, Server

START = 1_796_216_400.0
SETTINGS = FetchConfig(
    timeout_seconds=2,
    retries=0,
    cache_ttl_seconds=3600,
    max_stale_seconds=86400,
    min_refresh_interval_seconds=60,
)
POSIX = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
pytestmark = pytest.mark.usefixtures("direct")


class Clock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


def fetcher_for(
    server: Server, tmp_path: Path, clock: Clock, *, cache: bool = True, **settings: Any
) -> Fetcher:
    return Fetcher(
        settings=FetchConfig(**{**SETTINGS, **settings}),
        max_bytes=200_000,
        cache_dir=tmp_path / "cache" if cache else None,
        opener=build_opener(make_ssl_context(str(server.ca_file))),
        clock=clock,
        sleep=lambda _seconds: None,
    )


def jwks(*kids: str) -> bytes:
    key = idp.rsa_public_jwk(idp_key().public_key())
    return json.dumps({"keys": [{**key, "kid": kid, "use": "sig"} for kid in kids]}).encode()


_KEY: list[Any] = []


def idp_key() -> Any:
    if not _KEY:
        from cryptography.hazmat.primitives.asymmetric import rsa

        _KEY.append(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    return _KEY[0]


# ---- where the cache lives ----


def test_cache_dir_follows_the_platform(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    home = tmp_path / "home"
    monkeypatch.setattr(Path, "home", lambda: home)
    assert default_cache_dir({"JWTSCOPE_CACHE_DIR": "~/c"}) == Path("~/c").expanduser()
    assert default_cache_dir({}, "linux") == home / ".cache" / "jwtscope"
    assert default_cache_dir({"XDG_CACHE_HOME": "/x"}, "linux") == Path("/x/jwtscope")
    assert default_cache_dir({}, "darwin") == home / "Library" / "Caches" / "jwtscope"
    assert default_cache_dir({"LOCALAPPDATA": "/l"}, "win32") == Path("/l/jwtscope/Cache")
    assert default_cache_dir({}, "win32") == home / "AppData" / "Local" / "jwtscope" / "Cache"


def test_without_a_home_there_is_no_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_home() -> Path:
        raise RuntimeError("no home")

    monkeypatch.setattr(Path, "home", no_home)
    assert default_cache_dir({}) is None


def test_make_fetcher_reads_the_configuration(cfg: Config, tmp_path: Path) -> None:
    fetcher = remote.make_fetcher(cfg, {"JWTSCOPE_CACHE_DIR": str(tmp_path)})
    assert fetcher["settings"] == cfg["fetch"]
    assert fetcher["max_bytes"] == cfg["limits"]["max_fetch_bytes"]
    assert fetcher["cache_dir"] == tmp_path


# ---- cache files ----


def entry(url: str = "https://idp.example/keys", **changes: Any) -> CacheEntry:
    base = CacheEntry(url=url, fetched_at=START, ttl=60, document={"keys": []})
    return CacheEntry(**{**base, **changes})  # type: ignore[typeddict-item]


def test_cache_files_are_named_by_a_hash(tmp_path: Path) -> None:
    first = cache_file(tmp_path, "https://idp.example/keys")
    assert first.parent == tmp_path
    assert first.name.endswith(".json") and len(first.stem) == 32
    assert cache_file(tmp_path, "https://idp.example/keys") == first
    assert cache_file(tmp_path, "https://idp.example/keys?x") != first


@POSIX
def test_cache_round_trip_is_private(tmp_path: Path) -> None:
    path = cache_file(tmp_path / "cache", "https://idp.example/keys")
    assert write_cache(path, entry()) is None
    assert read_cache(path, "https://idp.example/keys", 1000) == entry()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert [p.name for p in path.parent.iterdir()] == [path.name]


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"[1]",
        json.dumps({**entry(), "url": "https://other.example/keys"}).encode(),
        json.dumps({**entry(), "document": []}).encode(),
        json.dumps({**entry(), "fetched_at": "yesterday"}).encode(),
        json.dumps({**entry(), "fetched_at": True}).encode(),
        json.dumps({**entry(), "ttl": 1.5}).encode(),
        json.dumps({**entry(), "ttl": False}).encode(),
    ],
)
def test_unusable_cache_files_are_ignored(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "entry.json"
    path.write_bytes(content)
    path.chmod(0o600)
    assert read_cache(path, "https://idp.example/keys", 1000) is None


def test_missing_cache_file_is_ignored(tmp_path: Path) -> None:
    assert read_cache(tmp_path / "none.json", "https://idp.example/keys", 1000) is None


@POSIX
def test_cache_files_others_could_write_are_ignored(tmp_path: Path) -> None:
    path = tmp_path / "entry.json"
    path.write_text(json.dumps(entry()))
    path.chmod(0o666)
    assert read_cache(path, "https://idp.example/keys", 1000) is None


def test_cache_write_failure_is_a_warning(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    warning = write_cache(blocker / "entry.json", entry())
    assert warning is not None
    assert warning.startswith("could not cache https://idp.example/keys in ")


def test_a_failed_cache_write_leaves_no_temporary_file(tmp_path: Path) -> None:
    target = tmp_path / "cache" / "entry.json"
    target.mkdir(parents=True)  # a folder where the file should go, so the rename fails
    warning = write_cache(target, entry())
    assert warning is not None
    assert warning.startswith("could not cache https://idp.example/keys in ")
    assert [child.name for child in target.parent.iterdir()] == ["entry.json"]


# ---- fetching through the cache ----


def test_fresh_copies_come_from_the_cache(server: Server, tmp_path: Path, clock: Clock) -> None:
    server.routes["/doc"] = Reply(200, b'{"v": 1}', {"Cache-Control": "max-age=600"})
    fetcher = fetcher_for(server, tmp_path, clock)
    url = server.base + "/doc"
    assert cached_document(url, fetcher) == ({"v": 1}, [], START)
    clock.now += 599
    assert cached_document(url, fetcher)[0] == {"v": 1}
    assert server.hits["/doc"] == 1
    clock.now += 2
    server.routes["/doc"] = Reply(200, b'{"v": 2}')
    assert cached_document(url, fetcher)[0] == {"v": 2}
    assert server.hits["/doc"] == 2


def test_configured_lifetime_caps_the_servers(server: Server, tmp_path: Path, clock: Clock) -> None:
    server.routes["/doc"] = Reply(200, b"{}", {"Cache-Control": "max-age=86400"})
    fetcher = fetcher_for(server, tmp_path, clock, cache_ttl_seconds=100)
    url = server.base + "/doc"
    cached_document(url, fetcher)
    clock.now += 101
    cached_document(url, fetcher)
    assert server.hits["/doc"] == 2


@pytest.mark.parametrize("header", [{"Cache-Control": "no-store"}, {}])
def test_nothing_is_cached_when_reuse_is_forbidden_or_switched_off(
    server: Server, tmp_path: Path, clock: Clock, header: dict[str, str]
) -> None:
    server.routes["/doc"] = Reply(200, b"{}", header)
    ttl = 3600 if header else 0
    fetcher = fetcher_for(server, tmp_path, clock, cache_ttl_seconds=ttl)
    cached_document(server.base + "/doc", fetcher)
    cached_document(server.base + "/doc", fetcher)
    assert server.hits["/doc"] == 2
    assert not (tmp_path / "cache").exists()


def test_without_a_cache_folder_every_call_fetches(
    server: Server, tmp_path: Path, clock: Clock
) -> None:
    server.routes["/doc"] = Reply(200, b"{}")
    fetcher = fetcher_for(server, tmp_path, clock, cache=False)
    cached_document(server.base + "/doc", fetcher)
    cached_document(server.base + "/doc", fetcher)
    assert server.hits["/doc"] == 2


def test_stale_copy_is_used_while_the_issuer_is_down(
    server: Server, tmp_path: Path, clock: Clock
) -> None:
    server.routes["/doc"] = [Reply(200, b'{"v": 1}'), Reply(503)]
    fetcher = fetcher_for(server, tmp_path, clock)
    url = server.base + "/doc"
    cached_document(url, fetcher)
    clock.now += 7200
    document, warnings, fetched_at = cached_document(url, fetcher)
    assert (document, fetched_at) == ({"v": 1}, START)
    assert warnings == [
        f"cannot fetch {url}: HTTP 503 Service Unavailable (tried once); "
        "using the copy fetched 2 h ago"
    ]
    clock.now = START + 86401
    with pytest.raises(FetchError, match="HTTP 503"):
        cached_document(url, fetcher)


# ---- discovery ----


def discovery_route(server: Server, path: str, **document: Any) -> None:
    server.routes[f"{path}/.well-known/openid-configuration"] = Reply(
        200, json.dumps(document).encode()
    )


def test_discovery_pins_the_issuer_it_names(server: Server, tmp_path: Path, clock: Clock) -> None:
    issuer = f"{server.base}/{idp.TENANT}/v2.0"
    discovery_route(
        server, f"/{idp.TENANT}/v2.0", issuer=issuer, jwks_uri=server.base + "/keys", extra=1
    )
    fetcher = fetcher_for(server, tmp_path, clock)
    found, warnings = discover(issuer, fetcher)
    assert found == Discovery(
        issuer=issuer, jwks_uri=server.base + "/keys", access_token_issuer=None, templated=False
    )
    assert warnings == []
    assert pinned_issuers(found) == [issuer]
    assert discover(issuer + "/.well-known/openid-configuration", fetcher)[0] == found
    assert discover(issuer + "/", fetcher)[0] == found
    cached = json.loads(next((tmp_path / "cache").iterdir()).read_text())
    assert sorted(cached["document"]) == ["issuer", "jwks_uri"]


def test_adfs_discovery_vouches_for_its_access_token_issuer(
    server: Server, tmp_path: Path, clock: Clock
) -> None:
    issuer = server.base + "/adfs"
    trust = "http://adfs.contoso.com/adfs/services/trust"
    discovery_route(
        server,
        "/adfs",
        issuer=issuer,
        jwks_uri=issuer + "/discovery/keys",
        access_token_issuer=trust,
    )
    found, _ = discover(issuer, fetcher_for(server, tmp_path, clock))
    assert pinned_issuers(found) == [issuer, trust]


@pytest.mark.parametrize("segment", ["common", "organizations", "consumers"])
def test_multi_tenant_discovery_pins_no_issuer(
    server: Server, tmp_path: Path, clock: Clock, segment: str
) -> None:
    discovery_route(
        server,
        f"/{segment}/v2.0",
        issuer=server.base + "/{tenantid}/v2.0",
        jwks_uri=server.base + f"/{segment}/discovery/v2.0/keys",
    )
    found, _ = discover(f"{server.base}/{segment}/v2.0", fetcher_for(server, tmp_path, clock))
    assert found["templated"] is True
    assert pinned_issuers(found) == []


def test_discovery_naming_another_issuer_is_refused(
    server: Server, tmp_path: Path, clock: Clock
) -> None:
    discovery_route(
        server,
        f"/{idp.TENANT}",
        issuer=f"https://sts.windows.net/{idp.TENANT}/",
        jwks_uri=server.base + "/common/discovery/keys",
    )
    with pytest.raises(FetchError) as caught:
        discover(f"{server.base}/{idp.TENANT}/", fetcher_for(server, tmp_path, clock))
    message = str(caught.value)
    assert f"names the issuer https://sts.windows.net/{idp.TENANT}/" in message
    assert f"pass its jwks_uri {server.base}/common/discovery/keys to --jwks-url" in message


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"jwks_uri": "https://x.example/keys"}, "names no issuer"),
        ({"issuer": "", "jwks_uri": "https://x.example/keys"}, "names no issuer"),
        ({"issuer": "ISSUER"}, "names no HTTPS jwks_uri"),
        ({"issuer": "ISSUER", "jwks_uri": "http://x.example/keys"}, "names no HTTPS jwks_uri"),
        (
            {"issuer": "ISSUER", "jwks_uri": "https://x.example/keys", "access_token_issuer": 5},
            "access_token_issuer that is not text",
        ),
    ],
)
def test_broken_discovery_documents_are_refused(
    server: Server, tmp_path: Path, clock: Clock, document: dict[str, Any], message: str
) -> None:
    issuer = server.base + "/idp"
    filled = {k: issuer if v == "ISSUER" else v for k, v in document.items()}
    discovery_route(server, "/idp", **filled)
    with pytest.raises(FetchError, match=message):
        discover(issuer, fetcher_for(server, tmp_path, clock))


def test_discovery_needs_an_https_issuer(server: Server, tmp_path: Path, clock: Clock) -> None:
    with pytest.raises(FetchError, match="not an HTTPS URL"):
        discover("http://idp.example", fetcher_for(server, tmp_path, clock))


# ---- key sets ----


def test_remote_keys_are_loaded_and_cached(server: Server, tmp_path: Path, clock: Clock) -> None:
    server.routes["/keys"] = Reply(200, jwks("k1", "k2"))
    fetcher = fetcher_for(server, tmp_path, clock)
    key_set = load_remote_keys(server.base + "/keys", fetcher, kid="k1")
    assert [key["kid"] for key in key_set["keys"]] == ["k1", "k2"]
    assert key_set["warnings"] == []
    load_remote_keys(server.base + "/keys", fetcher, kid="k2")
    assert server.hits["/keys"] == 1


def test_unknown_kid_refreshes_the_keys_at_most_once_a_minute(
    server: Server, tmp_path: Path, clock: Clock
) -> None:
    server.routes["/keys"] = [Reply(200, jwks("old")), Reply(200, jwks("old", "new"))]
    fetcher = fetcher_for(server, tmp_path, clock)
    url = server.base + "/keys"
    load_remote_keys(url, fetcher, kid="old")
    clock.now += 30
    held_back = load_remote_keys(url, fetcher, kid="new")
    assert [k["kid"] for k in held_back["keys"]] == ["old"]
    assert held_back["warnings"] == [
        f"{url} has no key with the token's kid; its keys were fetched 30 s ago and are "
        "fetched again at most every 60 s (fetch.min_refresh_interval_seconds)"
    ]
    assert server.hits["/keys"] == 1
    clock.now += 31
    assert [k["kid"] for k in load_remote_keys(url, fetcher, kid="new")["keys"]] == ["old", "new"]
    assert server.hits["/keys"] == 2
    load_remote_keys(url, fetcher, kid="new")
    assert server.hits["/keys"] == 2


def test_unknown_kid_in_keys_fetched_just_now_is_not_refreshed(
    server: Server, tmp_path: Path, clock: Clock
) -> None:
    server.routes["/keys"] = Reply(200, jwks("old"))
    result = load_remote_keys(server.base + "/keys", fetcher_for(server, tmp_path, clock), kid="x")
    assert result["warnings"] == []
    assert server.hits["/keys"] == 1


def test_unknown_kid_with_the_issuer_down_does_not_fetch_twice(
    server: Server, tmp_path: Path, clock: Clock
) -> None:
    server.routes["/keys"] = [Reply(200, jwks("old")), Reply(503)]
    fetcher = fetcher_for(server, tmp_path, clock)
    url = server.base + "/keys"
    load_remote_keys(url, fetcher, kid="old")
    clock.now += 7200
    result = load_remote_keys(url, fetcher, kid="new")
    assert [k["kid"] for k in result["keys"]] == ["old"]
    assert server.hits["/keys"] == 2
    assert len(result["warnings"]) == 1
    assert result["warnings"][0].endswith("using the copy fetched 2 h ago")


@pytest.mark.parametrize("member", ["d", "k", "priv", "p"])
def test_key_sets_with_secret_material_are_refused_and_not_cached(
    server: Server, tmp_path: Path, clock: Clock, member: str
) -> None:
    document = json.loads(jwks("k1"))
    document["keys"][0][member] = "c2VjcmV0"
    server.routes["/keys"] = Reply(200, json.dumps(document).encode())
    with pytest.raises(
        KeyMaterialError, match=r"publishes private or symmetric key material \(key 1\)"
    ):
        load_remote_keys(server.base + "/keys", fetcher_for(server, tmp_path, clock), kid=None)
    assert not (tmp_path / "cache").exists()


def test_documents_that_are_not_key_sets_are_refused(
    server: Server, tmp_path: Path, clock: Clock
) -> None:
    server.routes["/keys"] = Reply(200, b'{"kty": "RSA"}')
    with pytest.raises(FetchError, match="is not a key set: it has no keys list"):
        load_remote_keys(server.base + "/keys", fetcher_for(server, tmp_path, clock), kid=None)
    with pytest.raises(FetchError, match="not an HTTPS URL"):
        load_remote_keys("http://x.example/keys", fetcher_for(server, tmp_path, clock), kid=None)


# ---- which URLs the MCP server may fetch ----


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://login.microsoftonline.com/common/discovery/v2.0/keys", True),
        ("https://LOGIN.microsoftonline.com/x", True),
        ("https://login.microsoftonline.com:443/x", True),
        ("https://login.microsoftonline.com", True),
        ("https://login.microsoftonline.com.evil.example/keys", False),
        ("https://evil.example/https://login.microsoftonline.com/", False),
        ("http://login.microsoftonline.com/keys", False),
        ("https://login.microsoftonline.com:8443/keys", False),
        ("https://adfs.contoso.com/adfs/discovery/keys", True),
        ("https://adfs.contoso.com/adfs", True),
        ("https://adfs.contoso.com/adfsx/keys", False),
        ("https://adfs.contoso.com/other", False),
        ("https://[::1", False),
    ],
)
def test_url_allowed(url: str, allowed: bool) -> None:
    prefixes = ["https://login.microsoftonline.com/", "https://adfs.contoso.com/adfs"]
    assert url_allowed(url, prefixes) is allowed
    assert url_allowed(url, []) is False


def test_platform_is_detected_by_default() -> None:
    assert default_cache_dir({"JWTSCOPE_CACHE_DIR": ""}, sys.platform) == default_cache_dir({})
