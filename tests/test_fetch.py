import email.utils
import socket
import ssl
import sys
from pathlib import Path

import pytest

from jwtscope.config import FetchConfig
from jwtscope.errors import FetchError
from jwtscope.fetch import (
    MAX_RETRY_AFTER_SECONDS,
    USER_AGENT,
    Fetched,
    backoff_seconds,
    build_opener,
    cache_max_age,
    check_url,
    context_from_env,
    fetch_json,
    make_ssl_context,
    retry_after_seconds,
)

from .https_server import Reply, Server

SETTINGS = FetchConfig(
    timeout_seconds=2,
    retries=2,
    cache_ttl_seconds=3600,
    max_stale_seconds=86400,
    min_refresh_interval_seconds=60,
)
pytestmark = pytest.mark.usefixtures("direct")


def get(
    server: Server,
    path: str,
    waits: list[float],
    *,
    settings: FetchConfig = SETTINGS,
    max_bytes: int = 65536,
) -> Fetched:
    opener = build_opener(make_ssl_context(str(server.ca_file)))
    return fetch_json(
        server.base + path, settings, max_bytes=max_bytes, opener=opener, sleep=waits.append
    )


def test_fetches_a_json_object_with_its_cache_lifetime(server: Server) -> None:
    seen: list[dict[str, str]] = []

    def reply(headers: dict[str, str]) -> Reply:
        seen.append(headers)
        return Reply(200, b'{"a": 1}', {"Cache-Control": "max-age=600, private"})

    server.routes["/doc"] = reply
    fetched = get(server, "/doc", [])
    assert fetched == {"url": server.base + "/doc", "document": {"a": 1}, "max_age": 600}
    assert seen[0]["User-Agent"] == USER_AGENT
    assert seen[0]["Accept"] == "application/json"


def test_server_errors_are_retried_with_backoff(server: Server) -> None:
    server.routes["/doc"] = [Reply(503), Reply(502), Reply(200, b'{"ok": true}')]
    waits: list[float] = []
    assert get(server, "/doc", waits)["document"] == {"ok": True}
    assert server.hits["/doc"] == 3
    assert 0.25 <= waits[0] <= 0.5
    assert 0.5 <= waits[1] <= 1.0


def test_retry_after_is_honoured(server: Server) -> None:
    server.routes["/doc"] = [Reply(429, headers={"Retry-After": "2"}), Reply(200)]
    waits: list[float] = []
    get(server, "/doc", waits)
    assert waits == [2.0]


def test_retries_stop_at_the_configured_number(server: Server) -> None:
    server.routes["/doc"] = Reply(500)
    waits: list[float] = []
    with pytest.raises(FetchError, match=r"HTTP 500 Internal Server Error \(tried 3 times\)"):
        get(server, "/doc", waits)
    assert server.hits["/doc"] == 3
    assert len(waits) == 2
    once = FetchConfig(**{**SETTINGS, "retries": 0})
    with pytest.raises(FetchError, match=r"\(tried once\)"):
        get(server, "/doc", waits, settings=once)


def test_client_errors_fail_at_once(server: Server) -> None:
    waits: list[float] = []
    with pytest.raises(FetchError, match="answered HTTP 404 Not Found"):
        get(server, "/missing", waits)
    assert server.hits["/missing"] == 1
    assert waits == []


def test_up_to_three_https_redirects_are_followed(server: Server) -> None:
    for step in range(1, 4):
        server.routes[f"/r{step}"] = Reply(302, b"", {"Location": f"/r{step + 1}"})
    server.routes["/r4"] = Reply(200, b'{"end": true}')
    fetched = get(server, "/r1", [])
    assert fetched["url"] == server.base + "/r4"
    assert fetched["document"] == {"end": True}
    server.routes["/r0"] = Reply(302, b"", {"Location": "/r1"})
    with pytest.raises(FetchError, match="redirects more than 3 times"):
        get(server, "/r0", [])


def test_redirect_away_from_https_is_refused(server: Server) -> None:
    server.routes["/doc"] = Reply(301, b"", {"Location": "http://127.0.0.1:9/keys"})
    with pytest.raises(FetchError, match="only HTTPS is followed"):
        get(server, "/doc", [])


def test_redirects_can_be_limited_to_allowed_urls(server: Server) -> None:
    server.routes["/allowed/keys"] = Reply(302, b"", {"Location": "/other/keys"})
    server.routes["/allowed/moved"] = Reply(302, b"", {"Location": "/allowed/keys2"})
    server.routes["/allowed/keys2"] = Reply(200, b'{"keys": []}')
    opener = build_opener(
        make_ssl_context(str(server.ca_file)), allow=lambda url: "/allowed/" in url
    )
    fetched = fetch_json(server.base + "/allowed/moved", SETTINGS, max_bytes=100, opener=opener)
    assert fetched["url"] == server.base + "/allowed/keys2"
    with pytest.raises(FetchError, match=r"redirects to .*/other/keys, which is not an allowed"):
        fetch_json(server.base + "/allowed/keys", SETTINGS, max_bytes=100, opener=opener)
    assert "/other/keys" not in server.hits


def test_contexts_refuse_protocols_older_than_tls_1_2(server: Server) -> None:
    for context in (make_ssl_context(), make_ssl_context(str(server.ca_file))):
        assert context.minimum_version == ssl.TLSVersion.TLSv1_2
        assert context.verify_mode == ssl.CERT_REQUIRED


def test_responses_above_the_limit_are_refused(server: Server) -> None:
    server.routes["/big"] = Reply(200, b'{"x": "' + b"a" * 2000 + b'"}')
    with pytest.raises(FetchError, match="sent more than 1000 bytes"):
        get(server, "/big", [], max_bytes=1000)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"not json", "did not return valid JSON"),
        (b'{"n": NaN}', "did not return valid JSON"),
        (b"[" * 100_000, "did not return valid JSON"),
        (b"\xff\xfe", "did not return valid JSON"),
        (b"[1, 2]", "did not return a JSON object"),
    ],
)
def test_only_a_json_object_is_accepted(server: Server, body: bytes, message: str) -> None:
    server.routes["/doc"] = Reply(200, body)
    with pytest.raises(FetchError, match=message):
        get(server, "/doc", [], max_bytes=200_000)


def test_timeouts_are_retried_then_reported(server: Server) -> None:
    server.routes["/slow"] = Reply(200, delay=1.0)
    quick = FetchConfig(**{**SETTINGS, "timeout_seconds": 0.3, "retries": 1})
    waits: list[float] = []
    with pytest.raises(FetchError, match=r"timed out.*\(tried 2 times\)"):
        get(server, "/slow", waits, settings=quick)
    assert len(waits) == 1


def test_refused_connections_are_retried_then_reported() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    waits: list[float] = []
    opener = build_opener(make_ssl_context())
    with pytest.raises(FetchError, match=r"cannot fetch .*\(tried 3 times\)"):
        fetch_json(
            f"https://127.0.0.1:{port}/keys",
            SETTINGS,
            max_bytes=100,
            opener=opener,
            sleep=waits.append,
        )
    assert len(waits) == 2


def test_untrusted_certificates_fail_at_once_with_a_hint(server: Server) -> None:
    server.routes["/doc"] = Reply(200)
    waits: list[float] = []
    opener = build_opener(make_ssl_context())
    with pytest.raises(
        FetchError, match=r"cannot verify the TLS certificate of 127\.0\.0\.1.*SSL_CERT_FILE"
    ):
        fetch_json(server.base + "/doc", SETTINGS, max_bytes=100, opener=opener, sleep=waits.append)
    assert waits == []
    assert "/doc" not in server.hits


@pytest.mark.skipif(sys.platform != "linux", reason="truststore uses OpenSSL's paths on Linux only")
def test_the_system_trust_store_completes_a_handshake(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On Linux the default context trusts the CA file that OpenSSL's environment variable
    names. truststore releases before 0.9.1 fail every completed handshake on Python 3.13."""
    server.routes["/doc"] = Reply(200, b'{"a": 1}')
    monkeypatch.setenv(ssl.get_default_verify_paths().openssl_cafile_env, str(server.ca_file))
    opener = build_opener(make_ssl_context())
    fetched = fetch_json(server.base + "/doc", SETTINGS, max_bytes=100, opener=opener)
    assert fetched["document"] == {"a": 1}


@pytest.mark.parametrize(
    "url",
    [
        "http://login.example.com/keys",
        "ftp://login.example.com/keys",
        "https://",
        "login.example.com/keys",
        "https://user:secret@login.example.com/keys",
        "https://[::1",
    ],
)
def test_check_url_refuses_anything_but_plain_https(url: str) -> None:
    with pytest.raises(ValueError):
        check_url(url)
    with pytest.raises(FetchError):
        fetch_json(url, SETTINGS, max_bytes=100, opener=build_opener(make_ssl_context()))


def test_check_url_keeps_https_urls() -> None:
    url = "https://login.microsoftonline.com/common/discovery/v2.0/keys"
    assert check_url(url) == url


@pytest.mark.parametrize(
    ("header", "seconds"),
    [
        (None, None),
        ("", None),
        ("max-age=600, private", 600),
        ("private, max-age=60", 60),
        ('max-age="30"', 30),
        ("public", None),
        ("s-maxage=100", None),
        ("max-age=abc", None),
        ("no-store", 0),
        ("no-cache, max-age=600", 0),
    ],
)
def test_cache_max_age(header: str | None, seconds: int | None) -> None:
    assert cache_max_age(header) == seconds


def test_retry_after_seconds() -> None:
    now = 1_796_216_400.0
    assert retry_after_seconds(None, now) is None
    assert retry_after_seconds("soon", now) is None
    assert retry_after_seconds("5", now) == 5.0
    assert retry_after_seconds("120", now) == MAX_RETRY_AFTER_SECONDS
    later = email.utils.formatdate(now + 10, usegmt=True)
    assert retry_after_seconds(later, now) == pytest.approx(10.0)
    earlier = email.utils.formatdate(now - 10, usegmt=True)
    assert retry_after_seconds(earlier, now) == 0.0


def test_backoff_grows_and_has_jitter() -> None:
    assert backoff_seconds(0, lambda: 0.0) == 0.25
    assert backoff_seconds(0, lambda: 1.0) == 0.5
    assert backoff_seconds(2, lambda: 1.0) == 2.0
    assert backoff_seconds(10, lambda: 0.0) == 4.0
    assert backoff_seconds(10, lambda: 1.0) == 8.0


def test_context_from_env(tmp_path: Path) -> None:
    context = context_from_env({})
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    missing = tmp_path / "missing.pem"
    with pytest.raises(FetchError, match=r"cannot load the CA bundle .* named by SSL_CERT_FILE"):
        context_from_env({"SSL_CERT_FILE": str(missing)})
