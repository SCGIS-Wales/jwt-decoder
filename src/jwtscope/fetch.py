"""Fetch JSON documents over HTTPS: OpenID Connect discovery documents and key sets.

Standard library only, plus ``truststore`` from the crypto extra when it is installed, so
certificates are checked against the operating system's trust store, where corporate TLS
inspection installs its roots. ``SSL_CERT_FILE`` names a CA bundle to use instead, and
``HTTPS_PROXY`` and ``NO_PROXY`` are honoured. Only HTTPS is ever fetched or followed.
"""

import email.utils
import http.client
import random
import re
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any, Final, TypedDict
from urllib.parse import urlsplit

from jwtscope import __version__
from jwtscope.config import FetchConfig
from jwtscope.errors import FetchError
from jwtscope.tokens import loads_json

MAX_REDIRECTS: Final = 3
BACKOFF_SECONDS: Final = 0.5
MAX_BACKOFF_SECONDS: Final = 8.0
MAX_RETRY_AFTER_SECONDS: Final = 30.0
USER_AGENT: Final = f"jwtscope/{__version__}"
ENV_CA_FILE: Final = "SSL_CERT_FILE"
MIN_TLS_VERSION: Final = ssl.TLSVersion.TLSv1_2
_MAX_AGE: Final = re.compile(r"(?:^|,)\s*max-age\s*=\s*\"?(\d{1,10})\"?\s*(?:,|$)", re.IGNORECASE)
_NO_REUSE: Final = re.compile(r"(?:^|,)\s*(?:no-store|no-cache)\s*(?:,|$)", re.IGNORECASE)

Sleep = Callable[[float], None]


class Fetched(TypedDict):
    """A fetched JSON object, the URL it finally came from, and how long it may be reused."""

    url: str
    document: dict[str, Any]
    max_age: int | None


def check_url(url: str) -> str:
    """Return ``url`` when it is an absolute HTTPS URL; raise ValueError otherwise.

    User names and passwords in a URL are refused: they would end up in caches and messages.
    """
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        raise ValueError(f"{url} is not a valid URL") from None
    if parts.scheme.lower() != "https" or not host:
        raise ValueError(f"{url} is not an HTTPS URL; keys are fetched over HTTPS only")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{host}: a key URL may not hold a user name or password")
    return url


def make_ssl_context(cafile: str | None = None) -> ssl.SSLContext:
    """A client context that verifies certificates and host names: against ``cafile`` when
    given, otherwise against the operating system's trust store (truststore, or OpenSSL's
    default locations when truststore is not installed). Nothing older than TLS 1.2 is
    accepted, whatever the OpenSSL configuration says."""
    context = _trusting_context(cafile)
    context.minimum_version = MIN_TLS_VERSION
    return context


def _trusting_context(cafile: str | None) -> ssl.SSLContext:
    if cafile:
        return ssl.create_default_context(cafile=cafile)
    try:
        import truststore
    except ImportError:  # pragma: no cover - truststore is part of the crypto extra
        return ssl.create_default_context()
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def context_from_env(env: Mapping[str, str]) -> ssl.SSLContext:
    """The context for ``env``: the CA bundle named by ``SSL_CERT_FILE`` wins when it is set."""
    cafile = env.get(ENV_CA_FILE, "").strip() or None
    try:
        return make_ssl_context(cafile)
    except (OSError, ssl.SSLError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
        raise FetchError(
            f"cannot load the CA bundle {cafile} named by {ENV_CA_FILE}: {reason}"
        ) from None


class _HttpsRedirects(urllib.request.HTTPRedirectHandler):
    """Follow at most three redirects, only to HTTPS URLs, and only to those ``allow``
    accepts when it is given."""

    max_redirections = MAX_REDIRECTS

    def __init__(self, allow: Callable[[str], bool] | None = None) -> None:
        super().__init__()
        self._allow = allow

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if urlsplit(newurl).scheme.lower() != "https":
            raise FetchError(f"{req.full_url} redirects to {newurl}; only HTTPS is followed")
        if self._allow is not None and not self._allow(newurl):
            raise FetchError(f"{req.full_url} redirects to {newurl}, which is not an allowed URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_opener(
    context: ssl.SSLContext, allow: Callable[[str], bool] | None = None
) -> urllib.request.OpenerDirector:
    """An opener that verifies TLS with ``context``, honours proxies and limits redirects;
    with ``allow``, a redirect is followed only to a URL it accepts."""
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _HttpsRedirects(allow)
    )


def cache_max_age(header: str | None) -> int | None:
    """Seconds a response may be reused, from ``Cache-Control``: 0 for ``no-store`` or
    ``no-cache``, None when the header says nothing about it."""
    if not header:
        return None
    if _NO_REUSE.search(header):
        return 0
    match = _MAX_AGE.search(header)
    return int(match.group(1)) if match else None


def retry_after_seconds(value: str | None, now: float) -> float | None:
    """Seconds to wait from a ``Retry-After`` header (seconds or an HTTP date), at most 30."""
    if not value:
        return None
    text = value.strip()
    if text.isdigit():
        seconds = float(text)
    else:
        try:
            moment = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
        seconds = moment.timestamp() - now
    return min(max(seconds, 0.0), MAX_RETRY_AFTER_SECONDS)


def backoff_seconds(attempt: int, rng: Callable[[], float] = random.random) -> float:
    """Exponential backoff with jitter: about 0.5 s, 1 s, 2 s and so on up to 8 s, each
    scaled by a random factor from 0.5 to 1 so that many clients do not retry in step."""
    scale = 0.5 + float(rng()) / 2
    return float(min(BACKOFF_SECONDS * 2**attempt, MAX_BACKOFF_SECONDS)) * scale


def _tls_message(url: str, error: BaseException) -> str:
    host = urlsplit(url).hostname
    reason = getattr(error, "verify_message", None) or getattr(error, "reason", None) or error
    return (
        f"cannot verify the TLS certificate of {host}: {reason}; if a proxy inspects TLS, "
        f"set {ENV_CA_FILE} to a CA bundle that holds its root"
    )


def _json_object(body: bytes, url: str) -> dict[str, Any]:
    try:
        document = loads_json(body)
    except ValueError:  # bad JSON, bad UTF-8 or nesting too deep
        raise FetchError(f"{url} did not return valid JSON") from None
    if not isinstance(document, dict):
        raise FetchError(f"{url} did not return a JSON object")
    return document


def _read(response: Any, url: str, max_bytes: int) -> bytes:
    body: bytes = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise FetchError(
            f"{url} sent more than {max_bytes} bytes; raise limits.max_fetch_bytes if it is right"
        )
    return body


def fetch_json(
    url: str,
    settings: FetchConfig,
    *,
    max_bytes: int,
    opener: urllib.request.OpenerDirector,
    sleep: Sleep = time.sleep,
    clock: Callable[[], float] = time.time,
    rng: Callable[[], float] = random.random,
) -> Fetched:
    """Fetch a JSON object from an HTTPS URL.

    Connection errors, timeouts, HTTP 429 and HTTP 5xx are retried ``settings["retries"]``
    times, after ``Retry-After`` when the server sends one and after exponential backoff
    otherwise. Other HTTP errors, certificate errors, redirects away from HTTPS, bodies
    above ``max_bytes`` and anything but a JSON object fail at once.
    """
    try:
        check_url(url)
    except ValueError as exc:
        raise FetchError(str(exc)) from None
    request = urllib.request.Request(  # noqa: S310 - check_url allowed only https
        url, headers={"Accept": "application/json", "User-Agent": USER_AGENT}
    )
    attempts = settings["retries"] + 1
    reason = "no attempt was made"
    for attempt in range(attempts):
        wait: float | None = None
        try:
            with opener.open(request, timeout=settings["timeout_seconds"]) as response:
                body = _read(response, url, max_bytes)
                final_url = str(response.geturl())
                max_age = cache_max_age(response.headers.get("Cache-Control"))
            return Fetched(url=final_url, document=_json_object(body, url), max_age=max_age)
        except urllib.error.HTTPError as exc:
            exc.close()
            if 300 <= exc.code < 400:
                raise FetchError(f"{url} redirects more than {MAX_REDIRECTS} times") from None
            if exc.code != 429 and exc.code < 500:
                raise FetchError(f"{url} answered HTTP {exc.code} {exc.reason}") from None
            reason = f"HTTP {exc.code} {exc.reason}"
            wait = retry_after_seconds(exc.headers.get("Retry-After"), clock())
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, ssl.SSLError):
                raise FetchError(_tls_message(url, exc.reason)) from None
            reason = str(exc.reason)
        except ssl.SSLError as exc:
            raise FetchError(_tls_message(url, exc)) from None
        except (OSError, http.client.HTTPException) as exc:
            reason = str(exc) or type(exc).__name__
        if attempt + 1 < attempts:
            sleep(wait if wait is not None else backoff_seconds(attempt, rng))
    tries = "once" if attempts == 1 else f"{attempts} times"
    raise FetchError(f"cannot fetch {url}: {reason} (tried {tries})")
