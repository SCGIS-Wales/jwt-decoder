"""Check that jwtscope still reads the keys Microsoft Entra ID publishes.

Fetches the Microsoft Entra ID v2.0 discovery document of the multi tenant ``common``
endpoint and the key set it names, as ``jwtd verify --oidc`` does, and the v1.0 key set
that ``--jwks-url`` reads. A change on Microsoft's side that would break verification, such
as a new issuer form, a new key format or a moved key set, fails the check.

Run it from the development environment with ``uv run python scripts/live_check.py``; it
needs network access to login.microsoftonline.com. The weekly ``live-check.yml`` workflow
runs it. It is not a required check, because it depends on a service outside this
repository. Each passing check prints ``ok: <name>``; the first failure stops the run with
exit code 1.
"""

import os
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from typing import Final

from jwtscope.config import load_config
from jwtscope.remote import Fetcher, discover, load_remote_keys, make_fetcher, pinned_issuers

ENTRA: Final = "https://login.microsoftonline.com"


class LiveCheckError(Exception):
    """A published document no longer reads the way jwtscope expects."""


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise LiveCheckError(message)


def _keys_at(url: str, fetcher: Fetcher) -> str:
    """Load the key set at ``url`` and describe it; every key must carry a ``kid``."""
    key_set = load_remote_keys(url, fetcher, kid=None)
    count = len(key_set["keys"])
    _expect(count > 0, f"{url} gave no usable keys")
    _expect(all(entry["kid"] for entry in key_set["keys"]), f"{url} has a key without a kid")
    return f"{count} key{'' if count == 1 else 's'} at {url}"


def check_entra_v2(fetcher: Fetcher, base: str) -> str:
    """The v2.0 ``common`` document names a ``{tenantid}`` issuer and a usable key set."""
    discovery, _ = discover(f"{base}/common/v2.0", fetcher)
    expected = f"{base}/{{tenantid}}/v2.0"
    _expect(discovery["issuer"] == expected, f"issuer is {discovery['issuer']}, not {expected}")
    _expect(discovery["templated"], "the common issuer is no longer a {tenantid} template")
    _expect(not pinned_issuers(discovery), "a multi tenant document must pin no issuer")
    return _keys_at(discovery["jwks_uri"], fetcher)


def check_entra_v1(fetcher: Fetcher, base: str) -> str:
    """The v1.0 key set that version 1.0 tokens are verified with is usable."""
    return _keys_at(f"{base}/common/discovery/keys", fetcher)


CHECKS: Final[dict[str, Callable[[Fetcher, str], str]]] = {
    "entra-v2": check_entra_v2,
    "entra-v1": check_entra_v1,
}


def run(names: Sequence[str], fetcher: Fetcher, base: str) -> int:
    """Run the named checks against ``base`` and return a process exit code."""
    for name in names:
        try:
            detail = CHECKS[name](fetcher, base)
        except Exception as exc:  # any failure, expected or not, fails the check
            print(f"FAILED: {name}: {exc}", file=sys.stderr)
            return 1
        print(f"ok: {name}: {detail}")
    print("live check: all checks passed")
    return 0


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    """Run the named checks, or all of them, against Microsoft Entra ID."""
    names = list(argv) if argv else list(CHECKS)
    unknown = [name for name in names if name not in CHECKS]
    if unknown:
        print(f"unknown check: {', '.join(unknown)}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as cache:  # an empty cache, so every check fetches
        environment = {**(os.environ if env is None else env), "JWTSCOPE_CACHE_DIR": cache}
        return run(names, make_fetcher(load_config(env={}), environment), ENTRA)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
