"""Shared test fixtures and helpers."""

import base64
import json
from collections.abc import Iterator
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from typing import Any

import pytest

from jwtscope.config import Config, load_config
from jwtscope.report import Report, build_report
from jwtscope.tokens import parse_token

from .https_server import Server, serve

NOW = datetime(2026, 12, 2, 13, 0, tzinfo=UTC)
NOW_EPOCH = 1796216400
GOLDEN = Path(__file__).parent / "golden"
PROXY_VARIABLES = (
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
)


@pytest.fixture
def direct(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reach local test servers directly, whatever proxy the machine running the tests uses."""
    for name in PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def server(tmp_path: Path, direct: None) -> Iterator[Server]:
    """A local HTTPS server with a test CA of its own; see tests/https_server.py."""
    with serve(tmp_path) as running:
        yield running


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--update-golden",
        action="store_true",
        help="Rewrite the expected outputs in tests/golden from the current output.",
    )


@pytest.fixture
def golden(request: pytest.FixtureRequest) -> Any:
    """Compare text with a file under tests/golden, or rewrite it with --update-golden."""
    update = request.config.getoption("--update-golden")

    def check(name: str, actual: str) -> None:
        path = GOLDEN / name
        if update:
            path.parent.mkdir(exist_ok=True)
            path.write_text(actual, encoding="utf-8", newline="\n")
            return
        assert path.is_file(), f"{path} is missing; run pytest --update-golden"
        assert actual == path.read_text(encoding="utf-8"), f"{name} changed; review the diff"

    return check


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_token(
    header: dict[str, Any], payload: dict[str, Any] | bytes, signature: str = "c2ln"
) -> str:
    """Build an unsigned compact token from parts."""
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return f"{b64(json.dumps(header).encode())}.{b64(body)}.{signature}"


def build(cfg: Config, payload: dict[str, Any], tz: tzinfo = UTC) -> Report:
    parsed = parse_token(make_token({"alg": "RS256"}, payload), 65536)
    return build_report(parsed, cfg, NOW, tz)


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep the developer's own configuration out of every test."""
    monkeypatch.setattr("jwtscope.config.default_config_dir", lambda: tmp_path / "app")
    monkeypatch.delenv("JWTSCOPE_CONFIG", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("JWTSCOPE_CACHE_DIR", str(tmp_path / "cache"))


@pytest.fixture
def cfg() -> Config:
    return load_config(env={})


@pytest.fixture
def token() -> str:
    return make_token(
        {"alg": "RS256", "typ": "JWT", "kid": "a1"}, {"iss": "https://issuer.example", "sub": "abc"}
    )


@pytest.fixture
def report(cfg: Config) -> Report:
    return build(cfg, {"iss": "https://issuer.example", "sub": "abc", "exp": NOW_EPOCH + 3480})


def run_in_pty(code: str, send: bytes) -> tuple[str, bytes]:
    """Run ``python -c code`` attached to a pseudo terminal and type ``send`` into it."""
    import os
    import pty
    import select
    import signal
    import sys
    import time

    pid, master = pty.fork()
    if pid == 0:  # pragma: no cover - child process
        os.execv(sys.executable, [sys.executable, "-c", code])
    output = bytearray()
    deadline = time.monotonic() + 30
    pending = memoryview(send)
    ready = False
    finished = False
    while time.monotonic() < deadline and not finished:
        if ready and pending:
            _, writable, _ = select.select([], [master], [], 0.05)
            if writable:
                written = os.write(master, pending[:512])
                pending = pending[written:]
        readable, _, _ = select.select([master], [], [], 0.05)
        if readable:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                finished = True
            output.extend(chunk)
            if not ready and b"input hidden" in output:
                time.sleep(0.2)
                ready = True
    if not finished:
        os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    os.close(master)
    return output.decode("utf-8", errors="replace"), bytes(output)


def fake_subprocess(
    monkeypatch: pytest.MonkeyPatch,
    *,
    available: set[str],
    stdout: str,
    returncode: int = 0,
    error: Exception | None = None,
) -> list[tuple[str, ...]]:
    """Replace shutil.which and the bounded command runner; record each command line."""
    calls: list[tuple[str, ...]] = []

    def which(name: str) -> str | None:
        return name if name in available else None

    def run(argv: tuple[str, ...], max_bytes: int, timeout: float) -> tuple[int, bytes]:
        calls.append(tuple(argv))
        if error is not None:
            raise error
        return returncode, stdout.encode("utf-8")[: max_bytes + 1]

    monkeypatch.setattr("jwtscope.inputs.shutil.which", which)
    monkeypatch.setattr("jwtscope.inputs.run_bounded", run)
    return calls


# ---- key material for verification tests (generated per session, never committed) ----

import hashlib  # noqa: E402
import hmac as hmac_module  # noqa: E402
import time  # noqa: E402
from typing import NamedTuple  # noqa: E402

FUTURE = int(time.time()) + 600


class KeyFiles(NamedTuple):
    private: Any
    private_pem: Path
    public_pem: Path
    certificate_pem: Path
    jwks: Path
    public_der: Path


def _write_keys(directory: Path, private: Any, kid: str, alg: str | None = None) -> KeyFiles:
    import datetime as dt

    import jwt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ed448, ed25519
    from cryptography.x509.oid import NameOID

    directory.mkdir(parents=True, exist_ok=True)
    public = private.public_key()
    private_pem = directory / "private.pem"
    private_pem.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_pem = directory / "public.pem"
    public_pem.write_bytes(
        public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    public_der = directory / "public.der"
    public_der.write_bytes(
        public.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "jwtscope test")])
    now = dt.datetime.now(dt.UTC)
    digest = (
        None
        if isinstance(private, ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey)
        else hashes.SHA256()
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(private, digest)
    )
    certificate_pem = directory / "cert.pem"
    certificate_pem.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    algo = jwt.algorithms.get_default_algorithms()
    family = {"k1": "RS256", "k2": "ES256", "k3": "EdDSA"}.get(kid, alg or "RS256")
    family = "EdDSA" if family in ("Ed25519", "Ed448") else family
    jwk = json.loads(algo[family].to_jwk(public))
    jwk.update({"kid": kid, "use": "sig"})
    jwks = directory / "jwks.json"
    jwks.write_text(
        json.dumps({"keys": [{"kty": "oct", "k": "AAAA", "use": "enc", "kid": "x"}, jwk]}),
        encoding="utf-8",
    )
    return KeyFiles(private, private_pem, public_pem, certificate_pem, jwks, public_der)


@pytest.fixture(scope="session")
def rsa_keys(tmp_path_factory: pytest.TempPathFactory) -> KeyFiles:
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _write_keys(tmp_path_factory.mktemp("rsa"), key, "k1")


@pytest.fixture(scope="session")
def other_rsa_keys(tmp_path_factory: pytest.TempPathFactory) -> KeyFiles:
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _write_keys(tmp_path_factory.mktemp("rsa2"), key, "k9")


@pytest.fixture(scope="session")
def ec_keys(tmp_path_factory: pytest.TempPathFactory) -> KeyFiles:
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    return _write_keys(tmp_path_factory.mktemp("ec"), key, "k2")


@pytest.fixture(scope="session")
def ed25519_keys(tmp_path_factory: pytest.TempPathFactory) -> KeyFiles:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    return _write_keys(tmp_path_factory.mktemp("ed"), key, "k3")


def sign(payload: dict[str, Any], key: Any, alg: str, kid: str | None = None) -> str:
    import jwt

    headers = {"kid": kid} if kid else None
    token: str = jwt.encode(payload, key, algorithm=alg, headers=headers)
    return token


def hmac_forge(payload: dict[str, Any], secret: bytes, alg: str = "HS256") -> str:
    """Build an HMAC token by hand: PyJWT refuses weak or asymmetric HMAC keys."""
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    head = b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = b64(json.dumps(payload).encode())
    signature = hmac_module.new(secret, f"{head}.{body}".encode(), digest).digest()
    return f"{head}.{body}.{b64(signature)}"


# ---- helpers for the JOSE layer: keys of every family, signing and encrypting ----

SIGNING_CASES = [
    ("rsa", "RS256"),
    ("rsa", "RS384"),
    ("rsa", "RS512"),
    ("rsa", "PS256"),
    ("rsa", "PS384"),
    ("rsa", "PS512"),
    ("p256", "ES256"),
    ("p384", "ES384"),
    ("p521", "ES512"),
    ("k256", "ES256K"),
    ("ed25519", "EdDSA"),
    ("ed448", "EdDSA"),
]
NAMED_EDDSA_CASES = [("ed25519", "Ed25519"), ("ed448", "Ed448")]
MLDSA_CASES = [("mldsa44", "ML-DSA-44"), ("mldsa65", "ML-DSA-65"), ("mldsa87", "ML-DSA-87")]
HMAC_CASES = [("HS256", 32), ("HS384", 48), ("HS512", 64)]
MAX = 65536


def private_key(family: str) -> Any:
    """Generate a private key of ``family`` with cryptography."""
    from cryptography.hazmat.primitives.asymmetric import (
        ec,
        ed448,
        ed25519,
        mldsa,
        rsa,
        x448,
        x25519,
    )

    makers: dict[str, Any] = {
        "rsa": lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "rsa1024": lambda: rsa.generate_private_key(public_exponent=65537, key_size=1024),  # noqa: S505 (weak key tests)
        "p256": lambda: ec.generate_private_key(ec.SECP256R1()),
        "p384": lambda: ec.generate_private_key(ec.SECP384R1()),
        "p521": lambda: ec.generate_private_key(ec.SECP521R1()),
        "k256": lambda: ec.generate_private_key(ec.SECP256K1()),
        "ed25519": ed25519.Ed25519PrivateKey.generate,
        "ed448": ed448.Ed448PrivateKey.generate,
        "x25519": x25519.X25519PrivateKey.generate,
        "x448": x448.X448PrivateKey.generate,
        "mldsa44": mldsa.MLDSA44PrivateKey.generate,
        "mldsa65": mldsa.MLDSA65PrivateKey.generate,
        "mldsa87": mldsa.MLDSA87PrivateKey.generate,
    }
    return makers[family]()


def write_private(
    path: Path, key: Any, password: bytes | None = None, *, der: bool = False
) -> Path:
    from cryptography.hazmat.primitives import serialization

    protection: Any = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    encoding = serialization.Encoding.DER if der else serialization.Encoding.PEM
    path.write_bytes(key.private_bytes(encoding, serialization.PrivateFormat.PKCS8, protection))
    return path


def write_public(path: Path, key: Any, *, der: bool = False) -> Path:
    from cryptography.hazmat.primitives import serialization

    encoding = serialization.Encoding.DER if der else serialization.Encoding.PEM
    public = key.public_key() if hasattr(key, "public_key") else key
    path.write_bytes(public.public_bytes(encoding, serialization.PublicFormat.SubjectPublicKeyInfo))
    return path


def write_json(path: Path, document: Any) -> Path:
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def key_entry(native: Any, kid: str | None = None, source: str = "test") -> Any:
    """A jwtscope key entry for a cryptography key object."""
    from jwtscope.keys import entry_from_native

    return entry_from_native(native, source, kid=kid)


def secret_entry(secret: bytes, *, password: bool = False, kid: str | None = None) -> Any:
    from jwtscope.keys import symmetric_key

    return symmetric_key(secret, "test secret", password=password, kid=kid)


def jose_sign(
    claims: dict[str, Any], entry: Any, alg: str, header: dict[str, Any] | None = None
) -> str:
    """Sign with jwtscope itself (PyJWT lacks Ed25519, Ed448 and ML-DSA)."""
    from jwtscope.jws import sign as jws_sign
    from jwtscope.keys import ALL_SIGNING

    body = json.dumps(claims).encode()
    return jws_sign(body, entry, alg, header=header or {}, allowed=ALL_SIGNING, max_bytes=MAX)


def jose_encrypt(
    plaintext: bytes,
    entry: Any,
    alg: str,
    enc: str = "A256GCM",
    header: dict[str, Any] | None = None,
) -> str:
    from jwtscope.jwe import encrypt
    from jwtscope.keys import ALL_KEY_MANAGEMENT, CONTENT_KEY_BYTES

    return encrypt(
        plaintext,
        entry,
        alg=alg,
        enc=enc,
        header=header or {},
        allowed_algs=ALL_KEY_MANAGEMENT,
        allowed_encs=list(CONTENT_KEY_BYTES),
        max_bytes=MAX,
        pbes2_count=1000,
    )


def header_of(token: str) -> dict[str, Any]:
    segment = token.split(".")[0]
    value: dict[str, Any] = json.loads(
        base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    )
    return value


def self_signed_certificate(private: Any, name: str = "jwtscope test") -> Any:
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(private, hashes.SHA256())
    )


@pytest.fixture(scope="session")
def rsa_private() -> Any:
    return private_key("rsa")
