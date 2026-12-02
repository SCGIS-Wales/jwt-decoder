"""Shared test fixtures and helpers."""

import base64
import json
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from typing import Any

import pytest

from jwtscope.config import Config, load_algorithm_glossary, load_claim_glossary, load_config
from jwtscope.report import Report, build_report
from jwtscope.tokens import parse_token

NOW = datetime(2026, 12, 2, 13, 0, tzinfo=UTC)
NOW_EPOCH = 1796216400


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
    return build_report(parsed, cfg, NOW, tz, load_algorithm_glossary())


@pytest.fixture(autouse=True)
def isolated_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep the developer's own configuration out of every test."""
    monkeypatch.setattr("jwtscope.config.default_config_dir", lambda: tmp_path / "app")
    monkeypatch.delenv("JWTSCOPE_CONFIG", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)


@pytest.fixture
def cfg() -> Config:
    return load_config(env={})


@pytest.fixture
def token() -> str:
    return make_token(
        {"alg": "RS256", "typ": "JWT", "kid": "a1"}, {"iss": "https://issuer.example", "sub": "abc"}
    )


@pytest.fixture
def glossary(cfg: Config) -> dict[str, str]:
    return load_claim_glossary(cfg)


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
) -> list[tuple[tuple[str, ...], dict[str, Any]]]:
    """Replace shutil.which and subprocess.run; record each call."""
    import subprocess

    calls: list[tuple[tuple[str, ...], dict[str, Any]]] = []

    def which(name: str) -> str | None:
        return name if name in available else None

    def run(argv: tuple[str, ...], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((tuple(argv), {"shell": kwargs.get("shell")}))
        if error is not None:
            raise error
        return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr="")

    monkeypatch.setattr("jwtscope.inputs.shutil.which", which)
    monkeypatch.setattr("jwtscope.inputs.subprocess.run", run)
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
