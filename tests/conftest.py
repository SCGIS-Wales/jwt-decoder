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
