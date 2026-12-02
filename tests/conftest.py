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
