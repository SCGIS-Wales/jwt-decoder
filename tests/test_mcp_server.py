import json
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

from jwtscope.cli import main
from jwtscope.config import Config
from jwtscope.constants import EXIT_INPUT_ERROR, EXIT_USAGE
from jwtscope.mcp_server import build_server, is_loopback, run_server

from .conftest import FUTURE, KeyFiles, make_token, sign


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def enabled(cfg: Config) -> Config:
    return {**cfg, "mcp": {**cfg["mcp"], "allow_clipboard": True}}  # type: ignore[typeddict-item]


@pytest.mark.anyio
async def test_tools_are_listed_in_fixed_order_and_read_only(cfg: Config) -> None:
    async with Client(build_server(cfg)) as client:
        tools = (await client.list_tools()).tools
        assert [t.name for t in tools] == ["decode_jwt", "verify_jwt"]
        assert all(
            t.annotations.read_only_hint and not t.annotations.open_world_hint for t in tools
        )
        assert all(t.output_schema for t in tools)
        assert all("untrusted" in (t.description or "") for t in tools)
        assert client.protocol_version == "2026-07-28"


@pytest.mark.anyio
async def test_decode_tool_returns_the_report_without_the_token(cfg: Config, token: str) -> None:
    async with Client(build_server(cfg)) as client:
        result = await client.call_tool("decode_jwt", {"token": f"Bearer {token}"})
        assert result.is_error is False
        assert result.structured_content["claims"]["sub"] == "abc"
        assert result.structured_content["signature"]["verified"] is False
        assert token not in json.dumps(result.structured_content)
        assert token.rsplit(".", 1)[1] not in str(result.content)


@pytest.mark.anyio
async def test_malformed_token_is_a_tool_error_not_a_protocol_error(cfg: Config) -> None:
    async with Client(build_server(cfg)) as client:
        result = await client.call_tool("decode_jwt", {"token": "3f9a8b7c6d5e4f3a2b1c"})
        assert result.is_error is True
        assert "not a JWT" in result.content[0].text
        assert "3f9a8b7c6d5e4f3a2b1c" not in result.content[0].text


@pytest.mark.anyio
async def test_oversized_token_is_refused(cfg: Config) -> None:
    async with Client(build_server(cfg)) as client:
        result = await client.call_tool("decode_jwt", {"token": "a" * 200_000})
        assert result.is_error is True
        assert "limit" in result.content[0].text


@pytest.mark.anyio
async def test_verify_tool_with_inline_pem(cfg: Config, rsa_keys: KeyFiles) -> None:
    token = sign({"sub": "a", "exp": FUTURE}, rsa_keys.private, "RS256")
    async with Client(build_server(cfg)) as client:
        result = await client.call_tool(
            "verify_jwt", {"token": token, "public_key_pem": rsa_keys.public_pem.read_text()}
        )
        assert result.structured_content["signature"]["verified"] is True
        assert result.structured_content["signature"]["checks"]["exp"] == "ok"


@pytest.mark.anyio
async def test_verify_tool_with_jwks_and_failures(
    cfg: Config, ed25519_keys: KeyFiles, other_rsa_keys: KeyFiles
) -> None:
    good = sign({"exp": FUTURE, "aud": "x"}, ed25519_keys.private, "EdDSA", kid="k3")
    jwks = ed25519_keys.jwks.read_text()
    async with Client(build_server(cfg)) as client:
        ok = await client.call_tool(
            "verify_jwt", {"token": good, "jwks_json": jwks, "audience": "x", "leeway_seconds": 5}
        )
        assert ok.structured_content["signature"]["checks"]["aud"] == "ok"
        bad = await client.call_tool(
            "verify_jwt", {"token": good, "jwks_json": jwks, "audience": "y"}
        )
        assert bad.is_error is True
        assert "audience mismatch" in bad.content[0].text
        wrong = sign({"exp": FUTURE}, other_rsa_keys.private, "RS256", kid="k3")
        result = await client.call_tool("verify_jwt", {"token": wrong, "jwks_json": jwks})
        assert result.is_error is True
        negative = await client.call_tool(
            "verify_jwt", {"token": good, "jwks_json": jwks, "leeway_seconds": -1}
        )
        assert negative.is_error is True
        head = make_token({"alg": "RSA-OAEP", "enc": "A256GCM"}, {}).split(".")[0]
        jwe = await client.call_tool("verify_jwt", {"token": f"{head}.a.b.c.d", "jwks_json": jwks})
        assert jwe.is_error is True


@pytest.mark.anyio
async def test_verify_tool_refuses_symmetric_jwks(cfg: Config, token: str) -> None:
    jwks = json.dumps({"keys": [{"kty": "oct", "k": "c2VjcmV0"}]})
    async with Client(build_server(cfg)) as client:
        result = await client.call_tool("verify_jwt", {"token": token, "jwks_json": jwks})
        assert result.is_error is True


@pytest.mark.anyio
async def test_clipboard_tool_exists_only_when_enabled(
    cfg: Config, token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("jwtscope.mcp_server.read_clipboard", lambda platform: token)
    async with Client(build_server(enabled(cfg))) as client:
        assert "decode_jwt_from_clipboard" in [t.name for t in (await client.list_tools()).tools]
        result = await client.call_tool("decode_jwt_from_clipboard", {})
        assert result.structured_content["claims"]["sub"] == "abc"


@pytest.mark.anyio
async def test_clipboard_tool_hides_plain_text(
    cfg: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "jwtscope.mcp_server.read_clipboard", lambda platform: "my secret shopping list"
    )
    async with Client(build_server(enabled(cfg))) as client:
        result = await client.call_tool("decode_jwt_from_clipboard", {})
        assert result.is_error is True
        assert "clipboard does not contain a JWT" in result.content[0].text
        assert "shopping" not in result.content[0].text


@pytest.mark.anyio
async def test_clipboard_tool_reports_missing_clipboard(
    cfg: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    from jwtscope.errors import TokenInputError

    def missing(platform: str) -> str:
        raise TokenInputError("no clipboard command is available")

    monkeypatch.setattr("jwtscope.mcp_server.read_clipboard", missing)
    async with Client(build_server(enabled(cfg))) as client:
        result = await client.call_tool("decode_jwt_from_clipboard", {})
        assert result.is_error is True


@pytest.mark.anyio
async def test_stdio_server_starts_from_the_console_script(token: str, tmp_path: Path) -> None:
    errlog = (tmp_path / "server.log").open("w+")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "jwtscope", "mcp"],
        env={"JWTSCOPE_CONFIG": "", "PYTHONIOENCODING": "utf-8"},
    )
    from mcp.client.stdio import stdio_client

    async with Client(stdio_client(params, errlog=errlog)) as client:
        result = await client.call_tool("decode_jwt", {"token": token})
        assert result.is_error is False
    errlog.seek(0)
    assert token not in errlog.read()


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("::1", True),
        ("[::1]", True),
        ("localhost", True),
        ("0.0.0.0", False),
        ("192.168.1.10", False),
        ("example.com", False),
    ],
)
def test_is_loopback(host: str, expected: bool) -> None:
    assert is_loopback(host) is expected


def test_http_transport_refuses_non_loopback_hosts() -> None:
    assert main(["mcp", "--transport", "streamable-http", "--host", "0.0.0.0"]) == EXIT_USAGE


def test_stdio_runner_calls_the_sdk(cfg: Config, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []
    monkeypatch.setattr("mcp.server.MCPServer.run", lambda self, **kwargs: calls.append(kwargs))
    run_server(cfg, "stdio", "127.0.0.1", 8765)
    assert calls == [{"transport": "stdio"}]


def test_missing_extra_gives_install_hint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "mcp.server", None)
    assert main(["mcp"]) == EXIT_INPUT_ERROR
    assert 'pip install "jwtscope[mcp]"' in capsys.readouterr().err
