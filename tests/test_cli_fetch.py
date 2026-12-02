import json
from typing import Any

import pytest
from mcp import Client

from jwtscope.cli import main
from jwtscope.config import Config
from jwtscope.constants import EXIT_INPUT_ERROR, EXIT_OK, EXIT_USAGE, EXIT_VERIFY_FAILED
from jwtscope.mcp_server import build_server, mcp_client_config

from . import idp
from .conftest import FUTURE, KeyFiles, sign
from .https_server import Reply, Server


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def server(server: Server, monkeypatch: pytest.MonkeyPatch) -> Server:
    """The shared local server, trusted through SSL_CERT_FILE as a user would trust a CA."""
    monkeypatch.setenv("SSL_CERT_FILE", str(server.ca_file))
    return server


def publish(server: Server, rsa_keys: KeyFiles, *, issuer_path: str = "/tenant/v2.0") -> str:
    """Serve a discovery document and key set; return the issuer."""
    issuer = server.base + issuer_path
    key = {**idp.rsa_public_jwk(rsa_keys.private.public_key()), "kid": "k1", "use": "sig"}
    server.routes["/keys"] = Reply(200, json.dumps({"keys": [key]}).encode())
    server.routes[f"{issuer_path}/.well-known/openid-configuration"] = Reply(
        200, json.dumps({"issuer": issuer, "jwks_uri": server.base + "/keys"}).encode()
    )
    return issuer


def token_for(rsa_keys: KeyFiles, iss: str, kid: str = "k1") -> str:
    return sign({"iss": iss, "sub": "a", "exp": FUTURE}, rsa_keys.private, "RS256", kid=kid)


def verify_json(*args: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    code = main(["verify", "--json", *args])
    out = capsys.readouterr().out
    return code, json.loads(out) if out else {}


def test_verify_with_keys_from_a_jwks_url(
    server: Server, rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    publish(server, rsa_keys)
    token = token_for(rsa_keys, "https://issuer.example")
    code, report = verify_json(token, "--jwks-url", server.base + "/keys", capsys=capsys)
    assert code == EXIT_OK
    assert report["signature"]["verified"] is True
    assert report["signature"]["checks"]["iss"] == "not checked"
    assert main(["verify", token, "--jwks-url", server.base + "/keys"]) == EXIT_OK
    assert server.hits["/keys"] == 1, "the second run uses the cache"


def test_verify_with_openid_connect_discovery_pins_the_issuer(
    server: Server, rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    issuer = publish(server, rsa_keys)
    code, report = verify_json(token_for(rsa_keys, issuer), "--oidc", issuer, capsys=capsys)
    assert code == EXIT_OK
    assert report["signature"]["checks"]["iss"] == "ok"
    code, report = verify_json(
        token_for(rsa_keys, "https://someone.else.example"), "--oidc", issuer, capsys=capsys
    )
    assert code == EXIT_VERIFY_FAILED
    assert report["signature"]["checks"]["iss"].startswith("failed: issuer mismatch")


def test_multi_tenant_discovery_leaves_the_issuer_unchecked(
    server: Server, rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    publish(server, rsa_keys)
    server.routes["/common/v2.0/.well-known/openid-configuration"] = Reply(
        200,
        json.dumps(
            {"issuer": server.base + "/{tenantid}/v2.0", "jwks_uri": server.base + "/keys"}
        ).encode(),
    )
    token = token_for(rsa_keys, server.base + "/any-tenant/v2.0")
    code, report = verify_json(token, "--oidc", server.base + "/common/v2.0", capsys=capsys)
    assert code == EXIT_OK
    assert report["signature"]["checks"]["iss"] == "not checked"


def test_unknown_kid_refetches_rotated_keys(
    server: Server, rsa_keys: KeyFiles, other_rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    publish(server, rsa_keys)
    url = server.base + "/keys"
    assert main(["verify", token_for(rsa_keys, "https://i.example"), "--jwks-url", url]) == 0
    capsys.readouterr()
    rotated = {**idp.rsa_public_jwk(other_rsa_keys.private.public_key()), "kid": "k2"}
    server.routes["/keys"] = Reply(200, json.dumps({"keys": [rotated]}).encode())
    token = sign({"sub": "a", "exp": FUTURE}, other_rsa_keys.private, "RS256", kid="k2")
    code, report = verify_json(token, "--jwks-url", url, capsys=capsys)
    assert code == EXIT_VERIFY_FAILED, "a refresh within a minute of the last fetch is refused"
    assert server.hits["/keys"] == 1
    assert any("fetch.min_refresh_interval_seconds" in w for w in report["warnings"])


def test_fetch_problems_exit_with_input_error(
    server: Server, rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    server.routes["/keys"] = Reply(404)
    token = token_for(rsa_keys, "https://i.example")
    assert main(["verify", token, "--jwks-url", server.base + "/keys"]) == EXIT_INPUT_ERROR
    assert "answered HTTP 404 Not Found" in capsys.readouterr().err


@pytest.mark.parametrize("option", ["--jwks-url", "--oidc"])
def test_key_urls_must_be_https(
    option: str, rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = token_for(rsa_keys, "https://i.example")
    assert main(["verify", token, option, "http://idp.example/keys"]) == EXIT_USAGE
    assert "is not an HTTPS URL" in capsys.readouterr().err


def test_a_key_source_is_still_required(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", "a.b.c"]) == EXIT_USAGE
    assert "--jwks-url, --oidc" in capsys.readouterr().err


# ---- MCP ----


def networked(cfg: Config, *prefixes: str) -> Config:
    mcp = {**cfg["mcp"], "allow_network": True, "allowed_key_urls": list(prefixes)}
    return {**cfg, "mcp": mcp}  # type: ignore[typeddict-item]


@pytest.mark.anyio
async def test_mcp_fetching_is_off_unless_allowed(
    cfg: Config, server: Server, rsa_keys: KeyFiles
) -> None:
    issuer = publish(server, rsa_keys)
    token = token_for(rsa_keys, issuer)
    async with Client(build_server(cfg)) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert tools["verify_jwt"].annotations.open_world_hint is False
        result = await client.call_tool("verify_jwt", {"token": token, "oidc_issuer": issuer})
        assert result.is_error
        assert "fetching keys is switched off" in result.content[0].text
    assert server.hits == {}


@pytest.mark.anyio
async def test_mcp_fetches_keys_from_allowed_urls_only(
    cfg: Config, server: Server, rsa_keys: KeyFiles
) -> None:
    issuer = publish(server, rsa_keys)
    token = token_for(rsa_keys, issuer)
    async with Client(build_server(networked(cfg, server.base + "/"))) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert tools["verify_jwt"].annotations.open_world_hint is True
        result = await client.call_tool("verify_jwt", {"token": token, "oidc_issuer": issuer})
        assert result.structured_content["signature"]["verified"] is True
        assert result.structured_content["signature"]["checks"]["iss"] == "ok"
        result = await client.call_tool(
            "verify_jwt", {"token": token, "jwks_url": server.base + "/keys"}
        )
        assert result.structured_content["signature"]["verified"] is True
    async with Client(build_server(networked(cfg, server.base + "/elsewhere"))) as client:
        result = await client.call_tool("verify_jwt", {"token": token, "oidc_issuer": issuer})
        assert result.is_error
        assert "is not under an entry of mcp.allowed_key_urls" in result.content[0].text


@pytest.mark.anyio
async def test_mcp_follows_redirects_only_to_allowed_urls(
    cfg: Config, server: Server, rsa_keys: KeyFiles
) -> None:
    publish(server, rsa_keys)
    server.routes["/allowed/keys"] = Reply(302, b"", {"Location": server.base + "/keys"})
    token = token_for(rsa_keys, "https://i.example")
    async with Client(build_server(networked(cfg, server.base + "/allowed"))) as client:
        result = await client.call_tool(
            "verify_jwt", {"token": token, "jwks_url": server.base + "/allowed/keys"}
        )
        assert result.is_error
        assert "which is not an allowed URL" in result.content[0].text
    assert "/keys" not in server.hits


@pytest.mark.anyio
async def test_mcp_checks_the_jwks_uri_a_discovery_document_names(
    cfg: Config, server: Server, rsa_keys: KeyFiles
) -> None:
    issuer = publish(server, rsa_keys)
    async with Client(build_server(networked(cfg, issuer))) as client:
        result = await client.call_tool(
            "verify_jwt", {"token": token_for(rsa_keys, issuer), "oidc_issuer": issuer}
        )
        assert result.is_error
        assert f"{server.base}/keys is not under an entry of mcp.allowed_key_urls" in (
            result.content[0].text
        )
    assert "/keys" not in server.hits


@pytest.mark.anyio
async def test_mcp_needs_exactly_one_key_source(cfg: Config, token: str) -> None:
    async with Client(build_server(cfg)) as client:
        result = await client.call_tool(
            "verify_jwt", {"token": token, "jwks_url": "https://a.example/k", "jwks_json": "{}"}
        )
        assert result.is_error
        assert "supply exactly one of jwks_json, public_key_pem, oidc_issuer and jwks_url" in (
            result.content[0].text
        )


@pytest.mark.parametrize(
    ("client", "expected"),
    [
        (
            "claude",
            {
                "mcpServers": {
                    "jwtscope": {
                        "command": "uvx",
                        "args": ["--from", "jwtscope[mcp]", "jwtd", "mcp"],
                    }
                }
            },
        ),
        (
            "kiro",
            {
                "mcpServers": {
                    "jwtscope": {
                        "command": "uvx",
                        "args": ["--from", "jwtscope[mcp]", "jwtd", "mcp"],
                    }
                }
            },
        ),
        (
            "vscode",
            {
                "servers": {
                    "jwtscope": {
                        "type": "stdio",
                        "command": "uvx",
                        "args": ["--from", "jwtscope[mcp]", "jwtd", "mcp"],
                    }
                }
            },
        ),
    ],
)
def test_print_config_for_each_client(
    client: str, expected: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["mcp", "--print-config", client]) == EXIT_OK
    captured = capsys.readouterr()
    assert json.loads(captured.out) == expected == mcp_client_config(client)
    assert captured.err.startswith("(put this in ")
