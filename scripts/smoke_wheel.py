"""Smoke test an installed jwtscope wheel by running it the way a user would.

Run it with the interpreter of the environment that holds the wheel, for example
``.smoke/bin/python -I scripts/smoke_wheel.py``. Each passing check prints
``ok: <name>``; the first failure stops the run with exit code 1.
"""

import asyncio
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path

TIMEOUT_SECONDS = 60
VERSION_PATTERN = re.compile(r"^jwtscope \d+\.\d+\.\d+")
REQUIRED_TOOLS = frozenset({"decode_jwt", "verify_jwt"})
CHILD_ENV = {"JWTSCOPE_CONFIG": "", "PYTHONIOENCODING": "utf-8"}
SMOKE_SUBJECT = "smoke"


class SmokeError(Exception):
    """A smoke check found the installed package misbehaving."""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


SAMPLE_TOKEN = ".".join(
    (
        _b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()),
        _b64(json.dumps({"sub": "smoke", "iat": 1796216400}).encode()),
        _b64(b"not a real signature"),
    )
)


SMOKE_TENANT = "00000000-0000-0000-0000-000000000001"
PROFILE_TOKEN = ".".join(
    (
        _b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "smoke"}).encode()),
        _b64(
            json.dumps(
                {
                    "iss": f"https://login.microsoftonline.com/{SMOKE_TENANT}/v2.0",
                    "tid": SMOKE_TENANT,
                    "azpacr": "2",
                    "costCentre": 4711,
                }
            ).encode()
        ),
        _b64(b"not a real signature"),
    )
)


def jwtd_path() -> Path:
    """Return the ``jwtd`` console script installed beside this interpreter."""
    name = "jwtd.exe" if os.name == "nt" else "jwtd"
    return Path(sys.executable).parent / name


def run_jwtd(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the installed ``jwtd`` with a clean configuration."""
    return subprocess.run(
        [str(jwtd_path()), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, **CHILD_ENV},
        timeout=TIMEOUT_SECONDS,
        check=False,
    )


def check_version() -> None:
    result = run_jwtd("--version")
    if result.returncode != 0 or not VERSION_PATTERN.match(result.stdout):
        raise SmokeError(f"unexpected version output {result.stdout!r} (exit {result.returncode})")


def check_decode() -> None:
    result = run_jwtd(SAMPLE_TOKEN)
    if result.returncode != 0 or "signature NOT verified" not in result.stdout:
        raise SmokeError(f"decoding the sample token failed (exit {result.returncode})")


def check_profiles() -> None:
    """Recognise an issuer and explain a claim value, which needs the packaged data files."""
    result = run_jwtd("--json", PROFILE_TOKEN)
    if result.returncode != 0:
        raise SmokeError(f"decoding the profile sample failed (exit {result.returncode})")
    report = json.loads(result.stdout)
    if (report["profile"] or {}).get("id") != "entra-v2":
        raise SmokeError("the packaged issuer profiles did not recognise Microsoft Entra ID")
    if report["claim_info"]["azpacr"]["value_note"] != "certificate":
        raise SmokeError("the packaged claim value descriptions are missing")
    if report["claim_info"]["costCentre"]["known"]:
        raise SmokeError("a custom claim was not marked as custom")


async def _tool_names() -> list[str]:
    from mcp import Client, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=str(jwtd_path()), args=["mcp"], env=dict(CHILD_ENV))
    # The SDK binds sys.stderr as a default argument when it is first imported, which may be a
    # stream without a file descriptor; the process's own stderr always has one.
    errlog = sys.__stderr__ or sys.stderr
    async with Client(stdio_client(params, errlog=errlog)) as client:
        return [tool.name for tool in (await client.list_tools()).tools]


def check_mcp() -> None:
    names = asyncio.run(asyncio.wait_for(_tool_names(), TIMEOUT_SECONDS))
    missing = REQUIRED_TOOLS - set(names)
    if missing:
        raise SmokeError(f"the MCP server lacks {', '.join(sorted(missing))}")


def check_print_config() -> None:
    """Print the MCP client configuration a user pastes into VS Code."""
    result = run_jwtd("mcp", "--print-config", "vscode")
    if result.returncode != 0:
        raise SmokeError(f"jwtd mcp --print-config failed (exit {result.returncode})")
    server = json.loads(result.stdout)["servers"]["jwtscope"]
    if server["type"] != "stdio" or server["args"][-2:] != ["jwtd", "mcp"]:
        raise SmokeError(f"unexpected MCP client configuration {server!r}")


def _write_ec_key(folder: Path, name: str) -> tuple[Path, Path]:
    """Write a fresh P-256 key pair as PEM files and return (private, public) paths."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    private = folder / f"{name}.pem"
    public = folder / f"{name}.pub.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return private, public


def check_jwe() -> None:
    """Sign and encrypt a token with the installed CLI, then decrypt it again."""
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        signer, _ = _write_ec_key(folder, "signer")
        recipient, recipient_public = _write_ec_key(folder, "recipient")
        made = run_jwtd(
            "encode",
            "--key",
            str(signer),
            "--sub",
            SMOKE_SUBJECT,
            "--encrypt-to",
            str(recipient_public),
        )
        if made.returncode != 0:
            raise SmokeError(f"encrypting a token failed (exit {made.returncode})")
        opened = run_jwtd("decrypt", made.stdout.strip(), "--key", str(recipient), "--json")
        if opened.returncode != 0:
            raise SmokeError(f"decrypting the token failed (exit {opened.returncode})")
        report = json.loads(opened.stdout)
        if not report["encryption"]["decrypted"] or report["claims"]["sub"] != SMOKE_SUBJECT:
            raise SmokeError("the decrypted token does not hold the claims that were encrypted")


CHECKS: dict[str, Callable[[], None]] = {
    "version": check_version,
    "decode": check_decode,
    "profiles": check_profiles,
    "mcp": check_mcp,
    "print-config": check_print_config,
    "jwe": check_jwe,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run the named checks, or all of them, and return a process exit code."""
    names = list(argv) if argv else list(CHECKS)
    unknown = [name for name in names if name not in CHECKS]
    if unknown:
        print(f"unknown check: {', '.join(unknown)}", file=sys.stderr)
        return 2
    for name in names:
        try:
            CHECKS[name]()
        except Exception as exc:  # any failure, expected or not, fails the check
            print(f"FAILED: {name}: {exc}", file=sys.stderr)
            return 1
        print(f"ok: {name}")
    print("smoke: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
