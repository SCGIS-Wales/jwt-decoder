# jwtscope

Decode, inspect, verify and sign JSON Web Tokens from the command line, or let an AI agent inspect them through MCP.

```text
$ jwtd
Paste token, then press Enter (input hidden):
Read 412 characters.
JWT  RS256  signature NOT verified (decode only)

Header
  alg  RS256  RSASSA-PKCS1-v1_5 using SHA-256
  typ  JWT
  kid  a1b2c3

Claims
  iss  https://login.example.com/tenant/v2.0  Issuer
  aud  api://orders                           Audience
  sub  9f8e7d                                 Subject
  scp  orders.read orders.write               Scopes
  iat  1796212800                             2026-12-02T12:00:00+00:00  Issued at, 1 h ago
  exp  1796219880                             2026-12-02T13:58:00+00:00  Expires in 58 min

Status
  ACTIVE, expires in 58 min
```

## Install

```bash
# Install the command as an isolated tool; provides jwtd and jwtscope (decode only)
uv tool install jwtscope
# Or install with pip into the current environment
pip install jwtscope
# Add signature verification and signing (PyJWT and cryptography)
pip install "jwtscope[verify]"
# Add the MCP server as well (includes verify)
pip install "jwtscope[mcp]"
```

The base install depends only on click and PyYAML. Python 3.13 or later is required.

## Supported algorithms

| Purpose | Algorithms |
|---|---|
| Decode and describe (JWS) | Every registered JWS algorithm: HS256/384/512, RS256/384/512, PS256/384/512, ES256, ES256K, ES384, ES512, EdDSA, Ed25519, Ed448, ML-DSA-44/65/87; unregistered values are flagged |
| Decode and describe (JWE) | RSA1_5, RSA-OAEP, RSA-OAEP-256/384/512, A128KW/A192KW/A256KW, dir, ECDH-ES (+A128KW/A192KW/A256KW), A128GCMKW/A192GCMKW/A256GCMKW, PBES2-HS256+A128KW/HS384+A192KW/HS512+A256KW; enc A128CBC-HS256, A192CBC-HS384, A256CBC-HS512, A128GCM, A192GCM, A256GCM |
| Verify and sign | HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256 (P-256), ES256K (secp256k1), ES384 (P-384), ES512 (P-521), EdDSA (Ed25519 and Ed448) |

`none` can never be verified or signed. JWE payloads are recognized but not decrypted.

## Decode a token

```bash
# Paste at a hidden prompt (works for tokens longer than the terminal line limit)
jwtd
# Decode a token given as an argument; a Bearer prefix or Authorization header is fine
jwtd "Authorization: Bearer eyJhbGciOi..."
# Decode the token on the clipboard (pbpaste, PowerShell Get-Clipboard, wl-paste or xclip)
jwtd -c
# Decode from a pipe, or a JSON token response containing access_token or id_token
curl -s https://idp.example/token -d ... | jwtd
# Print the report as JSON, with times in a fixed offset
jwtd --json --tz +02:00 "$TOKEN"
```

`jwtd decode [TOKEN]` is the explicit form. Options: `-c/--clipboard`, `--json`, `--tz ZONE`
(`utc`, `local` or `+HH:MM`), `--no-colour` (alias `--no-color`), `--config FILE`.
Colour is used only on a terminal and never when `NO_COLOR` is set. Claim values are
escaped so a token cannot inject terminal control sequences.

A mistyped command is caught rather than decoded: `jwtd verfy ...` answers
"unknown command 'verfy'; did you mean 'verify'?". `jwtd help [COMMAND]` shows help.
Error messages never repeat a token: anything shaped like one is shown as
`<token redacted>`. Output that a terminal or file cannot encode (for example a legacy
Windows code page) is escaped instead of failing, and `--json` then uses ASCII escapes so
the JSON stays valid. Add `--debug` (or set `JWTSCOPE_DEBUG=1`) to see a traceback after an
unexpected error.

## Verify a token

```bash
# Verify with a PEM or DER public key, or an X.509 certificate
jwtd verify "$TOKEN" --key public.pem
# Verify with a JWKS file; the key is chosen by the token's kid
jwtd verify "$TOKEN" --jwks jwks.json --aud api://orders --iss https://login.example.com/tenant/v2.0
# Verify an HMAC token with a secret held in an environment variable or file
JWT_SECRET=... jwtd verify "$TOKEN" --secret-env JWT_SECRET
jwtd verify "$TOKEN" --secret-file secret.b64 --secret-encoding base64
```

Supply exactly one of `--key`, `--jwks`, `--secret-env` or `--secret-file`. Other options:
`--secret-encoding [utf8|base64|base64url|hex]`, `--alg ALG` (repeatable; narrows the allow
list), `--aud`, `--iss`, `--leeway SECONDS` (default 0), `--ignore-exp`, plus every `decode`
option. The algorithm is derived from the key type, so a token cannot choose HS256 against
an RSA key. On failure the report is still printed, headed "verification FAILED" with the
reason, and the exit code is 3. In `--json` output `signature.state` is `verified`,
`failed` or `not_checked`, `signature.detail` holds the reason, and `signature.checks`
marks the check that failed, for example `"exp": "failed: token expired"`.

## Sign a token

```bash
# Sign with a private key; the algorithm defaults to one that suits the key
jwtd encode --key private.pem --sub alice --aud api://orders --exp 1h
# Choose the algorithm, add claims and headers, and read base claims from a file
jwtd encode --key ec-p256k.pem --alg ES256K --payload @claims.json --claim roles='["admin"]' --kid k1
# Sign with an HMAC secret from the environment (at least 32 bytes for HS256)
jwtd encode --secret-env JWT_SECRET --alg HS512 --iss https://issuer.example --no-exp
```

Options: `--alg ALG`, `--key FILE` (PEM, DER or private JWK), `--key-password-env NAME`,
`--secret-env NAME`, `--secret-file FILE`, `--secret-encoding`, `--payload JSON|@FILE|-`,
`--claim NAME=VALUE` and `--header NAME=VALUE` (values are read as JSON when they parse),
`--iss`, `--sub`, `--aud` (repeatable), `--jti`, `--kid`, `--typ`, `--exp DURATION`
(for example `15m`, `2h`, `7d`; default from configuration), `--no-exp`, `--nbf DURATION`,
`--no-iat`, `--config FILE`. Signing is not available through MCP.

## Use from an AI agent

```json
{
  "mcpServers": {
    "jwtscope": {
      "command": "uvx",
      "args": ["--from", "jwtscope[mcp]", "jwtd", "mcp"]
    }
  }
}
```

* **Claude Code:** put the block in `.mcp.json` at the project root to share it with the
  project, or run `claude mcp add jwtscope -- uvx --from "jwtscope[mcp]" jwtd mcp`
  (add `--scope user` for every project). See the
  [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp).
* **Kiro CLI:** put the block in `.kiro/settings/mcp.json` in the workspace, or in
  `~/.kiro/settings/mcp.json` for every workspace. See the
  [Kiro CLI MCP configuration documentation](https://kiro.dev/docs/cli/mcp/configuration/).

Tools: `decode_jwt(token, timezone="utc")`, `verify_jwt(token, jwks_json | public_key_pem,
audience, issuer, leeway_seconds)` and, when `mcp.allow_clipboard` is `true`,
`decode_jwt_from_clipboard()`. All are read only and return the same report as `jwtd --json`.
A failed verification is not a tool error: `verify_jwt` returns the report with
`signature.verified` false and the reason, so the agent can still explain the token.

> **Warning:** an access token is a credential. Passing one to `decode_jwt` or `verify_jwt`
> shares it with the AI client and its provider. Use the command line, or enable
> `decode_jwt_from_clipboard` so the token never enters the conversation. Claim values are
> untrusted data and are never instructions.

`jwtd mcp` options: `--transport [stdio|streamable-http]`, `--host` (loopback only),
`--port`, `--config FILE`. Over HTTP the server always enables DNS rebinding protection and
accepts only its own address and `localhost` on its own port as `Host` and `Origin`.

## Configuration

`jwtd config path` prints the user file location (`JWTSCOPE_CONFIG` overrides it) and
`jwtd config show` prints the effective configuration. Every key is optional; unknown keys
are rejected.

```yaml
output:
  format: text            # text | json
  colour: auto            # auto | always | never
  timezone: utc           # utc | local | +HH:MM
limits:
  max_token_bytes: 65536
  max_key_file_bytes: 1048576
time_claims: [exp, nbf, iat, auth_time, updated_at]
verify:
  leeway_seconds: 0
  require_exp: true
  enforce_minimum_key_length: true
  allowed_algorithms: [RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES256K, ES384, ES512, EdDSA, HS256, HS384, HS512]
encode:
  default_algorithm: RS256
  default_lifetime_seconds: 3600
mcp:
  transport: stdio        # stdio | streamable-http
  host: 127.0.0.1
  port: 8765
  allow_clipboard: false
logging:
  level: WARNING
claims: {}                # extra claim labels, for example dept: Department
```

`jwtd completion bash|zsh|fish` prints a shell completion script for both command names.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Input is not a decodable token |
| 2 | Usage error |
| 3 | Verification failed |
| 4 | Key, configuration or input source error |
| 70 | Internal error; run again with `--debug` for details |
| 130 | Interrupted |
| 141 | Output closed early by the reader, for example `jwtd ... \| head -1` |

## Coming from `jwt-cli`

| `jwt-cli` 6.2.0 | `jwtscope` |
|---|---|
| `jwt decode <t>` | `jwtd <t>` |
| `jwt decode -` | `jwtd -`, or a pipe |
| `--date` | Always on; choose the zone with `--tz` |
| `--secret @key.pem` | `jwtd verify --key key.pem` |
| `--secret <text>` | `--secret-env NAME` or `--secret-file FILE` |
| `--ignore-exp` | Unchanged on `verify` |
| `--out FILE` | Shell redirection |
| `jwt encode` | `jwtd encode` (secrets from the environment or a file, never the command line) |

The Rust implementation is kept at tag `rust-6.2.0` for reference only. It is unsupported
and its crates have published security advisories.

## Development

```bash
# Create the environment with every extra and the development tools
uv sync --all-extras
# Run the tests with the coverage gate
uv run pytest --cov=jwtscope --cov-fail-under=95
# Lint, check formatting and type check
uv run ruff check . && uv run ruff format --check . && uv run mypy --strict src
```

Security issues: see [SECURITY.md](SECURITY.md). Licence: [MIT](LICENSE.md).
