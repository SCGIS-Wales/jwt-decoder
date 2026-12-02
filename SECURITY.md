# Security policy

## Supported versions

| Version | Supported |
|---|---|
| Latest release on PyPI | Yes |
| Older releases | No; upgrade to the latest |
| Rust `jwt-cli` 6.x (tag `rust-6.2.0`) | No; its crates have published advisories |

## Reporting a vulnerability

Report vulnerabilities privately through
[GitHub security advisories](https://github.com/SCGIS-Wales/jwt-decoder/security/advisories/new).
Do not open a public issue, and never include a real token, key or secret in a report.
You should receive an acknowledgement within five working days.

## Security model

| Threat | Control |
|---|---|
| Algorithm confusion and `alg: none` | Permitted algorithms are derived from the key type, intersected with the configured allow list. The token header only selects among them. `none` can never be enabled, for verification or for signing. |
| Weak HMAC secrets | Secrets shorter than the hash output (RFC 7518 section 3.2) are refused when verifying and when signing. |
| Expired tokens accepted | Leeway defaults to 0 seconds and is visible in configuration. `exp` is required for verification unless `--ignore-exp` is passed. |
| Secrets in shell history and the process list | There is no `--secret` option. HMAC secrets and key passwords come from an environment variable or a file. Tokens can come from a hidden prompt, the clipboard or a pipe. |
| Terminal escape injection | Claim values are attacker controlled. Text output escapes every control and format character. |
| Prompt injection through claims (MCP) | Structured results, an explicit warning in every tool description, and the raw token is never echoed. |
| Token leakage in logs | Every error message, usage message, traceback and log record passes through a redactor that replaces anything shaped like a token or a long base64 value with `<token redacted>`; tests cover each path. A mistyped command is refused, never decoded or echoed. |
| Resource exhaustion | One bounded reader serves every source (argument, pipe, clipboard, payload, key and secret files), so pipes and devices cannot bypass the configured limits; input above a limit is refused, never truncated. |
| Malicious configuration | `yaml.safe_load` only, unknown keys rejected, values validated. |
| Supply chain | Small base dependency set (click and PyYAML), `uv.lock` committed, exact uv and hatchling versions, actions pinned by commit SHA and audited with zizmor, least privilege workflow permissions, `pip-audit` and CodeQL in CI, Dependabot with a seven day cooldown, PyPI trusted publishing with attestations, and every release ships `SHA256SUMS`, a CycloneDX SBOM and build provenance. See [RELEASING.md](RELEASING.md). |
| Open network listener and DNS rebinding | The MCP HTTP transport refuses any host that is not a loopback address, and always passes explicit DNS rebinding protection that accepts only its own address and `localhost` on its port as `Host` and `Origin`, whatever spelling of the address was given. |
| AI clients minting tokens | Signing (`jwtd encode`) is available on the command line only and is never exposed as an MCP tool. |

An access token is a credential. Passing one to the `decode_jwt` or `verify_jwt` MCP tool
shares it with the AI client and its provider. The command line and the opt-in
`decode_jwt_from_clipboard` tool avoid that.
