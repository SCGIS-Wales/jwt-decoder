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
| Weak keys | HMAC secrets shorter than the hash output (RFC 7518 section 3.2) and RSA keys under 2048 bits are refused when signing, verifying, encrypting and decrypting while `verify.enforce_minimum_key_length` is true. Key wrap and direct keys must be exactly the size their algorithm needs. |
| Keys used for the wrong purpose | JWK `use`, `key_ops` and `alg` are honoured: a key marked for encryption never verifies a signature, and a key pinned to one algorithm is used with that algorithm only. |
| Private keys handed out by mistake | Verifying and encrypting take public keys and certificates only. A file or JWKS that holds a private key is refused with the reason, and the MCP server never accepts a private or symmetric key. |
| Tokens from another tenant accepted (Microsoft Entra ID) | Entra signs the tokens of every tenant with the same keys, so a valid signature alone proves little. `--tenant` (or `tenant` on the MCP tool) accepts only that tenant's issuers, and when an Entra signature holds without an issuer check the report warns that a token from any tenant would have passed. |
| Keys fetched from the network (`--oidc`, `--jwks-url`) | The URL always comes from you, never from the token, and profile hints use placeholders, never token values. HTTPS only, redirects included (at most three); certificates are always verified, against the operating system's trust store or the bundle named by `SSL_CERT_FILE`. URLs holding a user name or password are refused. A discovery document must name exactly the issuer it was fetched for (OpenID Connect Discovery section 4.3), and multi tenant documents pin no issuer, so the shared key warning still applies. Responses are capped at `limits.max_fetch_bytes` and parsed as strict JSON. A key set holding private or symmetric key material is refused whole. Retries are bounded, with backoff and jitter, and `Retry-After` is honoured up to 30 seconds. A token with an unknown `kid` refreshes the keys at most once per `fetch.min_refresh_interval_seconds`, so tokens with random key IDs cannot make jwtscope flood an issuer. |
| Key cache | Only public keys and the discovery `issuer`, `jwks_uri` and `access_token_issuer` are stored, never a token. Files are written atomically with mode 600, in a folder created with mode 700. On Linux and macOS a cache file that is not yours or that others can write is ignored, as is an entry recorded for another URL. Cached keys are used past their lifetime only when the issuer cannot be reached, for at most `fetch.max_stale_seconds`, and always with a warning. |
| Expired tokens accepted | Leeway defaults to 60 seconds, the clock skew common verifiers allow, and is visible in configuration (`verify.leeway_seconds`); `verify --leeway 0`, or `verify.leeway_seconds: 0`, checks times strictly. `exp` is required for verification unless `--ignore-exp` is passed. |
| Secrets in shell history and the process list | There is no `--secret` option. HMAC secrets and key passwords come from an environment variable or a file. Tokens can come from a hidden prompt, the clipboard or a pipe. |
| Terminal escape injection | Claim values are attacker controlled. Text output escapes every control and format character, line and paragraph separators included. `--get` prints raw values only to a pipe or file, for scripts, and escapes them on a terminal. |
| Prompt injection through claims (MCP) | Structured results, an explicit warning in every tool description, and the raw token is never echoed. |
| Token leakage in logs | Every error message, usage message, traceback and log record passes through a redactor that replaces anything shaped like a token or a long base64 value with `<token redacted>`; tests cover each path. A mistyped command is refused, never decoded or echoed. |
| Encrypted tokens mistaken for signed ones | Decrypting proves only that the token was meant for the key holder. Content that is not a signed token is reported as "encrypted but not signed" and is never verified, because anyone holding the recipient's public key could have made it. `jwtd verify --decrypt-key` checks the inner signature. |
| RSA1_5 padding oracle | RSA1_5 is never used to encrypt. Decrypting it stays possible for older issuers, with a warning in every report, and `jwe.allow_rsa1_5_decrypt: false` refuses it. |
| Decryption bombs | PBES2 iteration counts above 300,000 are refused, decompressed content is capped at 250 KB, and the protected header, encrypted key and ciphertext are bounded by `limits.max_token_bytes`. jwtscope never compresses what it encrypts. |
| Hostile JSON | JSON is parsed as RFC 8259 defines it: `NaN`, `Infinity`, numbers beyond a double and lists or objects nested more than 100 levels deep are refused with a message on every platform, never an internal error, in tokens, claim requirements, `--claim` values, key files and fetched documents alike. Duplicate member names are reported. |
| Invisible characters | Zero width spaces, soft hyphens and byte order marks that copying adds to a token are removed with a warning that counts them, never silently. |
| Resource exhaustion | One bounded reader serves every source (argument, pipe, clipboard, payload, key and secret files), so pipes and devices cannot bypass the configured limits; input above a limit is refused, never truncated. |
| Malicious configuration | `yaml.safe_load` only, unknown keys rejected, values validated, issuer profiles checked rule by rule. `jwtd config init` writes the file with mode 600 in a folder with mode 700 and never replaces a file unless `--force` is given. |
| Supply chain | Small base dependency set (click and PyYAML), `uv.lock` committed, exact uv and hatchling versions, actions pinned by commit SHA and audited with zizmor, least privilege workflow permissions, `pip-audit` and CodeQL in CI, Dependabot with a seven day cooldown, PyPI trusted publishing with attestations, and every release ships `SHA256SUMS`, a CycloneDX SBOM and build provenance. See [RELEASING.md](RELEASING.md). |
| Open network listener and DNS rebinding | The MCP HTTP transport refuses any host that is not a loopback address, and always passes explicit DNS rebinding protection that accepts only its own address and `localhost` on its port as `Host` and `Origin`, whatever spelling of the address was given. |
| An AI agent making the MCP server fetch URLs (server side request forgery) | `verify_jwt` fetches keys only when `mcp.allow_network` is `true` (it is `false` by default), and only from URLs under an entry of `mcp.allowed_key_urls`: the URL given, the `jwks_uri` a discovery document names and every redirect are each checked, by scheme, host, port and whole path segments, so `https://a.example/x` allows neither `https://a.example/xy` nor `https://a.example.evil/`. The tool's `openWorldHint` annotation tells the client whether it can reach the network. |
| AI clients minting tokens | Signing and encryption (`jwtd encode`) are available on the command line only and are never exposed as MCP tools. |

An access token is a credential. Passing one to the `decode_jwt` or `verify_jwt` MCP tool
shares it with the AI client and its provider. The command line and the opt-in
`decode_jwt_from_clipboard` tool avoid that.
