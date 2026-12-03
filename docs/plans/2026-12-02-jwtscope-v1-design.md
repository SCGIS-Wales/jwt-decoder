# jwtscope 1.0: hardening, complete JOSE coverage, identity provider insight and automated releases

* **Date:** 2 December 2026
* **Status:** Approved on 2 December 2026; answers to the builder check are folded in and marked "from the builder check"
* **Branch:** `claude/loving-cori-ffbpj4` (created from `main` at `e4f4849`)
* **Builds on:** `docs/plans/2026-12-02-jwtscope-plan.md` (the 0.1.0 rewrite, merged but never released)

## 1. Intent

`jwtscope` (commands `jwtd` and `jwtscope`) must be safe to trust, pleasant to use and shipped automatically. The everyday job is still "show me what is in this access token"; this round makes that answer complete for Microsoft Entra ID and AD FS tokens, including custom claims, extends encoding and decoding to every registered JOSE algorithm including encrypted tokens, keeps the MCP server on stdio first class, and ends with an automated release that tags, publishes to PyPI and attaches the wheel to a GitHub release.

## 2. Assessment of the current code

### 2.1 Baseline (measured on 2 December 2026)

| Check | Result |
|---|---|
| Tests | 343 passed in 15 s on Python 3.13 |
| Coverage | 98 % line coverage (gate is 95 %) |
| `ruff check`, `ruff format --check`, `mypy --strict src` | Clean |
| `pip-audit` | No known vulnerabilities |
| Dependencies | All at their latest release: click 8.5.1, PyYAML 6.0.4, PyJWT 2.15.1, cryptography 51.0.0, mcp 2.3.0 |
| MCP over stdio | Works: the suite runs a stdio round trip through `python -m jwtscope mcp` and reports protocol `2026-07-28` |
| Release | Never happened: no `v*` tag, no GitHub release, `jwtscope` returns HTTP 404 on PyPI |
| Repository settings | `main` has no branch protection; auto merge is disabled |

The defects below were confirmed by running the tool against AD FS and Entra ID shaped tokens built locally (no real tokens were used), or by reading the code where stated.

### 2.2 Findings

| ID | Area | Severity | Evidence | Finding |
|---|---|---|---|---|
| S1 | Security | Medium | `cli.py:506`; probe `jwtd verfy <token>` | A mistyped command prints the whole token in the usage error ("Got unexpected extra argument (eyJ...)"). This breaks the project rule that a token never appears in an error message, and the text lands in CI logs and terminals. |
| S2 | Security | Medium | Probe and `verify.py:324` | Entra ID signing keys are shared by every tenant. `jwtd verify` without `--iss` accepts a token from any tenant and only lists `iss: not checked`, with no warning. |
| S3 | Security | Low (Medium with the clipboard tool on) | `mcp_server.py:205` to `224`; SDK `mcp/server/mcpserver/server.py:1164` | The SDK enables DNS rebinding protection only for the exact host strings `127.0.0.1`, `localhost` and `::1`. `is_loopback` accepts other spellings (`127.0.0.2`, `[::1]`, `LOCALHOST`), which then run unprotected. A hostile web page could reach the tools, including `decode_jwt_from_clipboard` when enabled. Found by reading the code. |
| S4 | Security | Low | `inputs.py:47`, `encode.py:61`, `verify.py:70`; probe | Size limits are bypassed for clipboard output, `--payload @file`, and key or secret files that are pipes or devices: a 3 MB secret through `/dev/stdin` was read in full. |
| R1 | Reliability | High for the AD FS goal | `verify.py:283` to `295`; probe | AD FS 2012 R2 tokens carry `x5t` and no `kid`. Against the AD FS key set, which holds two keys during certificate rollover, verification stops with "token has no kid and 2 keys are loaded". |
| R2 | Reliability | Medium | `verify.py:154`; probe | One unusable member in a JWKS (an `X25519` encryption key without `use`) aborts verification for every key ("invalid OKP JWK: Invalid curve: X25519"). |
| R3 | Reliability | Medium | `cli.py:282`, `mcp_server.py:179`; probe | A failed verification is invisible to machines: `verify --json` reports `detail: "not checked"` with empty checks, the reason exists only on standard error, and the MCP tool returns an error without the decoded report. |
| R4 | Reliability | Medium | `cli.py:500` to `516`; probe with `PYTHONIOENCODING=cp1252` | Output to a stream that is not `UTF-8` (typical for redirected output on Windows) crashes with a `UnicodeEncodeError` traceback. Any unexpected exception also ends in a raw traceback. |
| R5 | Reliability | Low | `verify.py:392`, `verify.py:412`; probe | Error reasons are lost: a 1024 bit RSA key gives "key cannot be used with RS256"; other failures surface as class names ("verification failed: InvalidTokenError"). |
| R6 | Reliability | Low | `inputs.py:119` | Piped input longer than the limit is silently truncated and then fails with an unrelated parse error. |
| U1 | Usability | Medium | `cli.py:54`; probe | A typo such as `jwtd verfy` is decoded as a token and answered with "not a JWT ... opaque access token". |
| U2 | Usability | Medium | `render.py:62`; probe | Lists are joined with spaces, so `["Domain Users", "Order Admins"]` prints as `Domain Users Order Admins`. |
| U3 | Usability | Medium | `report.py:120`; probe | The AD FS ISO 8601 `auth_time` string is rejected as "not a number". WS Federation claim URIs (for example `.../claims/windowsaccountname`) have no label, and coded values (`azpacr 2`, `acct 1`, `appidacr 0`) are unexplained. |
| U4 | Usability | Medium | Probe | Nothing recognizes the issuer. A Microsoft Graph token cannot be verified by anyone except Graph (its header `nonce` is hashed before signing), and the tool neither says so nor suggests how to verify other tokens. |
| U5 | Usability | Low | `encode.py:42`, `cli.py` options | `--claim ver=1.0` becomes the number `1.0` although Entra ID uses the string `"1.0"`; `verify` cannot assert custom claims; `--aud`, `--iss` and `--key` accept one value each. |
| U6 | Usability | Low | `inputs.py:70`, `inputs.py:114` to `116`, `report.py:57` | A multi line paste at the hidden prompt stops after the first line; a token argument silently wins over `--clipboard`; only fixed offsets are accepted as time zones (no `Europe/London`). |
| G1 | Gap | High (requested) | `tokens.py:152` to `166` | JWE is recognized but cannot be decrypted or produced. |
| G2 | Gap | Medium (requested) | `config.py:22` to `37` | `Ed25519` and `Ed448` (RFC 9864) and `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` are described when decoding but cannot be signed or verified. The pinned cryptography 51.0.0 wheel signs and verifies `ML-DSA-65` (checked locally). |
| G3 | Gap | High (requested) | `.github/workflows/release.yml` | Releases need a hand pushed tag, publish without rerunning the tests, and attach no checksums, SBOM or provenance. |
| G4 | Gap | Medium | Branch `legacy/rust` | No Rust remains on `main`. The archived branch pins `atty` 0.2.14, `parse_duration` 2.1.1, `jsonwebtoken` 9.3.1, `time` 0.3.17, `ring` 0.17.7, `clap_generate` 3.0.3 (pulls clap 3) and `tempdir` 0.3.7, four of them with published advisories. |
| G5 | Gap | Medium | Design of 0.1.0 | Verification needs a JWKS file downloaded by hand; there is no discovery or key fetching. |

## 3. Decisions taken

| Question | Decision |
|---|---|
| Encrypted tokens | Add JWE encrypt and decrypt for every registered algorithm on the command line. `RSA1_5` is decrypt only, with a warning. Decryption is never offered through MCP. `Ed25519`, `Ed448` and `ML-DSA` signing are added as well. |
| Rust | Delete branch `legacy/rust` and keep tag `rust-6.2.0`. |
| Releases | An automated release pull request (`release-please`); merging it tags, publishes to PyPI and creates the GitHub release with the wheel attached. |
| Key fetching | `jwtd verify` may fetch keys from a URL the user gives explicitly (OpenID Connect discovery or a JWKS URL), HTTPS only, never chosen from the token; off in the MCP server unless enabled in configuration. |
| AD FS version | "ADFS 2015" is read as covering AD FS 2012 R2 (first JWT access tokens) and AD FS 2016 and later. |

## 4. Goals, out of scope and failure conditions

**Goals**
1. Every finding in section 2.2 is fixed and pinned by a test.
2. Sign, verify, encrypt and decrypt with every algorithm in section 6.2.
3. Entra ID (v1, v2, Microsoft Graph, app only and delegated) and AD FS (2012 R2 and 2016 or later) access tokens decode with a plain language summary and verify end to end.
4. Custom claims are shown completely, labelled when configured, typed correctly when encoding and assertable when verifying.
5. `jwtd mcp` on stdio is tested from the installed wheel on Linux, macOS and Windows.
6. Merging the release pull request publishes version 1.0.0 to PyPI with attestations and attaches wheel, sdist, checksums, SBOM and provenance to the GitHub release.

**Out of scope**
* JWS and JWE JSON serialization (a JWT is compact by definition); such input gets a specific message.
* Fetching keys named inside a token (`jku`, `x5u`, `jwk`, `x5c`): never, by design.
* AD FS federation metadata XML. AD FS 2012 R2 has no JWKS endpoint; its exported token signing certificate is used instead.
* Signing or decrypting through MCP.
* Listing the server in the MCP Registry (a small follow up once PyPI publishing works).

**Failure conditions, even if everything technically works**
* A token, key, secret or decrypted payload appears in a log, error message, cache file or MCP error.
* Any output implies a token is trusted when its signature, issuer or audience was not checked.
* Decoding an ordinary token gets slower or noisier for someone who just wants to read it.
* A release can reach PyPI without the full test suite passing on the tagged commit.

## 5. Approaches considered

| Decision | Options | Trade off | Chosen |
|---|---|---|---|
| Encrypted tokens | A. JWE encrypt and decrypt. B. JWS only. | A needs a JOSE library with JWE and adds key management paths; B leaves encrypted Entra and AD FS deployments unreadable. | A (your choice) |
| JOSE library | A. Move to `joserfc` for JWS and JWE. B. Keep PyJWT for JWS and add `joserfc` for JWE. C. Implement JWE on `cryptography`. | A: one key model and one dependency covering RFC 7515 to 7519, 7797, 8037, 8812 and 9864, with algorithm registries, a 300,000 `p2c` cap and a 250 KB decompression cap built in; costs a rewrite of `verify.py` and `encode.py` internals. B: no rewrite, but two libraries, two key models and twice the supply chain surface. C: hand written cryptography, rejected. | A (my call); PyJWT stays as a test only dependency for cross implementation checks |
| Release automation | A. Release pull request (`release-please`). B. Release on every merge. C. Manual workflow dispatch. | A keeps a human gate before an irreversible PyPI upload and maintains the changelog, but needs a GitHub App or token so CI runs on its pull request. B needs no secret but ships every merge. C is not automatic. | A (your choice) |
| Key fetching | A. Explicit URL. B. Offline only. C. Derived from the token's `iss` with an allow list. | A is safe and covers Entra and AD FS; B keeps the manual download; C lets an attacker controlled field choose the network target. | A (your choice) |
| Rust | A. Patch `legacy/rust`. B. Freeze. C. Delete the branch, keep the tag. | C removes unsupported vulnerable code from the branch list while history stays reachable. | C (your choice) |
| Issuer knowledge | A. Data driven profiles in packaged YAML that users can extend. B. Python logic per identity provider. | A keeps provider facts in configuration, matching the project's no hard coding rule, and lets users add their own issuers. | A (my call) |
| Delivery | A. Five sequential pull requests with auto merge. B. One large pull request. C. Stacked pull requests on several branches. | A gives reviewable units and green `main` between phases; B is unreviewable; C needs extra branches. | A (my call) |

## 6. Design

### 6.1 Architecture

The functional core stays: pure functions for parsing, reporting and rendering, thin shells for the CLI and the MCP server, configuration in YAML. Base install (decode only) keeps the standard library parser and depends on click, PyYAML and, on Windows only, `tzdata`.

| Module | Responsibility | Status |
|---|---|---|
| `tokens.py` | Extract and parse compact JWS and JWE; nested JWT detection | Extended |
| `keys.py` | Load PEM, DER, X.509, JWK, JWKS, `AKP` (ML-DSA) and HMAC keys; select keys; derive permitted algorithms from key type | New (from `verify.py`) |
| `jws.py` | Sign and verify on `joserfc`, with per call algorithm registries | New (replaces PyJWT use) |
| `jwe.py` | Encrypt and decrypt on `joserfc`; limits; nested JWT | New |
| `mldsa.py` | `ML-DSA` JWS algorithms and the `AKP` key type on cryptography's FIPS 204 implementation, registered into `joserfc` | New |
| `fetch.py` | OpenID Connect discovery and JWKS download, cache, retries | New |
| `profiles.py` with `profiles.yaml` | Recognize issuers; summary facts, notes and verification hints | New |
| `report.py`, `render.py` | Report schema 2; summary, custom claims, lists, nested values, ISO times | Extended |
| `cli.py`, `inputs.py`, `mcp_server.py`, `config.py` | New commands and options, safety fixes | Extended |

Extras: `crypto` (`joserfc`, `cryptography`, `truststore`) for signing, verifying, encrypting, decrypting and fetching keys; `verify` stays as an alias of `crypto`; `mcp` adds the MCP SDK; `all` is everything.

### 6.2 Algorithm coverage

| Purpose | Algorithms |
|---|---|
| Decode and describe | Every IANA registered JWS and JWE algorithm (unchanged), plus a specific message for `none` and unregistered values |
| Sign and verify | `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA`, `Ed25519`, `Ed448`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |
| JWE key management | `RSA-OAEP`, `RSA-OAEP-256`, `RSA-OAEP-384`, `RSA-OAEP-512`, `RSA1_5` (decrypt only, warning), `A128KW`, `A192KW`, `A256KW`, `dir`, `ECDH-ES` and `ECDH-ES+A128KW`, `+A192KW`, `+A256KW` (`P-256`, `P-384`, `P-521`, `X25519`, `X448`), `A128GCMKW`, `A192GCMKW`, `A256GCMKW`, `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW` |
| JWE content encryption | `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`, `A128GCM`, `A192GCM`, `A256GCM`; compression `DEF` |
| Never | `none` for signing or verification; `RSA1_5` for encryption |

`joserfc` 1.8.0 lacks `RSA-OAEP-384`, `RSA-OAEP-512` and `ML-DSA` (checked); they are added through its algorithm and key type registries on top of `cryptography`, which provides ML-DSA, never by hand written primitives. `ML-DSA` identifiers and the `AKP` JWK format follow the IETF specification for ML-DSA in JOSE and are checked against the IANA registry at build time; documentation marks them as post quantum and newly standardized.

### 6.3 Keys and verification

* **Selection order:** `kid` match, then `x5t`, then `x5t#S256` (computed from `x5c` or the certificate when the JWK lacks the member), then the only loaded key. Several candidates are tried in order; the error lists the identifiers that were available. This fixes AD FS 2012 R2 (R1).
* **Resilient key sets:** members that cannot be used (unknown `kty`, unsupported curve, `use: enc`, `key_ops` without `verify`) are skipped with a warning; the command fails only when no usable key matches (R2).
* **Several keys:** `--key` is repeatable, so the primary and secondary AD FS token signing certificates can both be given during rollover.
* **Algorithm confusion:** permitted algorithms come from the key type and curve, intersected with configuration and `--alg`; a `joserfc` registry is built per call with exactly those algorithms. `none` is never registered.
* **Strength:** RSA below 2048 bits and HMAC secrets shorter than the hash output are refused with the measured size in the message (R5).
* **Issuer and audience:** `--iss` and `--aud` are repeatable (any match). `--tenant TID` is a shortcut that accepts the v1 and v2 Entra issuers for that tenant. For tokens recognized as Entra ID, an unchecked issuer is shown as a warning that the signing keys are shared by all tenants (S2). A tenant, issuer or audience counts as checked only when it came from you, never from the token (from the builder check).
* **Custom claim assertions:** `--require-claim NAME` (present), `--require-claim NAME=TEXT` (equal, or a member when the claim is a list or space separated like `scp`), `--require-claim NAME:=JSON` (equal as JSON). Each appears in the checks as `claim NAME`.
* **Failure is data:** the report always carries `signature.verified`, a `detail` with the reason, and per check values `ok`, `failed: <reason>` or `not checked`; text, JSON and MCP all show it. Exit code 3 is unchanged (R3).
* **Microsoft Graph:** when a Graph token fails verification the report adds the explanation that only Graph can validate it (U4).

### 6.4 Encrypted tokens

* `jwtd decrypt [TOKEN] (--key FILE | --jwks FILE | --secret-env NAME | --secret-file FILE | --password-env NAME)` decrypts and shows the inner claims; the banner states that the inner signature is not verified. The symmetric key for `dir`, `A128KW` to `A256KW` and `A128GCMKW` to `A256GCMKW` comes from `--secret-env` or `--secret-file` (with `--secret-encoding`) or an `oct` JWK file in `--key`; a `PBES2` password comes from `--password-env` only.
* `jwtd verify TOKEN --decrypt-key FILE ...` decrypts, then verifies the inner JWS with the usual key options. `--decrypt-key` is repeatable and accepts private keys, private JWKs, key sets and `oct` JWK files; `--decrypt-password-env NAME` supplies a `PBES2` password. The `--secret-*` options keep meaning the HMAC verification secret (from the builder check).
* `jwtd encode ... --encrypt-to FILE [--key-alg ALG] [--enc ENC]` signs, then encrypts to the recipient public key (nested JWT with `cty: JWT`, as RFC 7519 recommends). An encrypted token without an inner signature cannot be produced, consistent with the rule that unsigned tokens are never minted. `--encrypt-to` accepts a public key, certificate, public JWK or `oct` JWK file; `--encrypt-password-env NAME` supplies a `PBES2` password. Encoding never compresses (RFC 8725 section 3.6); decryption accepts `zip: DEF` within the limit below (from the builder check).
* Limits: `p2c` at most 300,000 and decompressed payloads at most 250 KB (both enforced by `joserfc`), token size from configuration. Allowed key management and content algorithms come from configuration; `RSA1_5` is accepted for decryption with a warning and can be switched off.
* MCP decodes a JWE header only, as today.

### 6.5 Issuer profiles and the decoded output

`profiles.yaml` holds an ordered list of profiles; user profiles from configuration are tried first and the first match wins. A profile has an identifier and name, match rules (issuer pattern, header members, claims present, audience values), named captures (for example the tenant), fact templates, notes, claim labels and value descriptions, and a verification hint template. Packaged profiles:

| Profile | Recognized by | Adds |
|---|---|---|
| Entra ID v1.0 | `iss` `https://sts.windows.net/<tenant>/`, `ver` `1.0` | Tenant, client, user or application, scopes or roles, verification hint |
| Entra ID v2.0 | `iss` `https://login.microsoftonline.com/<tenant>/v2.0`, `ver` `2.0` | As above |
| Microsoft Graph | `aud` Graph identifier or URL, or header `nonce` | Note that only Graph can validate it |
| Entra External ID and B2C | `ciamlogin.com` and `b2clogin.com` issuers | Policy and user flow |
| Entra sovereign clouds | `login.microsoftonline.us`, `login.chinacloudapi.cn` | As Entra ID |
| AD FS 2012 R2 | `iss` ending `/adfs/services/trust`, `x5t` and no `kid` | ISO `auth_time` note, certificate export hint |
| AD FS 2016 or later | AD FS issuers with `kid`, or `iss` ending `/adfs` | `apptype`, discovery hint |
| OAuth JWT access token | `typ` `at+jwt` (RFC 9068) | Profile name |
| Okta, Auth0, Keycloak, Google, Amazon Cognito | Issuer patterns | Names only |

Text output gains a **Summary** section ahead of the raw sections (switch off with `output.summary: false` or `--no-summary`). Sketch for an Entra ID application token:

```text
JWT  RS256  signature NOT verified (decode only)

Summary
  Issuer       Microsoft Entra ID v2.0, tenant 72f988bf-86f1-41af-91ab-2d7cd011db47
  Token        access token for api://orders, application permissions (no user)
  Client       de8bc8b5-d9f9-48b1-a8ad-b748da725064, authenticated with a certificate
  Granted      roles Orders.Read.All, Orders Write
  Lifetime     1 h, issued 1 min ago, expires in 59 min
  Note         group overage: groups were replaced by a Microsoft Graph link
  Verify with  jwtd verify --oidc https://login.microsoftonline.com/<your tenant id>/v2.0 --aud <your API>

Claims
  azpacr      2                              Client authentication: certificate
  roles       Orders.Read.All, Orders Write  Application roles
  costCentre  4711                           custom claim
  ...
```

and for an AD FS 2012 R2 token:

```text
Summary
  Issuer       AD FS at adfs.contoso.com (2012 R2 style: x5t header, no kid)
  Token        access token for relying party https://api.contoso.com/orders
  User         alice@contoso.com (CONTOSO\alice), password authentication
  Verify with  export the token signing certificate from your AD FS farm, then
               jwtd verify --key adfs-signing.cer --aud microsoft:identityserver:<your relying party id>

Claims
  auth_time   2026-12-02T18:59:00.123Z   Authenticated at, 1 h ago (ISO 8601 text, not a NumericDate)
  group       Domain Users, Order Admins  Groups
  http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname
              CONTOSO\alice               Windows account name
```

Rules: lists of short scalars are comma separated, long lists put one item per line; objects render as indented trees to depth four, then compact JSON; nothing is ever truncated; every value is escaped (unchanged). Token lifetime (`exp` minus `iat`) and an `iat` in the future are reported. Value descriptions cover Entra `acct`, `appidacr`, `azpacr`, `idtyp`, `amr` (RFC 8176 values), `ver` and well known `wids` role templates, and AD FS `authmethod` and `apptype`; every entry carries its source URL in a YAML comment.

### 6.6 Custom claims

* Decoding never drops, reorders or retypes a claim. Claims that no glossary or profile knows are labelled `custom claim`; names that are URIs, dotted (`extn.dept`) or namespaced (`https://example.com/roles`) are kept exactly as issued.
* Configuration can label claims (`claims:`), describe values (`claim_values:`), and declare extra time claims (`time_claims:`); ISO 8601 strings in a time claim are dated with a note that they are not standard.
* Encoding: `--claim NAME=TEXT` always sets a string and `--claim NAME:=JSON` sets a typed value (number, boolean, list, object, null); the same for `--header`. Names are never split on dots. This replaces the 0.1.0 rule that guessed types (U5); 0.1.0 was never published, so nobody is affected.
* Verification: `--require-claim` (section 6.3) and the MCP equivalents `required_claims` and `expected_claims`.

### 6.7 Key fetching

* `jwtd verify TOKEN --oidc ISSUER_URL` reads `ISSUER_URL/.well-known/openid-configuration`, checks the document's `issuer` matches (OpenID Connect Discovery section 4.3), then fetches `jwks_uri`. `--jwks-url URL` fetches a key set directly.
* With `--oidc`, the issuer check defaults to the discovered `issuer`, plus `access_token_issuer` when present (AD FS access tokens use `http://<host>/adfs/services/trust`). Entra `common` and `organizations` discovery documents carry `{tenantid}`; substituting the token's own `tid` only proves the issuer is well formed, so it never counts as an issuer check: `iss` stays `not checked` and the shared key warning (S2) applies until `--tenant` or `--iss` pins it (from the builder check).
* Transport: HTTPS only; certificate verification against the operating system trust store through `truststore`, so corporate TLS inspection roots in the macOS Keychain or the Windows store work, with `SSL_CERT_FILE` taking precedence when set and `HTTPS_PROXY` honoured (from the builder check); redirects only to HTTPS and at most three; connect and read timeouts; response size capped by `limits.max_fetch_bytes`; JSON validated before use.
* Resilience: retries with exponential backoff and jitter on connection errors, HTTP 429 and 5xx (honouring `Retry-After` up to a cap); key sets cached on disk with owner only permissions, for `Cache-Control` max age bounded by configuration; an unknown `kid` triggers at most one refresh per minute (key rotation); when the issuer is unreachable, cached keys up to `fetch.max_stale_seconds` old are used with a warning.
* The URL always comes from the user. The `Verify with` hint never runs anything, and the values that decide trust (tenant, AD FS host, audience) appear in it as placeholders such as `<your tenant id>`, never copied from the token; the Summary still shows what the token claims (from the builder check).
* MCP: `verify_jwt` accepts `oidc_issuer` or `jwks_url` only when `mcp.allow_network` is true and the URL starts with an entry in `mcp.allowed_key_urls`; the tool's `openWorldHint` reflects the setting.

### 6.8 MCP server

* stdio stays the default transport; `jwtd mcp` writes only protocol messages to standard output and diagnostics to standard error.
* `decode_jwt` returns schema 2 with the profile and summary facts; `verify_jwt` returns a result with `signature.verified` false and the reason instead of an error when verification fails, and errors only for unusable input or keys.
* Streamable HTTP: the host must be a loopback literal or `localhost`, normalized before use, and DNS rebinding protection is passed explicitly with exact allowed hosts and origins (S3).
* `jwtd mcp --print-config claude|kiro|vscode` prints a ready configuration block for each client.
* Signing and decryption remain outside MCP.

### 6.9 CLI usability and safety

* Unknown words close to a command get "unknown command 'verfy'; did you mean 'verify'?"; other words that are neither a command nor a token get a short pointer to `jwtd --help` (U1).
* Every usage and error message is passed through a redactor that replaces anything shaped like a token or long base64url value with `<token redacted>` (S1).
* A top level guard turns unexpected exceptions into one line with exit code 70 and a pointer to `--debug` (or `JWTSCOPE_DEBUG=1`), which shows the traceback; a closed output pipe exits quietly with 141 (R4).
* Output streams that cannot encode a character fall back to escapes instead of failing; JSON switches to ASCII escapes on such streams (R4).
* All reads are bounded by a single helper: argument, pipe, clipboard, `@FILE` tokens, payload files, key and secret files, fetched documents (S4, R6).
* `jwtd @FILE` reads a token from a file; an argument that is an existing path suggests `@`.
* The hidden prompt keeps reading while a paste is still arriving, so wrapped tokens paste whole (U6); a token argument together with `--clipboard` is a usage error.
* `--tz` accepts IANA names such as `Europe/London` (U6).
* `--get NAME` (repeatable) prints raw JSON values (`exp`, `header.kid`) for scripts; `--require-active` exits 5 when the token is expired or not yet valid, so automation can refresh tokens without parsing output.
* `jwtd config init` writes a commented configuration file with owner only permissions.

### 6.10 Configuration additions

```yaml
output:
  timezone: utc            # utc | local | +HH:MM | IANA name such as Europe/London
  summary: true            # show the Summary section
limits:
  max_fetch_bytes: 1048576
time_claims: [exp, nbf, iat, auth_time, updated_at, xms_tcdt]
verify:
  allowed_algorithms: [RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES256K, ES384, ES512,
                       EdDSA, Ed25519, Ed448, ML-DSA-44, ML-DSA-65, ML-DSA-87, HS256, HS384, HS512]
  required_claims: []
jwe:
  allowed_key_algorithms: [RSA-OAEP, RSA-OAEP-256, RSA-OAEP-384, RSA-OAEP-512, ECDH-ES,
                           ECDH-ES+A128KW, ECDH-ES+A192KW, ECDH-ES+A256KW, A128KW, A192KW, A256KW,
                           A128GCMKW, A192GCMKW, A256GCMKW, dir, PBES2-HS256+A128KW,
                           PBES2-HS384+A192KW, PBES2-HS512+A256KW]
  allowed_content_algorithms: [A128GCM, A192GCM, A256GCM, A128CBC-HS256, A192CBC-HS384, A256CBC-HS512]
  allow_rsa1_5_decrypt: true
encode:
  default_key_algorithm: RSA-OAEP-256
  default_content_algorithm: A256GCM
fetch:
  timeout_seconds: 10
  retries: 3
  cache_ttl_seconds: 3600
  max_stale_seconds: 86400
  min_refresh_interval_seconds: 60
mcp:
  allow_network: false
  allowed_key_urls: []     # for example https://login.microsoftonline.com/
claim_values: {}           # value descriptions for custom claims
profiles: []               # extra issuer profiles, same schema as the packaged profiles.yaml
```

Unknown keys stay errors, every value is validated, and `none` can still never be enabled.

### 6.11 Report schema 2

`schema_version` becomes 2. Existing members keep their meaning, and `signature` gains reasons. New members: `encryption` (`decrypted`, `alg`, `enc`, `kid`, `detail`, or null for a JWS), `inner` (header and algorithm of the inner JWS of a nested token, or null), `profile` (`id`, `name`, `captures`, `notes`, `verify_hint`, or null), `summary` (the Summary rows, each `label` and `text`) and `claim_info` (per claim `label`, `known`, `value_note`, `source`). `claims` stays exactly as issued.

For an encrypted token the report describes the token as a whole (from the builder check). `header` is the outermost (JWE) header. `claims`, `times`, `status`, `summary` and `claim_info` describe the decrypted claims, which for a nested token are the inner JWS claims. `signature` describes the JWS layer, so `signature.verified` is true only when a signature was verified against a key you supplied. A token that is encrypted but not signed is never reported as verified, because anyone holding the recipient's public key can produce one. `--get`, `--require-active`, `--require-claim`, exit codes and MCP results all use this view.

### 6.12 Security model changes

New rows in `SECURITY.md`: JWE limits and the `RSA1_5` stance; key fetching rules; shared Entra signing keys and the tenant check; DNS rebinding settings; redaction of all messages; cache file contents (public keys only) and permissions. Unchanged: no `--secret` option, `none` never accepted, claims are untrusted data, signing stays off MCP.

## 7. Release and supply chain pipeline

### 7.1 Flow

```text
phase PR      → CI: lint, types, tests (3 OS × Python 3.13, 3.14, 3.15), build, wheel smoke tests,
                pip-audit, CodeQL, zizmor, conventional title → auto merge into main
main          → release-please updates one release PR: version, CHANGELOG.md, uv.lock
you merge it  → tag vX.Y.Z and GitHub release → full test suite on the tag → build once
              → PyPI by trusted publishing (with attestations)
              → release assets: wheel, sdist, SHA256SUMS, CycloneDX SBOM, build provenance
```

### 7.2 CI (`ci.yml`)

* Existing lint and test matrix, plus `workflow_call` so the release reuses it.
* `build`: `uv build`, `twine check --strict`, assert the wheel contains the YAML data files and `py.typed`.
* `smoke` on Linux, macOS and Windows: install the built wheel with `[mcp]` into a clean environment, run `jwtd --version`, decode a sample token, encrypt and decrypt a sample, and run an MCP stdio handshake against the installed `jwtd mcp`.
* `security.yml` gains `zizmor` for workflow security. A pull request title check enforces Conventional Commits, because release-please reads squash merge titles.
* Every action stays pinned by commit SHA with least privilege permissions.

### 7.3 Release (`release.yml`)

* On push to `main`, `release-please` (release type `python`, bootstrap SHA `e4f4849` so the Rust history is ignored; the breaking phase 3 change takes the first published release from 0.1.0 to 1.0.0) maintains the release pull request. It updates `pyproject.toml`, `CHANGELOG.md` and the project's own entry in `uv.lock`, so `uv sync --locked` stays valid.
* It authenticates with a GitHub App token, because pull requests opened with `GITHUB_TOKEN` do not trigger CI. If neither the App nor `RELEASE_TOKEN` is configured it falls back to `GITHUB_TOKEN`, which needs the repository setting that lets GitHub Actions create pull requests; the release commit still runs the full CI before anything is published.
* When the release pull request merges: reuse `ci.yml` against the tag, then build once, then publish with `pypa/gh-action-pypi-publish` from environment `pypi` using trusted publishing and, without waiting for PyPI, upload the assets with `gh release upload --clobber`. Jobs are idempotent, so a failed run is fixed by rerunning the failed jobs.
* The workflow file name `release.yml` and environment `pypi` are what the PyPI trusted publisher must be registered with.

### 7.4 Dependency automation

* Dependabot for `uv` and `github-actions`, weekly, grouped by update type.
* An auto merge workflow arms auto merge on Dependabot patch and minor updates once required checks pass; major updates wait for review.
* Rust compiled Python dependencies (`cryptography`, `pydantic-core`, `rpds-py`) and the `ruff` tool are pinned in `uv.lock` and covered by Dependabot and `pip-audit`. The `uv` binary is not in the lock file, so CI currently installs whatever is newest: one shared setup action pins it to an exact version, and `hatchling` gets an exact pin in `build-system.requires`, so release builds are reproducible (my call).

### 7.5 Rust

Delete branch `legacy/rust` (keep tag `rust-6.2.0`), and update README, CHANGELOG and SECURITY to say the tag is unsupported and contains crates with known advisories.

### 7.6 Manual steps for the repository owner

These cannot be done from this session (the environments API is blocked here, and PyPI needs your login):

1. **PyPI:** add a pending trusted publisher: project `jwtscope`, owner `SCGIS-Wales`, repository `jwt-decoder`, workflow `release.yml`, environment `pypi`.
2. **GitHub environment:** create `pypi`, restricted to `main` (the release workflow runs on pushes to `main`).
3. **GitHub App for release-please:** permissions contents, pull requests and issues (read and write), installed on this repository; save its client ID as Actions variable `RELEASE_APP_CLIENT_ID` and its private key as secret `RELEASE_APP_PRIVATE_KEY`. A fine grained personal access token in secret `RELEASE_TOKEN` also works. Without either, allow GitHub Actions to create and approve pull requests and the workflow token is used.
4. **Repository settings:** allow auto merge, and protect `main` (pull requests required, the CI checks above required, no force pushes). I will apply these through the API after phase 1 if the proxy permits; otherwise they stay here as manual steps.

## 8. Delivery: branch and pull requests

All work happens on `claude/loving-cori-ffbpj4`, branched from `main`. Each phase is one pull request opened through the GitHub API with a Conventional Commits title and auto merge armed, so it merges once every required check passes. Branch protection on `main` requires the CI checks and forbids force pushes, without requiring an approving review, because the builder cannot approve its own pull requests. If the auto merge setting or branch protection cannot be enabled through the API, I merge each phase pull request through the API once every check is green, never earlier (from the builder check). After each merge the branch restarts from the new `main` for the next phase.

| Phase | Pull request title | Contents | Fixes |
|---|---|---|---|
| 1 | `ci: release automation, wheel smoke tests and dependency auto merge` | Section 7, deletion of `legacy/rust`, these documents | G3, G4 |
| 2 | `fix: security and resilience defects` | Redaction, typo suggestions, top level guard, safe encoding, bounded reads, failure as data in JSON and MCP, explicit DNS rebinding settings, conflicting sources | S1, S3, S4, R3, R4, R6, U1 |
| 3 | `feat!: JOSE layer on joserfc with JWE and post quantum signatures` | `keys.py`, `jws.py`, `jwe.py`, `mldsa.py`; `decrypt`, `verify --decrypt-key`, `encode --encrypt-to`; repeatable `--key`, `--aud`, `--iss`; x5t selection; resilient key sets; clear strength errors | R1, R2, R5, G1, G2 |
| 4 | `feat: issuer profiles, custom claims and friendlier output` | Profiles, summary, glossaries, value descriptions, list and tree rendering, ISO times, lifetime, `--require-claim`, typed `--claim`, `--get`, `--require-active`, `@FILE`, IANA zones, paste handling, `config init` | S2, U2, U3, U4, U5, U6 |
| 5 | `feat: verify with keys from OpenID Connect discovery or a JWKS URL` | `fetch.py`, cache, retries, MCP opt in, `mcp --print-config`, final README, SECURITY and CHANGELOG | G5 |
| Release | `chore(main): release 1.0.0` (opened by release-please) | Version, changelog, lock file; you merge it when ready | |

Do not merge the release pull request until phase 5 has merged and the manual steps in 7.6 are done.

## 9. Testing strategy

* Test first for every finding: each row of section 2.2 gets a failing test before its fix.
* **Conformance:** RFC 7520 JOSE cookbook vectors for JWS and JWE, RFC 8037 vectors for EdDSA, and cross implementation tests in both directions against PyJWT (JWS) and `jwcrypto` (JWE), both as test only dependencies.
* **Identity providers:** builders for synthetic Entra ID v1, v2, Graph (signed over the hashed `nonce`, so it fails exactly as real Graph tokens do), app only, delegated, guest and group overage tokens, and AD FS 2012 R2 and 2016 tokens, with matching discovery documents and key sets. Golden text and JSON outputs are stored as files so output changes are reviewed deliberately.
* **Custom claims:** property tests with Hypothesis over arbitrary claim names and values (URIs, dots, Unicode, deep nesting, wrong types for registered names) asserting render never fails, never truncates and never emits raw control characters; round trips of `--claim` typing.
* **Network:** a local HTTPS server with test certificates covers discovery, redirects, size caps, timeouts, retries, `Retry-After`, caching, stale use and `kid` refresh; no test touches the internet. A separate scheduled workflow, outside the required checks, fetches the public Entra discovery document and key set to catch format changes early.
* **MCP:** in memory client tests, a stdio test through the console script, and an HTTP test that a foreign `Host` or `Origin` is rejected.
* **CLI safety:** redaction of every error path, broken pipes, non `UTF-8` streams, bounded reads, typos.
* Gates: line coverage at least 95 % and branch coverage at least 90 %; `mypy --strict`; `ruff`; all on Python 3.13, 3.14 and 3.15 across three operating systems.

## 10. Definition of done

* Every finding in section 2.2 has a test that failed before its fix and passes after.
* Entra ID v1, v2 and app only tokens and AD FS 2012 R2 and 2016 tokens decode with a correct summary and verify against their keys, including AD FS rollover with two certificates and Entra discovery.
* Every algorithm in section 6.2 passes sign then verify or encrypt then decrypt, plus the conformance vectors and cross implementation tests.
* `jwtd mcp` passes the stdio handshake from the installed wheel on all three operating systems.
* `pip-audit`, CodeQL and `zizmor` report nothing; the GitHub `legacy/rust` branch is gone and the tag remains.
* Version 1.0.0 is on PyPI with attestations, and its GitHub release carries the wheel, sdist, `SHA256SUMS`, SBOM and provenance.

## 11. Calls made while writing this design

Each is cheap to change before phase 1 starts.

1. The first public release is **1.0.0**, because this round settles the CLI, JSON schema and MCP contract; the never published 0.1.0 entry in the changelog is marked as not released.
2. `joserfc` replaces PyJWT at run time; PyJWT and `jwcrypto` stay only as test dependencies for cross checks.
3. The extra is renamed `crypto`, with `verify` kept as an alias.
4. `--claim NAME=TEXT` sets text and `NAME:=JSON` sets typed values, replacing the type guessing of 0.1.0.
5. Encrypted tokens are always signed first; encrypted but unsigned tokens cannot be produced.
6. Entra ID tokens verified without an issuer or tenant check carry an explicit warning rather than being refused.
7. `tzdata` joins the base install on Windows only, so IANA time zones work everywhere.
8. Auto merge is armed on the phase pull requests; tell me if you would rather merge them yourself.
9. Dependabot patch and minor updates merge automatically once checks pass.
10. Small additions not asked for: `--get`, `--require-active`, `@FILE`, `config init` and `mcp --print-config`.
11. `uv` and `hatchling` are pinned to exact versions so release builds are reproducible.
12. From the builder check: a tenant, issuer, AD FS host or audience counts as checked only when you supplied it, and the verification hint shows placeholders for them (sections 6.3, 6.5 and 6.7).
13. From the builder check: symmetric JWE keys come from `oct` JWK files or, for `decrypt`, the `--secret-*` options; `PBES2` passwords come from `--*-password-env` options; encoding never compresses (section 6.4).
14. From the builder check: for encrypted tokens the report shows the decrypted claims and the JWS layer's signature, so `signature.verified` always means a signature you trust was checked (section 6.11).
15. From the builder check: `truststore` joins the `crypto` extra so key fetching works behind corporate TLS inspection (section 6.7).
16. From the builder check: branch protection requires checks but no approving review; if auto merge cannot be enabled, I merge each green phase pull request through the API (section 8).

## 12. Left to the builder

Exact column layout of the text output within the rules in 6.5; internal function boundaries within the module responsibilities in 6.1; the profile YAML schema details; test file organization; cache file naming; the exact retry backoff constants within the configured bounds.

## 13. References

* RFC 7515 (JWS), 7516 (JWE), 7517 (JWK), 7518 (JWA), 7519 (JWT), 7520 (JOSE examples), 7797 (unencoded payload), 8037 (EdDSA), 8176 (authentication method references), 8725 (JWT best current practices), 8812 (ES256K), 9068 (JWT access tokens), 9864 (fully specified algorithms)
* OpenID Connect Discovery 1.0, section 4.3 (issuer validation)
* Microsoft identity platform access token and claims reference; AD FS OpenID Connect and OAuth documentation
* PyPI trusted publishing; `release-please` documentation; GitHub documentation on `GITHUB_TOKEN` triggered events
