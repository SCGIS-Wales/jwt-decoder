# jwtscope 1.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship jwtscope 1.0 as approved in the design: every finding fixed, full JOSE coverage (JWE, Ed25519, Ed448, ML-DSA), issuer aware output with custom claims, key fetching, and automated releases to PyPI with the wheel attached to a GitHub release.

**Architecture:** Five phases, each one pull request from `claude/loving-cori-ffbpj4` into `main`. Pure functions over `TypedDict` records with YAML configuration; `joserfc` replaces PyJWT at run time; new modules `redact`, `keys`, `mldsa`, `jws`, `jwe`, `profiles`, `summary`, `fetch`; the CLI splits into `cli`, `cli_common`, `cli_crypto`.

**Tech Stack:** Python 3.13 to 3.15, click 8.5, PyYAML 6, joserfc 1.8.0, cryptography 51.0.0, truststore 0.10.5, mcp 2.3.0, tzdata 2026.6 (Windows), pytest, hypothesis, ruff, mypy, uv 0.13.12, hatchling 1.33.0, release-please, PyPI trusted publishing.

**Spec:** `docs/plans/2026-12-02-jwtscope-v1-design.md` (approved). Section numbers (§) refer to it.

## Global Constraints

* Functional style; classes only for exceptions and where `joserfc` requires subclassing (`mldsa.py`).
* Provider, claim and algorithm facts live in packaged YAML, never in Python.
* Gates on every commit: `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy --strict src`, `uv run pytest --cov=jwtscope --cov-fail-under=95` with `branch = true`; branch coverage at least 90 % via `scripts/branch_coverage.py`.
* No token, key, secret, password or decrypted payload in any error or log; all error text passes through `redact.redact`.
* `none` never signs or verifies; `RSA1_5` never encrypts; unsigned tokens are never produced.
* Trust anchors (issuer, tenant, audience, AD FS host, key URLs) come only from the user (§6.3, §6.7).
* Exit codes: 0 ok, 1 bad token or missing `--get` value, 2 usage, 3 verification or decryption failed, 4 input, key or configuration problem, 5 not active, 70 internal error, 130 interrupted, 141 broken pipe.
* New GitHub Actions pinned by full commit SHA (resolved with `git ls-remote` after attaching the action repository read only); tools run through `uvx` or `npx` at exact versions: zizmor 1.33.1, twine 7.0.0, cyclonedx-bom 9.0.2.
* User facing text: Oxford spelling, plain words, no dashes as punctuation.
* README is updated in the same phase as any new command or option.

## Review Focus

1. Entra key sets carry extra members (`issuer`, `x5c`, `cloud_instance_name`): loading ignores them. Test `test_entra_shaped_jwks_with_extra_members_loads` (Task 3.2).
2. AD FS certificate exports as DER, PEM with CRLF, or two certificates in one file: all load with `x5t`. Test `test_certificate_exports_load` (Task 3.2).
3. An issuer that differs only by a trailing slash fails with a reason naming the slash. Test `test_issuer_trailing_slash_reason` (Task 3.4).
4. `exp` as a float verifies; `exp` in milliseconds fails with a reason suggesting milliseconds. Test `test_float_exp_ok_and_millisecond_exp_explained` (Task 3.4).
5. Zero width spaces or a byte order mark copied from chat or mail clients are removed with a warning. Test `test_invisible_characters_removed_with_warning` (Task 4.6).

## Shipping a phase

1. Gates pass locally; build the wheel and run `scripts/smoke_wheel.py` from a clean environment with `[mcp]` installed.
2. Push the branch; open the pull request through `gh api` with the template headings `### Summary` and `### Preflight checklist`.
3. Arm auto merge (squash). If the repository refuses, merge through the API only once every check is green (§8).
4. After the merge, restart the branch from the new `main`.

## Phase 1: `ci: release automation, wheel smoke tests and dependency auto merge`

- [x] **1.1 Shared setup action and exact pins.** `.github/actions/setup/action.yml` (inputs `python-version`, `sync`, `cache`; setup-uv `version: 0.13.12`); all jobs use it; `hatchling==1.33.0`; `uv lock --check` with the pinned uv.
- [x] **1.2 Build, smoke and branch coverage.** `scripts/smoke_wheel.py` (`main(argv) -> int`, `jwtd_path() -> Path`; checks `version`, `decode`, `mcp`, later `jwe`), `scripts/branch_coverage.py` (`branch_percent(report) -> float`, `check(report, floor) -> int`), `tests/test_scripts.py`; `ci.yml` gains `workflow_call`, `workflow_dispatch`, `build` (twine check, wheel contents) and `smoke` (three systems × 3.13, 3.15) jobs; cancel in progress only for pull requests.
- [x] **1.3 Release pull requests and publishing.** `release-please-config.json` (python, bootstrap `e4f4849b51b3ef61d9f830a910b67c910d73c778`, `uv.lock` TOML updater, no `release-as`: the `feat!:` of phase 3 yields 1.0.0), `.release-please-manifest.json` (`0.1.0`), `release.yml` (release-please with App token or `RELEASE_TOKEN`, skip with a notice when neither exists; reuse `ci.yml`; build once; PyPI trusted publishing with `skip-existing`; SHA256SUMS, CycloneDX SBOM, provenance; `gh release upload --clobber`), `RELEASING.md`, CHANGELOG marks 0.1.0 as not published, `tests/test_release_config.py`.
- [x] **1.4 Hygiene.** `scripts/check_pr_title.py` (`title_problem(title) -> str | None`) with `pr-title.yml` (title passed through `env`), zizmor job in `security.yml`, Dependabot groups `minor-and-patch` with prefix `build` and scope, `dependabot-auto-merge.yml` (fetch-metadata; not for majors).
- [x] **1.5 Rust branch.** Confirm `legacy/rust` and tag `rust-6.2.0` both point at `3de3de949fc41f1271433f3bbe6fd60004dc4b2e`, delete the branch, update README and SECURITY.
- [x] **1.6 Ship** and try repository settings: auto merge on, squash title from the pull request, protection on `main` requiring the checks, no force pushes, no required review.

## Phase 2: `fix: security and resilience defects`

- [x] **2.1 Redaction, typos, guard.** `redact.redact(text) -> str` (compact JWS and JWE shapes; runs of 100 or more token characters); `normalize_argv` raises `click.UsageError` "unknown command 'verfy'; did you mean 'verify'?" for command shaped words; `split_debug(argv)`; `main` handles everything inside one guard: usage errors redacted (2), `JwtScopeError` redacted, `BrokenPipeError` quiet (141), other exceptions one line (70) with traceback only under `--debug` or `JWTSCOPE_DEBUG`. Constants `EXIT_INTERNAL`, `EXIT_BROKEN_PIPE`, `ENV_DEBUG`.
- [x] **2.2 Encoding.** `configure_streams()` sets `errors="backslashreplace"`; `stream_is_utf8(stream)`; `render_json(report, *, ascii_only=False)`. Test with `PYTHONIOENCODING=cp1252`.
- [x] **2.3 Bounded reads.** `inputs.read_file_bounded(path, max_bytes, what, error=TokenInputError) -> bytes`, `read_stream_bounded(stream, max_chars, what) -> str`, `read_clipboard(platform, max_bytes)`; used for key and secret files, `--payload @file` and `-`, piped tokens (error instead of truncation), MCP clipboard.
- [x] **2.4 Failure as data.** `SignatureInfo.state` (`not_checked`, `verified`, `failed`); `VerificationError(message, *, check="signature")`; `verify_token` returns failed results with per check `failed: reason`; `report.apply_verification(report, result) -> Report`; CLI prints the report and exits 3; MCP returns the report; banner "signature verification FAILED: reason".
- [x] **2.5 Transport and sources.** `mcp_server.loopback_host(host) -> str` (127.0.0.0/8, `::1` with or without brackets, `localhost`), `transport_security_for(host, port)` passed explicitly to `run`; a token argument with `--clipboard` is a usage error.
- [x] **2.6 Ship.**

## Phase 3: `feat!: JOSE layer on joserfc with JWE and post quantum signatures`

- [x] **3.1 Dependencies and CLI split.** Extras `crypto` (joserfc, cryptography, truststore), `verify` alias, `mcp`, `all`; `tzdata` on Windows; `cli_common.py` (`Decoded`, `decode_input`, `emit_report`, `token_options`, `load_cfg`, `canonical`), `cli_crypto.py` (`verify`, `encode`, later `decrypt`).
- [x] **3.2 Keys.** `keys.py`: `KeyEntry` (kid, kty, curve, alg, use, x5t, x5t_s256, private, bits, key, source), `KeySet` (keys, warnings), `load_key_file`, `parse_key_text`, `keys_from_der_or_pem`, `symmetric_key`, `load_secret`, `password_key`, `select_keys` (kid, then x5t, then x5t#S256, then the only key or keys without identifiers), `signing_algorithms`, `key_management_algorithms`, `check_strength` ("RSA key is 1024 bits; RS256 needs at least 2048"), `describe`.
- [x] **3.3 ML-DSA.** `mldsa.py`: `ML_DSA_ALGORITHMS`, `register_mldsa()` (AKP key type and three algorithms; idempotent), `akp_from_cryptography(key, alg=None)`; AKP members checked against the IANA registry before coding.
- [x] **3.4 Signatures and claim checks.** `jws.py`: `SignatureMatch`, `sign(...)`, `verify_signature(...)` with a per call registry. `verify.py`: `ClaimRequirement`, `VerifyOptions` (allowed_algorithms, audiences, issuers, leeway_seconds, require_exp, ignore_exp, enforce_minimum_key_length, required_claims), `validate_claims(claims, options, now)`, `verify_token(token, keys, options, now, *, header, max_bytes) -> VerifyResult` (adds kid, alg). CLI verify and MCP switch to it; HS256 with an RSA public key is refused; every signing algorithm round trips.
- [x] **3.5 Encryption.** `jwe.py`: `Decrypted`, `register_rsa_oaep_sha2()`, `encrypt(...)` (never `RSA1_5`, never `zip`), `decrypt(...)` (RSA1_5 only when allowed, with a warning; `p2c` and decompression caps), `is_nested(header, plaintext)`; `DecryptionError` (exit 3). Every key and content algorithm pair round trips.
- [x] **3.6 Commands and configuration.** `decrypt` command; `verify` repeatable `--key`, `--jwks`, `--aud`, `--iss`, plus `--decrypt-key`, `--decrypt-password-env`; `encode --encrypt-to`, `--encrypt-password-env`, `--key-alg`, `--enc` through `encode.produce_token`; configuration `jwe` section and new algorithms; report schema 2 with `encryption`, `inner` and `build_decrypted_report` (§6.11); PyJWT and jwcrypto move to the dev group.
- [x] **3.7 Conformance.** RFC 7520 and RFC 8037 vectors copied verbatim into `tests/vectors/`; PyJWT and jwcrypto cross tests both ways; `jwe` smoke check.
- [x] **3.8 Ship.**

## Phase 4: `feat: issuer profiles, custom claims and friendlier output`

- [x] **4.1 Profiles.** `tests/idp.py` builders (Entra v1, v2, Graph with hashed nonce, AD FS 2012 R2 and 2016; discovery documents move to 5.2, where they are first used); `profiles.yaml` (`summary_claims`, ordered `profiles` with `match`, `any_of`, `issuer_text`, `notes`, `tenant_issuers`, `verify_hint` with placeholders, `warn_unpinned_issuer`); `profiles.py`: `ProfileMatch`, `load_profiles`, `load_summary_claims`, `rule_holds`, `match_profile`, `issuers_for_tenant`.
- [x] **4.2 Claim knowledge.** `claims.yaml` additions (Entra claims, AD FS claim URIs), `claim_values.yaml` with source comments, `ClaimInfo`, `describe_claims(...)`, configuration `claim_values`.
- [x] **4.3 Summary and times.** `summary.build_summary(...) -> list[SummaryRow]`; `config.Knowledge` and `load_knowledge(cfg)`; `build_report(parsed, cfg, now, tz, knowledge=None)`; `profile`, `summary`, `claim_info` members; ISO 8601 time strings, lifetime, future `iat`, `xms_tcdt`.
- [x] **4.4 Rendering.** `render_text(report, *, colour, width, show_summary=True)`, `format_value(value, width)`; comma lists, one per line when long, trees to depth four; `custom claim` labels; golden files under `tests/golden/` with `--update-golden`; `--no-summary`.
- [x] **4.5 Verification additions.** `--tenant`, `--require-claim` via `verify.parse_requirement`, shared key warning, Graph explanation, MCP `required_claims` and `expected_claims`, `verify.required_claims`.
- [x] **4.6 Conveniences.** Typed `--claim`/`--header` (`NAME=TEXT`, `NAME:=JSON`), `--get`, `--require-active` (exit 5), `@FILE`, IANA zones, paste window, `tokens.strip_invisible`, `config init`.
- [ ] **4.7 Ship.**

## Phase 5: `feat: verify with keys from OpenID Connect discovery or a JWKS URL`

- [ ] **5.1 Fetching.** `config.FetchConfig`; `fetch.py`: `Fetched`, `make_ssl_context(cafile=None)` (truststore unless a CA file is set), `fetch_json(...)` (HTTPS only, three redirects, size cap, retries with backoff and `Retry-After`); `tests/https_server.py` with a test CA.
- [ ] **5.2 Discovery and cache.** `Discovery`, `discover(...)` (issuer must match, `{tenantid}` templates for `common`, `organizations`, `consumers`), `pinned_issuers(...)` (empty for templates), `cache_file(...)`, `load_remote_keys(...)` (TTL, refresh on unknown kid, stale use with a warning, public members only, owner only files).
- [ ] **5.3 Wiring.** `verify --oidc`, `--jwks-url`; MCP `oidc_issuer` and `jwks_url` behind `mcp.allow_network` and `mcp.allowed_key_urls`; `mcp --print-config claude|kiro|vscode` via `mcp_client_config(client, command)`.
- [ ] **5.4 Documentation and live check.** README recipes (Entra, AD FS rollover, JWE, MCP), SECURITY rows (§6.12), `scripts/live_check.py` and weekly `live-check.yml` (not required).
- [ ] **5.5 Ship**, then confirm the release pull request proposes 1.0.0 and hand it over with the manual steps of §7.6.
