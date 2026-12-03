# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.1.0](https://github.com/SCGIS-Wales/jwt-decoder/compare/v1.0.0...v1.1.0) (2026-12-03)


### Features

* allow clock skew and make decoded output friendlier ([#14](https://github.com/SCGIS-Wales/jwt-decoder/issues/14)) ([505398f](https://github.com/SCGIS-Wales/jwt-decoder/commit/505398f736eefb237f3dc05c011ddfcefaf4cfd4))


### Bug Fixes

* accept older dependency versions so installs do not force upgrades ([505398f](https://github.com/SCGIS-Wales/jwt-decoder/commit/505398f736eefb237f3dc05c011ddfcefaf4cfd4))

## [1.0.0](https://github.com/SCGIS-Wales/jwt-decoder/compare/v0.1.0...v1.0.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* JOSE layer on joserfc with JWE and post quantum signatures ([#9](https://github.com/SCGIS-Wales/jwt-decoder/issues/9))

### Features

* issuer profiles, custom claims and friendlier output ([#10](https://github.com/SCGIS-Wales/jwt-decoder/issues/10)) ([a98bedd](https://github.com/SCGIS-Wales/jwt-decoder/commit/a98bedd071c23832466b8a3e8396b473341b8374))
* JOSE layer on joserfc with JWE and post quantum signatures ([#9](https://github.com/SCGIS-Wales/jwt-decoder/issues/9)) ([fbe3dd7](https://github.com/SCGIS-Wales/jwt-decoder/commit/fbe3dd7c071ba1895772dbece8e80d4de01f2265))
* verify with keys from OpenID Connect discovery or a JWKS URL ([#11](https://github.com/SCGIS-Wales/jwt-decoder/issues/11)) ([98d37d2](https://github.com/SCGIS-Wales/jwt-decoder/commit/98d37d2f9420d7e70399d516f2a3ad83160e022a))


### Bug Fixes

* security and resilience defects ([#8](https://github.com/SCGIS-Wales/jwt-decoder/issues/8)) ([257d898](https://github.com/SCGIS-Wales/jwt-decoder/commit/257d898420658dfd29a745a2daae77a8b2cfca2f))

## [0.1.0] - 2026-12-02 (not published)

First version of `jwtscope`, a Python rewrite of the Rust `jwt-cli` 6.2.0 that this
repository was forked from. It was never published to PyPI. The Rust code is kept at
tag `rust-6.2.0` for reference only: it is unsupported and its crates have published
security advisories.

### Added

- `jwtd` and `jwtscope` commands. `jwtd <token>` decodes without a subcommand; `jwtd`
  alone reads a pipe or opens a hidden paste prompt that accepts tokens longer than the
  terminal line limit; `jwtd -c` reads the clipboard.
- Tolerant extraction of tokens pasted with a `Bearer` prefix, an `Authorization:`
  header, quotes, line wraps, a byte order mark or a JSON token response.
- JWE recognition (header shown, payload stated as encrypted) and a specific message
  for opaque tokens.
- Descriptions for every registered JOSE algorithm: JWS (HS, RS, PS, ES incl. ES256K,
  EdDSA, Ed25519, Ed448, ML-DSA) and JWE key management and content encryption.
- Every time claim shown as epoch, absolute and relative time, with a status line
  (`ACTIVE`, `EXPIRED`, `NOT YET VALID`, `NO EXPIRY`, `UNKNOWN`).
- `--json` output with a stable, versioned schema.
- `jwtd verify` with public keys (PEM, DER, X.509 certificate, JWK, JWKS) or HMAC secrets
  from an environment variable or file, for HS256/384/512, RS256/384/512, PS256/384/512,
  ES256, ES256K, ES384, ES512 and EdDSA (Ed25519 and Ed448).
- `jwtd encode` to sign tokens with the same algorithm set from PEM, DER or JWK keys.
- `jwtd mcp`, an MCP server with read only `decode_jwt`, `verify_jwt` and opt-in
  `decode_jwt_from_clipboard` tools.
- YAML configuration, `jwtd config show|path` and `jwtd completion bash|zsh|fish`.

### Changed (breaking, relative to `jwt-cli` 6.2.0)

- The command is `jwtd` (or `jwtscope`) instead of `jwt`, installed with pip or uv.
- Decoding never implies trust: the first line always states whether the signature was
  verified, and verification is a separate `verify` command.
- Leeway defaults to 0 seconds instead of a hidden 1000 seconds.
- `--secret` is gone. Secrets come from `--secret-env` or `--secret-file`; keys from
  `--key` or `--jwks`.
- The algorithm is taken from the key type, never from the token alone.
- Dates are always shown; `--date` is replaced by `--tz`.
- `--out` is removed; use shell redirection.
- Exit codes: 0 success, 1 not a decodable token, 2 usage error, 3 verification failed,
  4 key, configuration or input error.

### Removed

- The Rust implementation, Travis CI and AppVeyor configuration.
