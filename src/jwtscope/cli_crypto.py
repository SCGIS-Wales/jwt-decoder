"""Commands that need keys: ``verify``, ``decrypt`` and ``encode``. Need the ``crypto`` extra.

Keys are loaded before the token is read, so a mistyped key path fails before a
token is pasted. Secrets and passwords come only from files or environment
variables, never from the command line.
"""

import os
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import click

from jwtscope import cli_common
from jwtscope.claimspec import parse_requirement
from jwtscope.cli_common import (
    FILE,
    Decoded,
    OutputChoices,
    add_warnings,
    canonical,
    config_option,
    emit_report,
    load_cfg,
    password_from_env,
    present,
    token_options,
    write_out,
)
from jwtscope.config import (
    CONTENT_ALGORITHMS,
    KEY_MANAGEMENT_ALGORITHMS,
    SIGNING_ALGORITHMS,
    Config,
    with_leeway,
)
from jwtscope.constants import EXIT_OK, EXIT_VERIFY_FAILED
from jwtscope.errors import ConfigError, TokenFormatError, VerificationError
from jwtscope.inputs import read_stream_bounded
from jwtscope.keys import SECRET_ENCODINGS, KeyEntry, KeySet
from jwtscope.profiles import tenant_id
from jwtscope.redact import redact
from jwtscope.report import (
    Report,
    apply_verification,
    build_decrypted_report,
    verification_notes,
)
from jwtscope.tokens import parse_plaintext, parse_token

UTF8: Final = "utf8"
SIGNING_ALGORITHM_CHOICE = click.Choice(SIGNING_ALGORITHMS, case_sensitive=False)
KEY_ALGORITHM_CHOICE = click.Choice(KEY_MANAGEMENT_ALGORITHMS, case_sensitive=False)
CONTENT_ALGORITHM_CHOICE = click.Choice(CONTENT_ALGORITHMS, case_sensitive=False)

NOT_ENCRYPTED_NOTE = "token is not encrypted; the decryption options were not needed"
ENCRYPTED_HINT = (
    "token is encrypted (JWE); add --decrypt-key or --decrypt-password-env to decrypt it first"
)
UNSIGNED_REASON = "token is encrypted but not signed, so there is no signature to verify"


def secret_options(purpose: str) -> Callable[[Any], Any]:
    """The ``--secret-env``, ``--secret-file`` and ``--secret-encoding`` options."""

    def apply(func: Any) -> Any:
        for decorator in reversed(
            (
                click.option(
                    "--secret-env", metavar="NAME", help=f"Environment variable holding {purpose}."
                ),
                click.option("--secret-file", type=FILE, help=f"File holding {purpose}."),
                click.option(
                    "--secret-encoding",
                    type=click.Choice(SECRET_ENCODINGS),
                    default="utf8",
                    show_default=True,
                    help="How the secret is encoded.",
                ),
            )
        ):
            func = decorator(func)
        return func

    return apply


def _tenant_ids(_ctx: click.Context, _param: click.Parameter, values: Sequence[str]) -> Any:
    try:
        return tuple(tenant_id(value) for value in values)
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from None


def _requirements(_ctx: click.Context, _param: click.Parameter, values: Sequence[str]) -> Any:
    try:
        for value in values:
            parse_requirement(value)
    except ConfigError as exc:
        raise click.BadParameter(str(exc)) from None
    return tuple(values)


def _https_url(_ctx: click.Context, _param: click.Parameter, value: str | None) -> Any:
    from jwtscope.fetch import check_url

    try:
        return None if value is None else check_url(value.strip())
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from None


def _https_urls(ctx: click.Context, param: click.Parameter, values: Sequence[str]) -> Any:
    return tuple(_https_url(ctx, param, value) for value in values)


def _one_secret(secret_env: str | None, secret_file: Path | None) -> None:
    if secret_env is not None and secret_file is not None:
        raise click.UsageError("use --secret-env or --secret-file, not both")


def verification_keys(
    cfg: Config,
    paths: Sequence[Path],
    *,
    secret_env: str | None,
    secret_file: Path | None,
    secret_encoding: str,
    remote: bool = False,
) -> KeySet:
    """Load every public key, certificate, key set and HMAC secret given for verification.

    ``remote`` says that keys will also be fetched (``--oidc``, ``--jwks-url``)."""
    from jwtscope import keys

    _one_secret(secret_env, secret_file)
    if not paths and secret_env is None and secret_file is None and not remote:
        raise click.UsageError(
            "supply a key to verify with: --key, --jwks, --jwks-url, --oidc, --secret-env "
            "or --secret-file"
        )
    keys.require_crypto()
    max_key = cfg["limits"]["max_key_file_bytes"]
    loaded = (
        keys.load_key_files(paths, max_key, "verify") if paths else KeySet(keys=[], warnings=[])
    )
    secret = keys.load_secret(secret_env, secret_file, os.environ, max_key, secret_encoding)
    extra = [secret] if secret is not None else []
    return KeySet(keys=[*loaded["keys"], *extra], warnings=loaded["warnings"])


def decryption_keys(
    cfg: Config,
    paths: Sequence[Path],
    *,
    key_password: bytes | None = None,
    secret_env: str | None = None,
    secret_file: Path | None = None,
    secret_encoding: str = UTF8,
    password_env: str | None = None,
) -> KeySet:
    """Load the private keys, shared keys and PBES2 password that may open a token."""
    from jwtscope import keys

    _one_secret(secret_env, secret_file)
    keys.require_crypto()
    max_key = cfg["limits"]["max_key_file_bytes"]
    loaded = (
        keys.load_key_files(paths, max_key, "decrypt", password=key_password)
        if paths
        else KeySet(keys=[], warnings=[])
    )
    found: list[KeyEntry] = list(loaded["keys"])
    secret = keys.load_secret(secret_env, secret_file, os.environ, max_key, secret_encoding)
    if secret is not None:
        found.append(secret)
    if password_env is not None:
        found.append(keys.password_key(password_env, os.environ))
    return KeySet(keys=found, warnings=loaded["warnings"])


def open_encrypted(
    decoded: Decoded, cfg: Config, candidates: Sequence[KeyEntry], now: datetime
) -> tuple[Report, str | None]:
    """Decrypt a JWE and report on what it holds.

    Returns the report and, for a nested JWT, the inner signed token, which is not
    verified here. Raises :class:`jwtscope.errors.DecryptionError` when no key opens it.
    """
    from jwtscope import jwe
    from jwtscope.keys import describe

    jcfg = cfg["jwe"]
    max_bytes = cfg["limits"]["max_token_bytes"]
    opened = jwe.decrypt(
        decoded["token"],
        candidates,
        header=decoded["parsed"]["header"],
        allowed_algs=jcfg["allowed_key_algorithms"],
        allowed_encs=jcfg["allowed_content_algorithms"],
        allow_rsa1_5=jcfg["allow_rsa1_5_decrypt"],
        max_bytes=max_bytes,
        enforce_minimum=cfg["verify"]["enforce_minimum_key_length"],
    )
    nested = jwe.is_nested(opened["header"], opened["plaintext"])
    inner: str | None = None
    if nested:
        inner = opened["plaintext"].decode("ascii", errors="replace").strip()
        content = parse_token(inner, max_bytes)
        if content["kind"] == "jwe":
            raise TokenFormatError(
                "the decrypted token is itself encrypted; decrypt that inner token separately"
            )
    else:
        content = parse_plaintext(opened["plaintext"], max_bytes)
    report = build_decrypted_report(
        decoded["parsed"],
        content,
        cfg,
        now,
        decoded["tz"],
        decoded["knowledge"],
        nested=nested,
        key_detail=describe(opened["key"]),
        notes=opened["warnings"],
    )
    return report, inner


def remote_keys(
    cfg: Config, oidc_issuer: str | None, jwks_urls: Sequence[str], *, kid: object
) -> tuple[KeySet, list[str]]:
    """Fetch the keys named by ``--oidc`` and ``--jwks-url``, and return them with the
    issuers that discovery vouches for."""
    if oidc_issuer is None and not jwks_urls:
        return KeySet(keys=[], warnings=[]), []
    from jwtscope import remote

    fetcher = remote.make_fetcher(cfg, os.environ)
    urls = list(jwks_urls)
    issuers: list[str] = []
    warnings: list[str] = []
    if oidc_issuer is not None:
        discovery, notes = remote.discover(oidc_issuer, fetcher)
        urls.insert(0, discovery["jwks_uri"])
        issuers = remote.pinned_issuers(discovery)
        warnings.extend(notes)
    found: list[KeyEntry] = []
    for url in dict.fromkeys(urls):
        key_set = remote.load_remote_keys(url, fetcher, kid=kid if isinstance(kid, str) else None)
        found.extend(key_set["keys"])
        warnings.extend(key_set["warnings"])
    return KeySet(keys=found, warnings=warnings), issuers


def _fail(detail: str) -> int:
    click.echo(redact(f"Error: verification failed: {detail}"), err=True)
    return EXIT_VERIFY_FAILED


@click.command()
@token_options
@click.option(
    "--key",
    "key_files",
    multiple=True,
    type=FILE,
    metavar="FILE",
    help="Public key, X.509 certificate, JWK or JWKS (PEM, DER or JSON). Repeatable, "
    "for example with both certificates during a key rollover.",
)
@click.option("--jwks", "jwks_files", multiple=True, type=FILE, metavar="FILE", help="JWKS file.")
@click.option(
    "--oidc",
    "oidc_issuer",
    metavar="ISSUER_URL",
    callback=_https_url,
    help="Fetch the keys through OpenID Connect discovery, for example "
    "https://login.microsoftonline.com/<tenant id>/v2.0, and accept the issuer it names.",
)
@click.option(
    "--jwks-url",
    "jwks_urls",
    multiple=True,
    metavar="URL",
    callback=_https_urls,
    help="Fetch a JWKS from this HTTPS URL (repeatable).",
)
@secret_options("an HMAC secret")
@click.option(
    "--alg",
    "algs",
    multiple=True,
    type=SIGNING_ALGORITHM_CHOICE,
    metavar="ALG",
    help="Permit only this algorithm (repeatable): " + ", ".join(SIGNING_ALGORITHMS) + ".",
)
@click.option(
    "--aud", "audiences", multiple=True, metavar="AUD", help="Require this audience (repeatable)."
)
@click.option(
    "--iss", "issuers", multiple=True, metavar="ISS", help="Require this issuer (repeatable)."
)
@click.option(
    "--tenant",
    "tenants",
    multiple=True,
    metavar="TENANT_ID",
    callback=_tenant_ids,
    help="Accept the Microsoft Entra ID issuers (v1.0 and v2.0) of this tenant (repeatable).",
)
@click.option(
    "--require-claim",
    "required",
    multiple=True,
    metavar="CLAIM",
    callback=_requirements,
    help="Require a claim: NAME (present), NAME=TEXT (equal, or one of a list or of the "
    "words of a claim such as scp) or NAME:=JSON (equal as JSON). Repeatable.",
)
@click.option(
    "--leeway",
    type=click.IntRange(min=0),
    metavar="SECONDS",
    help="Clock difference allowed with the issuer (default verify.leeway_seconds, 60).",
)
@click.option("--ignore-exp", is_flag=True, help="Do not require or check exp.")
@click.option(
    "--decrypt-key",
    "decrypt_key_files",
    multiple=True,
    type=FILE,
    metavar="FILE",
    help="Private key, private JWK, key set or oct JWK that decrypts an encrypted token.",
)
@click.option("--decrypt-password-env", metavar="NAME", help="Variable holding the PBES2 password.")
def verify(
    token: str | None,
    clipboard: bool,
    tz_name: str | None,
    config_path: Path | None,
    choices: OutputChoices,
    key_files: tuple[Path, ...],
    jwks_files: tuple[Path, ...],
    oidc_issuer: str | None,
    jwks_urls: tuple[str, ...],
    secret_env: str | None,
    secret_file: Path | None,
    secret_encoding: str,
    algs: tuple[str, ...],
    audiences: tuple[str, ...],
    issuers: tuple[str, ...],
    tenants: tuple[str, ...],
    required: tuple[str, ...],
    leeway: int | None,
    ignore_exp: bool,
    decrypt_key_files: tuple[Path, ...],
    decrypt_password_env: str | None,
) -> int:
    """Verify a token's signature and claims.

    Give the keys with --key or --jwks (repeatable), fetch them with --oidc or
    --jwks-url, or give an HMAC secret with --secret-env or --secret-file. Fetched
    keys are cached. The algorithm must suit the key type: the token cannot choose
    it. An encrypted token is decrypted first with --decrypt-key or
    --decrypt-password-env, then its inner signature is verified. Exit status 3
    means verification failed; the report shows why. For Microsoft Entra ID, pin the
    tenant with --tenant (or the issuer with --iss): every tenant shares the same keys.
    """
    from jwtscope import verify as verifier
    from jwtscope.config import load_knowledge

    cfg = load_cfg(config_path)
    if leeway is not None:
        cfg = with_leeway(cfg, leeway)
    wanted = [canonical(a, SIGNING_ALGORITHMS) for a in algs]
    if wanted and not set(wanted) & set(cfg["verify"]["allowed_algorithms"]):
        raise click.UsageError("none of the --alg values is in verify.allowed_algorithms")
    verifying = verification_keys(
        cfg,
        [*key_files, *jwks_files],
        secret_env=secret_env,
        secret_file=secret_file,
        secret_encoding=secret_encoding,
        remote=oidc_issuer is not None or bool(jwks_urls),
    )
    decrypting = (
        decryption_keys(cfg, decrypt_key_files, password_env=decrypt_password_env)
        if decrypt_key_files or decrypt_password_env
        else None
    )
    profiles = load_knowledge(cfg)["profiles"]
    accepted = [*issuers, *verifier.tenant_issuers(tenants, profiles)]
    requirements = verifier.claim_requirements(cfg, required)
    now = datetime.now(UTC)
    decoded = cli_common.decode_input(token, clipboard=clipboard, cfg=cfg, tz_name=tz_name, now=now)
    notes = list(verifying["warnings"])
    signed: str | None
    if decoded["parsed"]["kind"] == "jwe":
        if decrypting is None:
            raise VerificationError(ENCRYPTED_HINT)
        notes.extend(decrypting["warnings"])
        report, signed = open_encrypted(decoded, cfg, decrypting["keys"], now)
        header = report["inner"]["header"] if report["inner"] else {}
    else:
        if decrypting is not None:
            notes.append(NOT_ENCRYPTED_NOTE)
        report, signed, header = decoded["report"], decoded["token"], decoded["parsed"]["header"]
    fetched, vouched = (
        remote_keys(cfg, oidc_issuer, jwks_urls, kid=header.get("kid"))
        if signed is not None
        else (KeySet(keys=[], warnings=[]), [])
    )
    notes.extend(fetched["warnings"])
    options = verifier.options_from_config(
        cfg,
        algorithms=wanted,
        audiences=audiences,
        issuers=[*accepted, *vouched],
        leeway_seconds=leeway,
        ignore_exp=ignore_exp,
        required_claims=requirements,
    )
    result = (
        verifier.failed_result(UNSIGNED_REASON)
        if signed is None
        else verifier.verify_token(
            signed,
            [*verifying["keys"], *fetched["keys"]],
            options,
            now,
            header=header,
            max_bytes=cfg["limits"]["max_token_bytes"],
        )
    )
    report = apply_verification(report, result)
    report = add_warnings(report, [*notes, *verification_notes(report, decoded["knowledge"])])
    if not result["verified"]:
        if not choices["get"]:
            emit_report(
                report,
                cfg,
                as_json=choices["as_json"],
                no_colour=choices["no_colour"],
                no_summary=choices["no_summary"],
            )
        return _fail(result["detail"])
    present(report, cfg, choices)
    return EXIT_OK


@click.command()
@token_options
@click.option(
    "--key",
    "key_files",
    multiple=True,
    type=FILE,
    metavar="FILE",
    help="Private key, private JWK, key set or oct JWK (PEM, DER or JSON). Repeatable.",
)
@click.option("--jwks", "jwks_files", multiple=True, type=FILE, metavar="FILE", help="JWKS file.")
@click.option(
    "--key-password-env", metavar="NAME", help="Variable holding the key file's password."
)
@secret_options("the shared key for dir, AES key wrap or AES GCM key wrap")
@click.option("--password-env", metavar="NAME", help="Variable holding a PBES2 password.")
def decrypt(
    token: str | None,
    clipboard: bool,
    tz_name: str | None,
    config_path: Path | None,
    choices: OutputChoices,
    key_files: tuple[Path, ...],
    jwks_files: tuple[Path, ...],
    key_password_env: str | None,
    secret_env: str | None,
    secret_file: Path | None,
    secret_encoding: str,
    password_env: str | None,
) -> None:
    """Decrypt an encrypted token (JWE) and show what it holds.

    Give a private key, key set or oct JWK with --key or --jwks, a shared key with
    --secret-env or --secret-file, or a PBES2 password with --password-env. The
    signature of a nested token is not verified: use jwtd verify --decrypt-key.
    """
    paths = [*key_files, *jwks_files]
    if not paths and secret_env is None and secret_file is None and password_env is None:
        raise click.UsageError(
            "supply a key to decrypt with: --key, --jwks, --secret-env, --secret-file "
            "or --password-env"
        )
    cfg = load_cfg(config_path)
    candidates = decryption_keys(
        cfg,
        paths,
        key_password=password_from_env(key_password_env),
        secret_env=secret_env,
        secret_file=secret_file,
        secret_encoding=secret_encoding,
        password_env=password_env,
    )
    now = datetime.now(UTC)
    decoded = cli_common.decode_input(token, clipboard=clipboard, cfg=cfg, tz_name=tz_name, now=now)
    if decoded["parsed"]["kind"] != "jwe":
        raise TokenFormatError(
            "token is not encrypted; use jwtd decode to read it or jwtd verify to check it"
        )
    report, _ = open_encrypted(decoded, cfg, candidates["keys"], now)
    report = add_warnings(report, candidates["warnings"])
    present(report, cfg, choices)


@click.command()
@click.option(
    "--alg",
    type=SIGNING_ALGORITHM_CHOICE,
    metavar="ALG",
    help="Signing algorithm: "
    + ", ".join(SIGNING_ALGORITHMS)
    + ". Default: from the key and configuration.",
)
@click.option(
    "--key",
    "key_file",
    type=FILE,
    help="Private key to sign with (PEM, DER, private JWK or oct JWK).",
)
@click.option("--key-password-env", metavar="NAME", help="Variable holding the key password.")
@secret_options("an HMAC secret")
@click.option("--payload", metavar="JSON|@FILE|-", help="Base claims object.")
@click.option(
    "--claim",
    "claims",
    multiple=True,
    metavar="NAME=TEXT|NAME:=JSON",
    help="Set a claim: NAME=TEXT sets text; NAME:=JSON sets a number, true, false, null, "
    "a list or an object, for example roles:='[\"Admin\"]' (repeatable).",
)
@click.option(
    "--header",
    "headers",
    multiple=True,
    metavar="NAME=TEXT|NAME:=JSON",
    help="Set a header member, typed as for --claim (repeatable).",
)
@click.option("--iss", help="Issuer claim.")
@click.option("--sub", help="Subject claim.")
@click.option("--aud", "audiences", multiple=True, help="Audience claim (repeatable).")
@click.option("--jti", help="Token identifier claim.")
@click.option("--kid", help="Key identifier header.")
@click.option("--typ", help="Type header (default JWT).")
@click.option("--exp", "lifetime", metavar="DURATION", help="Lifetime, for example 15m, 2h, 7d.")
@click.option("--no-exp", is_flag=True, help="Do not add an exp claim.")
@click.option("--nbf", "not_before", metavar="DURATION", help="Not valid until now + DURATION.")
@click.option("--no-iat", is_flag=True, help="Do not add an iat claim.")
@click.option(
    "--encrypt-to",
    type=FILE,
    metavar="FILE",
    help="Then encrypt to this public key, certificate, public JWK or oct JWK.",
)
@click.option(
    "--encrypt-password-env", metavar="NAME", help="Then encrypt with this PBES2 password."
)
@click.option(
    "--key-alg",
    type=KEY_ALGORITHM_CHOICE,
    metavar="ALG",
    help="Key management algorithm: "
    + ", ".join(KEY_MANAGEMENT_ALGORITHMS)
    + ". Default: from the recipient key and configuration.",
)
@click.option(
    "--enc",
    type=CONTENT_ALGORITHM_CHOICE,
    metavar="ENC",
    help="Content encryption: " + ", ".join(CONTENT_ALGORITHMS) + ". Default: A256GCM.",
)
@config_option
def encode(
    alg: str | None,
    key_file: Path | None,
    key_password_env: str | None,
    secret_env: str | None,
    secret_file: Path | None,
    secret_encoding: str,
    payload: str | None,
    claims: tuple[str, ...],
    headers: tuple[str, ...],
    iss: str | None,
    sub: str | None,
    audiences: tuple[str, ...],
    jti: str | None,
    kid: str | None,
    typ: str | None,
    lifetime: str | None,
    no_exp: bool,
    not_before: str | None,
    no_iat: bool,
    encrypt_to: Path | None,
    encrypt_password_env: str | None,
    key_alg: str | None,
    enc: str | None,
    config_path: Path | None,
) -> None:
    """Sign a new token, optionally encrypt it, and print it.

    Supply exactly one of --key, --secret-env or --secret-file. Secrets are never
    accepted on the command line, and unsigned tokens cannot be produced. With
    --encrypt-to or --encrypt-password-env the signed token is then encrypted
    (a nested JWT).
    """
    from jwtscope import encode as encoder
    from jwtscope import keys

    sources = [s for s in (key_file, secret_env, secret_file) if s is not None]
    if len(sources) != 1:
        raise click.UsageError("supply exactly one of --key, --secret-env, --secret-file")
    if no_exp and lifetime is not None:
        raise click.UsageError("--exp and --no-exp cannot be combined")
    if encrypt_to is not None and encrypt_password_env is not None:
        raise click.UsageError("use --encrypt-to or --encrypt-password-env, not both")
    encrypting = encrypt_to is not None or encrypt_password_env is not None
    if (key_alg or enc) and not encrypting:
        raise click.UsageError("--key-alg and --enc need --encrypt-to or --encrypt-password-env")
    cfg = load_cfg(config_path)
    keys.require_crypto()
    max_key = cfg["limits"]["max_key_file_bytes"]
    if key_file is not None:
        key = encoder.load_signing_key(key_file, max_key, password_from_env(key_password_env))
    else:
        secret = keys.load_secret(secret_env, secret_file, os.environ, max_key, secret_encoding)
        if secret is None:  # pragma: no cover - guarded by the source check above
            raise click.UsageError("no signing key")
        key = secret
    recipient = None
    if encrypt_to is not None:
        recipient = encoder.load_recipient_key(encrypt_to, max_key)
    elif encrypt_password_env is not None:
        recipient = keys.password_key(encrypt_password_env, os.environ)
    algorithm = (
        canonical(alg, SIGNING_ALGORITHMS) if alg else encoder.default_signing_algorithm(key, cfg)
    )
    max_payload = cfg["limits"]["max_token_bytes"]
    stdin_text = (
        read_stream_bounded(sys.stdin, max_payload, "payload on standard input")
        if payload == "-"
        else None
    )
    base = encoder.load_payload(payload, stdin_text, max_bytes=max_payload)
    assignments = [encoder.parse_assignment(c) for c in claims]
    for name, value in (("iss", iss), ("sub", sub), ("jti", jti)):
        if value is not None:
            assignments.append((name, value))
    if audiences:
        assignments.append(("aud", audiences[0] if len(audiences) == 1 else list(audiences)))
    life = None if no_exp else encoder.parse_duration(lifetime) if lifetime else None
    if life is None and not no_exp and lifetime is None:
        life = cfg["encode"]["default_lifetime_seconds"] or None
    header_values = dict(encoder.parse_assignment(h) for h in headers)
    if kid is not None:
        header_values["kid"] = kid
    if typ is not None:
        header_values["typ"] = typ
    built = encoder.build_claims(
        base,
        assignments,
        now=datetime.now(UTC),
        lifetime_seconds=life,
        not_before_seconds=encoder.parse_duration(not_before) if not_before else None,
        issued_at=not no_iat,
    )
    token = encoder.produce_token(
        built,
        key,
        algorithm,
        headers=header_values,
        cfg=cfg,
        recipient=recipient,
        key_alg=canonical(key_alg, KEY_MANAGEMENT_ALGORITHMS) if key_alg else None,
        enc=canonical(enc, CONTENT_ALGORITHMS) if enc else None,
    )
    write_out(token)
