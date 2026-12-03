"""Load, merge and validate configuration.

The packaged ``defaults.yaml`` is overridden by a user file (``JWTSCOPE_CONFIG`` or
``<app dir>/config.yaml``), which command line options override in turn.
"""

import functools
import os
import re
from collections.abc import Callable, Mapping
from importlib import resources
from pathlib import Path
from typing import Any, Final, TypedDict, cast
from urllib.parse import urlsplit

import click
import yaml

from jwtscope import profiles
from jwtscope.claimspec import parse_requirement
from jwtscope.constants import APP_NAME, ENV_CONFIG_PATH
from jwtscope.errors import ConfigError
from jwtscope.keys import ALL_KEY_MANAGEMENT, ALL_SIGNING, CONTENT_KEY_BYTES
from jwtscope.timezones import ZONE_HELP, is_timezone

CONFIG_FILE_NAME: Final = "config.yaml"
TEMPLATE_HEADER: Final = """\
# jwtscope configuration, written by jwtd config init. Every setting is commented out and
# shows its default: remove the # in front of a setting and of its section to change it.
# jwtd config show prints the effective configuration.
"""
PRIVATE_FILE_MODE: Final = 0o600
PRIVATE_DIR_MODE: Final = 0o700

SIGNING_ALGORITHMS: Final = ALL_SIGNING
RSA1_5: Final = "RSA1_5"
KEY_MANAGEMENT_ALGORITHMS: Final = tuple(a for a in ALL_KEY_MANAGEMENT if a != RSA1_5)
CONTENT_ALGORITHMS: Final = tuple(CONTENT_KEY_BYTES)

_FORMATS: Final = ("text", "json")
_COLOURS: Final = ("auto", "always", "never")
_TRANSPORTS: Final = ("stdio", "streamable-http")
_LEVELS: Final = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
_CLAIM_PATTERN: Final = re.compile(r"^\S{1,256}$")
_FREE_MAPPINGS: Final = ("claims", "claim_values")


class OutputConfig(TypedDict):
    format: str
    colour: str
    timezone: str
    summary: bool


class LimitsConfig(TypedDict):
    max_token_bytes: int
    max_key_file_bytes: int
    max_fetch_bytes: int


class FetchConfig(TypedDict):
    timeout_seconds: int | float
    retries: int
    cache_ttl_seconds: int
    max_stale_seconds: int
    min_refresh_interval_seconds: int


class VerifyConfig(TypedDict):
    leeway_seconds: int
    require_exp: bool
    enforce_minimum_key_length: bool
    allowed_algorithms: list[str]
    required_claims: list[str]


class JweConfig(TypedDict):
    allowed_key_algorithms: list[str]
    allowed_content_algorithms: list[str]
    allow_rsa1_5_decrypt: bool


class EncodeConfig(TypedDict):
    default_algorithm: str
    default_lifetime_seconds: int
    default_key_algorithm: str
    default_content_algorithm: str


class McpConfig(TypedDict):
    transport: str
    host: str
    port: int
    allow_clipboard: bool
    allow_network: bool
    allowed_key_urls: list[str]


class LoggingConfig(TypedDict):
    level: str


class Config(TypedDict):
    output: OutputConfig
    limits: LimitsConfig
    time_claims: list[str]
    verify: VerifyConfig
    jwe: JweConfig
    encode: EncodeConfig
    fetch: FetchConfig
    mcp: McpConfig
    logging: LoggingConfig
    claims: dict[str, str]
    claim_values: dict[str, dict[str, str]]
    profiles: list[dict[str, Any]]


class Knowledge(TypedDict):
    """What jwtscope knows about algorithms, claims, values and issuers, packaged and configured."""

    algorithms: dict[str, dict[str, str]]
    claim_labels: dict[str, str]
    custom_labels: dict[str, str]
    claim_values: dict[str, dict[str, str]]
    profiles: list[Mapping[str, Any]]
    summary_claims: Mapping[str, Any]
    token_kinds: list[Mapping[str, Any]]


def default_config_dir() -> Path:
    """Return the per user application directory."""
    return Path(click.get_app_dir(APP_NAME))


def user_config_path(env: Mapping[str, str]) -> Path | None:
    """Return the user configuration file named by the environment, if any."""
    value = env.get(ENV_CONFIG_PATH, "").strip()
    return Path(value).expanduser() if value else None


@functools.cache
def _packaged_text(name: str) -> str:
    return resources.files("jwtscope").joinpath(name).read_text(encoding="utf-8")


def _read_packaged(name: str) -> Any:
    """Parse a packaged YAML file afresh, so callers may change what they get."""
    return yaml.safe_load(_packaged_text(name))


def _read_yaml_file(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {path}: {exc.strerror}") from None
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"configuration file {path} is not valid YAML: {exc}") from None


def _merge(
    base: Mapping[str, Any], override: Mapping[str, Any], prefix: str = ""
) -> dict[str, Any]:
    """Merge ``override`` into ``base`` two levels deep, rejecting unknown keys."""
    merged = dict(base)
    for key, value in override.items():
        dotted = f"{prefix}{key}"
        if key not in base:
            raise ConfigError(f"unknown configuration key {dotted}")
        if key in _FREE_MAPPINGS:
            if not isinstance(value, Mapping):
                raise ConfigError(f"{key} must be a mapping keyed by claim name")
            merged[key] = {**base[key], **value}
        elif isinstance(base[key], Mapping) and not prefix:
            if not isinstance(value, Mapping):
                raise ConfigError(f"{dotted} must be a mapping")
            merged[key] = _merge(base[key], value, prefix=f"{dotted}.")
        else:
            merged[key] = value
    return merged


def _expect(cond: bool, message: str) -> None:
    if not cond:
        raise ConfigError(message)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_output(section: Mapping[str, Any]) -> None:
    _expect(section["format"] in _FORMATS, f"output.format must be one of {', '.join(_FORMATS)}")
    _expect(section["colour"] in _COLOURS, f"output.colour must be one of {', '.join(_COLOURS)}")
    _expect(is_timezone(section["timezone"]), f"output.timezone is not a time zone; {ZONE_HELP}")
    _expect(isinstance(section["summary"], bool), "output.summary must be true or false")


def _check_limits(section: Mapping[str, Any]) -> None:
    for key in ("max_token_bytes", "max_key_file_bytes", "max_fetch_bytes"):
        _expect(
            _is_int(section[key]) and section[key] > 0, f"limits.{key} must be a positive integer"
        )


def _check_names(values: object, where: str, supported: tuple[str, ...]) -> None:
    _expect(isinstance(values, list) and bool(values), f"{where} must be a non-empty list")
    for name in cast(list[object], values):
        _expect(
            name in supported,
            f"{where} contains unsupported algorithm {name!r}; supported: {', '.join(supported)}",
        )


def _check_algorithms(values: object, where: str) -> None:
    if isinstance(values, list):
        _expect(
            not any(isinstance(a, str) and a.lower() == "none" for a in values),
            f"{where} may not contain none: unsigned tokens can never be accepted",
        )
    _check_names(values, where, SIGNING_ALGORITHMS)


def _check_key_algorithms(values: object, where: str) -> None:
    if isinstance(values, list):
        _expect(
            RSA1_5 not in values,
            f"{where} may not contain RSA1_5: it is never used to encrypt; "
            "jwe.allow_rsa1_5_decrypt controls decryption",
        )
    _check_names(values, where, KEY_MANAGEMENT_ALGORITHMS)


def _check_verify(section: Mapping[str, Any]) -> None:
    leeway = section["leeway_seconds"]
    _expect(_is_int(leeway) and leeway >= 0, "verify.leeway_seconds must be zero or more")
    for key in ("require_exp", "enforce_minimum_key_length"):
        _expect(isinstance(section[key], bool), f"verify.{key} must be true or false")
    _check_algorithms(section["allowed_algorithms"], "verify.allowed_algorithms")
    required = section["required_claims"]
    _expect(
        isinstance(required, list) and all(isinstance(r, str) for r in required),
        "verify.required_claims must be a list such as [tid, scp=orders.read, acct:=0]",
    )
    for spec in required:
        try:
            parse_requirement(spec)
        except ConfigError as exc:
            raise ConfigError(f"verify.required_claims: {exc}") from None


def _check_jwe(section: Mapping[str, Any]) -> None:
    _check_key_algorithms(section["allowed_key_algorithms"], "jwe.allowed_key_algorithms")
    _check_names(
        section["allowed_content_algorithms"], "jwe.allowed_content_algorithms", CONTENT_ALGORITHMS
    )
    _expect(
        isinstance(section["allow_rsa1_5_decrypt"], bool),
        "jwe.allow_rsa1_5_decrypt must be true or false",
    )


def _check_encode(section: Mapping[str, Any]) -> None:
    _check_algorithms([section["default_algorithm"]], "encode.default_algorithm")
    life = section["default_lifetime_seconds"]
    _expect(_is_int(life) and life >= 0, "encode.default_lifetime_seconds must be zero or more")
    _check_key_algorithms([section["default_key_algorithm"]], "encode.default_key_algorithm")
    _check_names(
        [section["default_content_algorithm"]],
        "encode.default_content_algorithm",
        CONTENT_ALGORITHMS,
    )


def _check_fetch(section: Mapping[str, Any]) -> None:
    timeout = section["timeout_seconds"]
    _expect(
        isinstance(timeout, int | float) and not isinstance(timeout, bool) and 0 < timeout <= 300,
        "fetch.timeout_seconds must be a number of seconds from 0 to 300",
    )
    retries = section["retries"]
    _expect(_is_int(retries) and 0 <= retries <= 10, "fetch.retries must be from 0 to 10")
    for key in ("cache_ttl_seconds", "max_stale_seconds", "min_refresh_interval_seconds"):
        _expect(_is_int(section[key]) and section[key] >= 0, f"fetch.{key} must be zero or more")


def _is_key_url_prefix(value: str) -> bool:
    try:
        parts = urlsplit(value)
        host, _port = parts.hostname, parts.port  # .port raises ValueError for a bad port
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and bool(host)
        and parts.username is None
        and not parts.query
        and not parts.fragment
    )


def _check_key_urls(values: object) -> None:
    _expect(
        isinstance(values, list) and all(isinstance(v, str) for v in values),
        "mcp.allowed_key_urls must be a list of HTTPS URLs",
    )
    for value in cast(list[str], values):
        _expect(
            _is_key_url_prefix(value),
            f"mcp.allowed_key_urls entry {value!r} must be an HTTPS URL such as "
            "https://login.microsoftonline.com/",
        )


def _check_mcp(section: Mapping[str, Any]) -> None:
    _expect(
        section["transport"] in _TRANSPORTS,
        f"mcp.transport must be one of {', '.join(_TRANSPORTS)}",
    )
    _expect(isinstance(section["host"], str) and bool(section["host"]), "mcp.host must be text")
    port = section["port"]
    _expect(_is_int(port) and 1 <= port <= 65535, "mcp.port must be between 1 and 65535")
    for key in ("allow_clipboard", "allow_network"):
        _expect(isinstance(section[key], bool), f"mcp.{key} must be true or false")
    _check_key_urls(section["allowed_key_urls"])


def _check_logging(section: Mapping[str, Any]) -> None:
    level = section["level"]
    _expect(
        isinstance(level, str) and level.upper() in _LEVELS,
        f"logging.level must be one of {', '.join(_LEVELS)}",
    )


def _check_time_claims(values: object) -> None:
    _expect(
        isinstance(values, list) and all(isinstance(v, str) for v in values),
        "time_claims must be a list of claim names",
    )


def _check_claims(values: Mapping[str, Any]) -> None:
    for key, label in values.items():
        _expect(
            isinstance(key, str) and bool(_CLAIM_PATTERN.match(key)) and isinstance(label, str),
            f"claims.{key} must map a claim name to a text label",
        )


def _check_claim_values(values: Mapping[str, Any]) -> None:
    for claim, table in values.items():
        _expect(
            isinstance(claim, str) and bool(_CLAIM_PATTERN.match(claim)),
            f"claim_values key {claim!r} must be a claim name",
        )
        _expect(
            isinstance(table, Mapping)
            and all(isinstance(k, str | int | bool) for k in table)
            and all(isinstance(v, str) for v in table.values()),
            f"claim_values.{claim} must map each value to a text description",
        )


def _check_profiles(values: object) -> None:
    profiles.check_profiles(values, "profiles")


_SECTION_CHECKS: Final[dict[str, Callable[[Any], None]]] = {
    "output": _check_output,
    "limits": _check_limits,
    "time_claims": _check_time_claims,
    "verify": _check_verify,
    "jwe": _check_jwe,
    "encode": _check_encode,
    "fetch": _check_fetch,
    "mcp": _check_mcp,
    "logging": _check_logging,
    "claims": _check_claims,
    "claim_values": _check_claim_values,
    "profiles": _check_profiles,
}


def validate_config(data: Mapping[str, Any]) -> Config:
    """Validate a fully merged configuration and return it typed."""
    for key, check in _SECTION_CHECKS.items():
        check(data[key])
    return cast(Config, dict(data))


def load_config(path: Path | None = None, *, env: Mapping[str, str] | None = None) -> Config:
    """Load the effective configuration.

    An explicit ``path`` or one named by ``JWTSCOPE_CONFIG`` must exist. A missing
    file at the default location is not an error.
    """
    environ = os.environ if env is None else env
    defaults = _read_packaged("defaults.yaml")
    chosen = path or user_config_path(environ)
    if chosen is not None and not chosen.is_file():
        raise ConfigError(f"configuration file not found: {chosen}")
    if chosen is None:
        candidate = default_config_dir() / CONFIG_FILE_NAME
        chosen = candidate if candidate.is_file() else None
    if chosen is None:
        return validate_config(defaults)
    user = _read_yaml_file(chosen)
    if user is None:
        return validate_config(defaults)
    if not isinstance(user, Mapping):
        raise ConfigError(f"configuration file {chosen} must contain a mapping at the top level")
    return validate_config(_merge(defaults, user))


def config_template() -> str:
    """The packaged defaults with every line commented out, under a short explanation."""
    lines = _packaged_text("defaults.yaml").splitlines()
    body = [f"# {line}" if line.strip() else "" for line in lines if not line.startswith("#")]
    return TEMPLATE_HEADER + "\n" + "\n".join(body) + "\n"


def write_config_file(path: Path, *, force: bool = False) -> None:
    """Write :func:`config_template` to ``path``, readable and writable only by its owner.

    An existing file is replaced only with ``force``.
    """
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    try:
        path.parent.mkdir(mode=PRIVATE_DIR_MODE, parents=True, exist_ok=True)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise ConfigError(f"cannot create the folder {path.parent}: {reason}") from None
    try:
        handle = os.open(path, flags, PRIVATE_FILE_MODE)
    except FileExistsError:
        raise ConfigError(f"{path} already exists; add --force to replace it") from None
    except OSError as exc:
        raise ConfigError(f"cannot write {path}: {exc.strerror or type(exc).__name__}") from None
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(config_template())
    path.chmod(PRIVATE_FILE_MODE)


def with_leeway(cfg: Config, seconds: int) -> Config:
    """``cfg`` with ``verify.leeway_seconds`` set to ``seconds``; ``cfg`` is unchanged."""
    verify = cfg["verify"].copy()
    verify["leeway_seconds"] = seconds
    changed = cfg.copy()
    changed["verify"] = verify
    return changed


def load_claim_glossary(cfg: Config) -> dict[str, str]:
    """Return claim labels: the packaged glossary with ``cfg['claims']`` merged over it."""
    packaged = cast(dict[str, str], _read_packaged("claims.yaml"))
    return {**packaged, **cfg["claims"]}


def value_key(value: object) -> str:
    """The text form of a claim value used to look up its description."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def load_claim_values(cfg: Config) -> dict[str, dict[str, str]]:
    """Return value descriptions: the packaged table with ``cfg['claim_values']`` over it."""
    packaged = cast(dict[str, dict[str, str]], _read_packaged("claim_values.yaml"))
    merged = {
        claim: {value_key(k): v for k, v in table.items()} for claim, table in packaged.items()
    }
    for claim, table in cfg["claim_values"].items():
        merged[claim] = {**merged.get(claim, {}), **{value_key(k): v for k, v in table.items()}}
    return merged


def load_knowledge(cfg: Config) -> Knowledge:
    """Gather everything the reports know: algorithms, claim labels, values and profiles."""
    return Knowledge(
        algorithms=load_algorithm_glossary(),
        claim_labels=cast(dict[str, str], _read_packaged("claims.yaml")),
        custom_labels=dict(cfg["claims"]),
        claim_values=load_claim_values(cfg),
        profiles=profiles.load_profiles(cfg["profiles"]),
        summary_claims=profiles.load_summary_claims(),
        token_kinds=profiles.load_token_kinds(),
    )


def load_algorithm_glossary() -> dict[str, dict[str, str]]:
    """Return the packaged JOSE algorithm glossary, keyed by ``jws``, ``jwe_alg``, ``jwe_enc``."""
    return cast(dict[str, dict[str, str]], _read_packaged("algorithms.yaml"))
