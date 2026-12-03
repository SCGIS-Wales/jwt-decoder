import re
from pathlib import Path

import pytest

from jwtscope import config as config_module
from jwtscope.config import (
    load_algorithm_glossary,
    load_claim_glossary,
    load_config,
    user_config_path,
)
from jwtscope.errors import ConfigError


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "c.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_are_safe() -> None:
    cfg = load_config(env={})
    assert cfg["verify"]["leeway_seconds"] == 60  # small clock skew, as common verifiers allow
    assert cfg["verify"]["enforce_minimum_key_length"] is True
    assert cfg["limits"]["max_token_bytes"] == 65536
    assert "none" not in cfg["verify"]["allowed_algorithms"]


def test_defaults_allow_a_wide_algorithm_set() -> None:
    allowed = set(load_config(env={})["verify"]["allowed_algorithms"])
    assert {"HS256", "RS512", "PS384", "ES256K", "ES512", "EdDSA"} <= allowed


def test_user_file_overrides_one_key_and_keeps_the_rest(tmp_path: Path) -> None:
    cfg = load_config(write(tmp_path, "output:\n  timezone: local\n"), env={})
    assert cfg["output"]["timezone"] == "local"
    assert cfg["output"]["format"] == "text"


def test_unknown_key_is_rejected_by_name(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match=r"output\.colur"):
        load_config(write(tmp_path, "output:\n  colur: always\n"), env={})


def test_unknown_top_level_key_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="outptu"):
        load_config(write(tmp_path, "outptu: {}\n"), env={})


def test_none_algorithm_can_never_be_enabled(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="none"):
        load_config(write(tmp_path, "verify:\n  allowed_algorithms: [none]\n"), env={})


def test_environment_variable_selects_the_file(tmp_path: Path) -> None:
    path = write(tmp_path, "logging:\n  level: DEBUG\n")
    assert load_config(env={"JWTSCOPE_CONFIG": str(path)})["logging"]["level"] == "DEBUG"


def test_explicit_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "absent.yaml", env={})


def test_default_location_is_read_when_present(tmp_path: Path) -> None:
    directory = config_module.default_config_dir()
    assert tmp_path in directory.parents
    directory.mkdir(parents=True)
    (directory / "config.yaml").write_text("output:\n  colour: never\n", encoding="utf-8")
    assert load_config(env={})["output"]["colour"] == "never"


def test_empty_file_gives_defaults(tmp_path: Path) -> None:
    assert load_config(write(tmp_path, ""), env={})["output"]["format"] == "text"


def test_user_config_path_ignores_blank_values() -> None:
    assert user_config_path({"JWTSCOPE_CONFIG": "  "}) is None


def test_glossary_labels_registered_claims_and_user_additions(tmp_path: Path) -> None:
    glossary = load_claim_glossary(
        load_config(write(tmp_path, "claims:\n  dept: Department\n"), env={})
    )
    assert glossary["iss"] == "Issuer"
    assert glossary["scp"] == "Scopes"
    assert glossary["dept"] == "Department"


def test_algorithm_glossary_covers_jws_and_jwe() -> None:
    glossary = load_algorithm_glossary()
    assert "secp256k1" in glossary["jws"]["ES256K"]
    assert "RSA-OAEP-256" in glossary["jwe_alg"]
    assert "A256GCM" in glossary["jwe_enc"]


@pytest.mark.parametrize(
    "text",
    [
        "verify:\n  leeway_seconds: -1\n",
        "verify:\n  leeway_seconds: true\n",
        "verify:\n  require_exp: 1\n",
        "verify:\n  allowed_algorithms: [HS1]\n",
        "verify:\n  allowed_algorithms: []\n",
        "limits:\n  max_token_bytes: 0\n",
        "output:\n  format: xml\n",
        "output:\n  colour: rainbow\n",
        "output:\n  timezone: mars\n",
        "output: 5\n",
        "mcp:\n  port: 70000\n",
        "mcp:\n  transport: sse\n",
        "mcp:\n  host: ''\n",
        "mcp:\n  allow_clipboard: yes-please\n",
        "logging:\n  level: LOUD\n",
        "time_claims: exp\n",
        "claims: [a]\n",
        "claims:\n  dept: 5\n",
        "encode:\n  default_algorithm: none\n",
        "encode:\n  default_lifetime_seconds: -5\n",
        "verify:\n  allowed_algorithms: RS256\n",
        "jwe:\n  allowed_key_algorithms: RSA-OAEP\n",
        "verify:\n  required_claims: tid\n",
        "limits:\n  max_fetch_bytes: 0\n",
        "fetch:\n  timeout_seconds: 0\n",
        "fetch:\n  timeout_seconds: 301\n",
        "fetch:\n  timeout_seconds: true\n",
        "fetch:\n  timeout_seconds: soon\n",
        "fetch:\n  retries: 11\n",
        "fetch:\n  retries: -1\n",
        "fetch:\n  cache_ttl_seconds: -1\n",
        "fetch:\n  max_stale_seconds: 1.5\n",
        "fetch:\n  min_refresh_interval_seconds: yes\n",
        "fetch:\n  retry: 2\n",
        "mcp:\n  allow_network: 1\n",
        "mcp:\n  allowed_key_urls: https://login.microsoftonline.com/\n",
        "mcp:\n  allowed_key_urls: [5]\n",
        "mcp:\n  allowed_key_urls: ['http://idp.example/']\n",
        "mcp:\n  allowed_key_urls: ['https://[::1']\n",
        "mcp:\n  allowed_key_urls: ['https://idp.example:99999/']\n",
        "mcp:\n  allowed_key_urls: ['https://idp.example/?tenant=a']\n",
        "mcp:\n  allowed_key_urls: ['https://idp.example/#keys']\n",
        "mcp:\n  allowed_key_urls: ['https://user@idp.example/']\n",
        "mcp:\n  allowed_key_urls: ['idp.example/keys']\n",
        "- a\n- b\n",
        "!!python/object:os.system {}\n",
        "output: [\n",
    ],
)
def test_invalid_configuration_is_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, text), env={})


def test_unreadable_file_is_reported(tmp_path: Path) -> None:
    directory = tmp_path / "dir.yaml"
    directory.mkdir()
    with pytest.raises(ConfigError):
        load_config(env={"JWTSCOPE_CONFIG": str(directory)})


def test_bad_required_claim_is_named(tmp_path: Path) -> None:
    path = write(tmp_path, "verify:\n  required_claims: [tid, '=x']\n")
    with pytest.raises(
        ConfigError, match=re.escape("verify.required_claims: claim requirement '=x' has no")
    ):
        load_config(path, env={})


def test_file_that_cannot_be_read_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write(tmp_path, "output:\n  colour: never\n")

    def refuse(self: Path, *args: object, **kwargs: object) -> str:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "read_text", refuse)
    with pytest.raises(ConfigError, match=r"cannot read configuration file .*: Permission denied"):
        load_config(path, env={})


def test_fetch_and_network_settings_load(tmp_path: Path) -> None:
    text = (
        "fetch:\n  timeout_seconds: 2.5\n  retries: 0\n  cache_ttl_seconds: 0\n"
        "mcp:\n  allow_network: true\n"
        "  allowed_key_urls: ['https://login.microsoftonline.com/', 'https://idp.example:8443/a']\n"
    )
    cfg = load_config(write(tmp_path, text), env={})
    assert cfg["fetch"]["timeout_seconds"] == 2.5
    assert cfg["fetch"]["retries"] == 0
    assert cfg["fetch"]["max_stale_seconds"] == 86400
    assert cfg["mcp"]["allow_network"] is True
    assert cfg["mcp"]["allowed_key_urls"][1] == "https://idp.example:8443/a"


def test_network_is_off_for_mcp_by_default() -> None:
    cfg = load_config(env={})
    assert cfg["mcp"]["allow_network"] is False
    assert cfg["mcp"]["allowed_key_urls"] == []
    assert cfg["limits"]["max_fetch_bytes"] == 1048576


def test_bad_key_url_prefix_is_named(tmp_path: Path) -> None:
    path = write(tmp_path, "mcp:\n  allowed_key_urls: ['https://[::1']\n")
    with pytest.raises(ConfigError, match=re.escape("mcp.allowed_key_urls entry 'https://[::1'")):
        load_config(path, env={})
