import importlib.util
import json
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

from jwtscope.config import load_config
from jwtscope.remote import Fetcher, make_fetcher

from . import idp
from .conftest import KeyFiles
from .https_server import Reply, Server

ROOT = Path(__file__).resolve().parents[1]


def load_script(name: str) -> ModuleType:
    """Import ``scripts/<name>.py`` as a module."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_smoke_script_passes_against_the_development_install(
    capsys: pytest.CaptureFixture[str],
) -> None:
    smoke = load_script("smoke_wheel")
    assert smoke.jwtd_path().exists()
    assert smoke.main([]) == 0
    out = capsys.readouterr().out
    for name in ("version", "decode", "profiles", "mcp", "print-config", "jwe"):
        assert f"ok: {name}" in out
    assert out.strip().endswith("smoke: all checks passed")


def test_smoke_script_reports_an_unknown_check(capsys: pytest.CaptureFixture[str]) -> None:
    assert load_script("smoke_wheel").main(["nonsense"]) == 2
    assert "unknown check: nonsense" in capsys.readouterr().err


def test_smoke_script_reports_a_failed_check(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    smoke = load_script("smoke_wheel")

    def broken() -> None:
        raise smoke.SmokeError("broken on purpose")

    monkeypatch.setitem(smoke.CHECKS, "version", broken)
    assert smoke.main(["version"]) == 1
    assert "FAILED: version: broken on purpose" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("failing_call", "outputs", "message"),
    [
        (0, ["", ""], "encrypting a token failed"),
        (1, ["token", ""], "decrypting the token failed"),
        (None, ["token", '{"encryption": {"decrypted": true}, "claims": {"sub": "x"}}'], "claims"),
    ],
)
def test_smoke_jwe_check_explains_each_failure(
    monkeypatch: pytest.MonkeyPatch, failing_call: int | None, outputs: list[str], message: str
) -> None:
    import subprocess

    smoke = load_script("smoke_wheel")
    calls: list[tuple[str, ...]] = []

    def fake(*args: str) -> subprocess.CompletedProcess[str]:
        index = len(calls)
        calls.append(args)
        code = 1 if index == failing_call else 0
        return subprocess.CompletedProcess(args, code, stdout=outputs[index], stderr="")

    monkeypatch.setattr(smoke, "run_jwtd", fake)
    with pytest.raises(smoke.SmokeError, match=message):
        smoke.check_jwe()


def test_branch_percent_and_check(capsys: pytest.CaptureFixture[str]) -> None:
    coverage = load_script("branch_coverage")
    report = {"totals": {"num_branches": 200, "covered_branches": 181}}
    assert coverage.branch_percent(report) == pytest.approx(90.5)
    assert coverage.branch_percent({"totals": {"num_branches": 0}}) == 100.0
    assert coverage.check(report, 90) == 0
    assert coverage.check(report, 91) == 1
    assert "too low" in capsys.readouterr().out


def test_branch_coverage_main_reads_a_report(tmp_path: Path) -> None:
    coverage = load_script("branch_coverage")
    path = tmp_path / "coverage.json"
    path.write_text(json.dumps({"totals": {"num_branches": 10, "covered_branches": 9}}))
    assert coverage.main([str(path), "90"]) == 0
    assert coverage.main([str(path)]) == 2


@pytest.mark.parametrize(
    "title",
    [
        "feat!: JOSE layer on joserfc with JWE and post quantum signatures",
        "ci: release automation, wheel smoke tests and dependency auto merge",
        "build(deps): bump the minor-and-patch group with 3 updates",
        "build(deps-dev): bump ruff from 0.17.6 to 0.18.0",
        "chore(main): release 1.0.0",
    ],
)
def test_good_titles(title: str) -> None:
    assert load_script("check_pr_title").title_problem(title) is None


@pytest.mark.parametrize(
    ("title", "reason"),
    [
        ("Update stuff", "title must look like"),
        ("feature: add a thing", "type 'feature'"),
        ("Fix: add a thing", "type 'Fix'"),
        ("feat:", "subject is empty"),
        ("feat:add a thing", "a space must follow the colon"),
        ("feat: add a thing.", "full stop"),
    ],
)
def test_bad_titles(title: str, reason: str) -> None:
    problem = load_script("check_pr_title").title_problem(title)
    assert problem is not None and reason in problem


def test_title_script_reads_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    script = load_script("check_pr_title")
    monkeypatch.setenv("PR_TITLE", "fix: refuse weak RSA keys")
    assert script.main() == 0
    monkeypatch.setenv("PR_TITLE", "nonsense")
    assert script.main() == 1


def test_release_please_configuration() -> None:
    config = json.loads((ROOT / "release-please-config.json").read_text(encoding="utf-8"))
    package = config["packages"]["."]
    assert config["bootstrap-sha"] == "e4f4849b51b3ef61d9f830a910b67c910d73c778"
    assert package["release-type"] == "python"
    assert package["package-name"] == "jwtscope"
    assert "release-as" not in package, "phase 3 is a breaking change, which yields 1.0.0"
    assert {
        "type": "toml",
        "path": "uv.lock",
        "jsonpath": "$.package[?(@.name.value=='jwtscope')].version",
    } in package["extra-files"]


def test_release_manifest_matches_the_project_version() -> None:
    manifest = json.loads((ROOT / ".release-please-manifest.json").read_text(encoding="utf-8"))
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert manifest["."] == project["version"]


def test_lock_file_version_matches_the_project_version() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    [entry] = [package for package in lock["package"] if package["name"] == "jwtscope"]
    assert entry["version"] == project["version"]


INSTALL_START = "<!-- install:start -->"
INSTALL_END = "<!-- install:end -->"
NOTES = "## 1.2.3\n\n### Bug Fixes\n\n* a fix\n"


def test_release_notes_render_fills_every_placeholder() -> None:
    script = load_script("release_notes")
    rendered = script.render("$repository at $tag is $version", "1.2.3", "v1.2.3", "owner/repo")
    assert rendered == "owner/repo at v1.2.3 is 1.2.3"


def test_release_notes_refuse_an_unknown_placeholder() -> None:
    with pytest.raises(KeyError, match="branch"):
        load_script("release_notes").render("$version on $branch", "1.2.3", "v1.2.3", "o/r")


@pytest.mark.parametrize("notes", [NOTES, NOTES.rstrip("\n"), NOTES + "\n\n"])
def test_release_notes_append_the_section_after_a_blank_line(notes: str) -> None:
    section = load_script("release_notes").with_section(notes, "### Install\n")
    assert section == f"{NOTES}\n{INSTALL_START}\n### Install\n{INSTALL_END}\n"


def test_release_notes_hold_only_the_section_when_empty() -> None:
    section = load_script("release_notes").with_section("", "x")
    assert section == f"{INSTALL_START}\nx\n{INSTALL_END}\n"


def test_release_notes_replace_an_earlier_section() -> None:
    script = load_script("release_notes")
    first = script.with_section(NOTES, "old commands")
    second = script.with_section(first + "\n", "new commands")  # gh adds a newline to the body
    assert second == f"{NOTES}\n{INSTALL_START}\nnew commands\n{INSTALL_END}\n"
    assert script.with_section(second, "new commands") == second
    assert second.count(INSTALL_START) == second.count(INSTALL_END) == 1


def test_release_notes_keep_text_after_the_section() -> None:
    edited = f"{NOTES}\n{INSTALL_START}\nold\n{INSTALL_END}\n\nThanks to everyone.\n"
    replaced = load_script("release_notes").with_section(edited, "new")
    assert replaced == f"{NOTES}\n{INSTALL_START}\nnew\n{INSTALL_END}\n\nThanks to everyone.\n"


@pytest.mark.parametrize(
    "notes",
    [
        f"{NOTES}{INSTALL_START}\nno end\n",
        f"{NOTES}{INSTALL_END}\n",
        f"{INSTALL_END}\nswapped\n{INSTALL_START}\n",
        f"{INSTALL_START}\none\n{INSTALL_END}\n{INSTALL_START}\ntwo\n{INSTALL_END}\n",
    ],
)
def test_release_notes_refuse_broken_markers(notes: str) -> None:
    with pytest.raises(ValueError, match="install:start"):
        load_script("release_notes").with_section(notes, "section")


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["install.md", "1.2.3", "v1.2.3", "owner/repo"],
        ["install.md", "", "v1.2.3", "owner/repo", "notes.md"],
    ],
)
def test_release_notes_explain_their_usage(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert load_script("release_notes").main(argv) == 2
    assert capsys.readouterr().err == (
        "usage: release_notes.py TEMPLATE VERSION TAG REPOSITORY NOTES_FILE\n"
    )


def test_release_notes_main_prints_the_new_notes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    script = load_script("release_notes")
    template = tmp_path / "install.md"
    template.write_text("### Install\n\nuv tool install jwtscope==$version\n", encoding="utf-8")
    notes = tmp_path / "notes.md"
    notes.write_text(NOTES, encoding="utf-8")
    argv = [str(template), "1.2.3", "v1.2.3", "owner/repo", str(notes)]
    assert script.main(argv) == 0
    out = capsys.readouterr().out
    section = "### Install\n\nuv tool install jwtscope==1.2.3"
    assert out == f"{NOTES}\n{INSTALL_START}\n{section}\n{INSTALL_END}\n"
    notes.write_text(out, encoding="utf-8")
    assert script.main(argv) == 0
    assert capsys.readouterr().out == out


def test_release_notes_template_gives_the_commands_for_the_version() -> None:
    template = (ROOT / ".github" / "release-notes" / "install.md").read_text(encoding="utf-8")
    section = load_script("release_notes").render(template, "9.8.7", "v9.8.7", "owner/repo")
    download = "https://github.com/owner/repo/releases/download/v9.8.7"
    for command in (
        'uv tool install "jwtscope[all]==9.8.7"\njwtd --version\n',
        "mkdir jwtscope-9.8.7 && cd jwtscope-9.8.7\n",
        f"wget {download}/jwtscope-9.8.7-py3-none-any.whl\n",
        f"wget {download}/SHA256SUMS\n",
        "sha256sum --check --ignore-missing SHA256SUMS &&\n",
        "shasum -a 256",
        'uv tool install "./jwtscope-9.8.7-py3-none-any.whl[all]"\njwtd --version\n',
        "gh attestation verify jwtscope-9.8.7-py3-none-any.whl --repo owner/repo\n",
        'uv tool install "jwtscope[all]@latest"',
        "uv tool upgrade jwtscope",
        "UV_DEFAULT_INDEX",
    ):
        assert command in section
    assert "$" not in section
    assert "1.0.0" not in section


def _entra_like(server: Server, rsa_keys: KeyFiles, issuer: str) -> None:
    key = {**idp.rsa_public_jwk(rsa_keys.private.public_key()), "kid": "k1", "use": "sig"}
    keys = Reply(200, json.dumps({"keys": [key]}).encode())
    document = {"issuer": issuer, "jwks_uri": server.base + "/common/discovery/v2.0/keys"}
    server.routes["/common/v2.0/.well-known/openid-configuration"] = Reply(
        200, json.dumps(document).encode()
    )
    server.routes["/common/discovery/v2.0/keys"] = keys
    server.routes["/common/discovery/keys"] = keys


def _fetcher(server: Server, tmp_path: Path) -> Fetcher:
    env = {"SSL_CERT_FILE": str(server.ca_file), "JWTSCOPE_CACHE_DIR": str(tmp_path / "cache")}
    return make_fetcher(load_config(env={}), env)


def test_live_check_passes_on_documents_shaped_like_entra(
    server: Server, rsa_keys: KeyFiles, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    live = load_script("live_check")
    _entra_like(server, rsa_keys, server.base + "/{tenantid}/v2.0")
    assert live.run(list(live.CHECKS), _fetcher(server, tmp_path), server.base) == 0
    out = capsys.readouterr().out
    assert f"ok: entra-v2: 1 key at {server.base}/common/discovery/v2.0/keys" in out
    assert f"ok: entra-v1: 1 key at {server.base}/common/discovery/keys" in out
    assert out.strip().endswith("live check: all checks passed")


def test_live_check_fails_when_the_common_issuer_changes(
    server: Server, rsa_keys: KeyFiles, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    live = load_script("live_check")
    _entra_like(server, rsa_keys, server.base + "/common/v2.0")
    assert live.run(["entra-v2"], _fetcher(server, tmp_path), server.base) == 1
    assert "FAILED: entra-v2: issuer is " in capsys.readouterr().err


def test_live_check_fails_on_keys_without_a_kid(
    server: Server, rsa_keys: KeyFiles, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    live = load_script("live_check")
    key = idp.rsa_public_jwk(rsa_keys.private.public_key())
    server.routes["/common/discovery/keys"] = Reply(200, json.dumps({"keys": [key]}).encode())
    assert live.run(["entra-v1"], _fetcher(server, tmp_path), server.base) == 1
    assert "has a key without a kid" in capsys.readouterr().err


def test_live_check_refuses_unknown_check_names(capsys: pytest.CaptureFixture[str]) -> None:
    assert load_script("live_check").main(["entra-v3"], env={}) == 2
    assert "unknown check: entra-v3" in capsys.readouterr().err
