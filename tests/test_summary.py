from pathlib import Path
from typing import Any

import pytest

from jwtscope.config import Knowledge, load_config, load_knowledge
from jwtscope.profiles import match_profile
from jwtscope.summary import (
    SOURCE_CONFIGURATION,
    SOURCE_PACKAGED,
    build_summary,
    describe_claims,
    describe_value,
)

from . import idp

NOW = 1_796_216_400


@pytest.fixture
def knowledge() -> Knowledge:
    return load_knowledge(load_config(env={}))


def rows(
    header: dict[str, Any], claims: dict[str, Any] | None, knowledge: Knowledge
) -> dict[str, str]:
    match = match_profile(knowledge["profiles"], header, claims)
    summary = build_summary(header, claims, match, knowledge, lifetime="1 h")
    return {row["label"]: row["text"] for row in summary}


def test_entra_application_token_summary(knowledge: Knowledge) -> None:
    summary = rows(idp.entra_header(), idp.entra_v2_app(NOW), knowledge)
    assert summary["Issuer"] == f"Microsoft Entra ID v2.0, tenant {idp.TENANT}"
    assert summary["Token"] == "access token, application permissions (no user) for api://orders"
    assert summary["Client"] == f"{idp.CLIENT}, client authentication: certificate"
    assert summary["Granted"] == "roles Orders.Read.All, Orders.Write"
    assert summary["Lifetime"] == "1 h"
    assert "User" not in summary
    assert "<your tenant id>" in summary["Verify with"]


def test_entra_delegated_token_summary(knowledge: Knowledge) -> None:
    summary = rows(idp.entra_header(), idp.entra_v1_delegated(NOW), knowledge)
    assert summary["User"] == (
        "alice@contoso.com (Alice Smith), signed in with password, multiple factor authentication"
    )
    assert summary["Client"] == f"{idp.CLIENT}, client authentication: client secret"
    assert summary["Granted"] == "scopes Orders.Read, Orders.Write"


def test_adfs_summaries(knowledge: Knowledge) -> None:
    old = rows(idp.adfs_2012r2_header(), idp.adfs_2012r2(NOW), knowledge)
    assert old["Issuer"] == "AD FS at adfs.contoso.com (2012 R2 style: x5t header, no kid)"
    assert old["Token"] == f"access token for relying party {idp.RELYING_PARTY}"
    assert old["User"] == (
        "alice@contoso.com (CONTOSO\\alice), signed in with password over a protected connection"
    )
    assert "Granted" not in old
    new = rows(idp.adfs_2016_header(), idp.adfs_2016(NOW), knowledge)
    assert new["Issuer"] == "AD FS at adfs.contoso.com (2016 or later)"
    assert new["User"] == "alice@contoso.com (CONTOSO\\alice), signed in with password"
    assert new["Granted"] == "scopes openid, user_impersonation"


def test_unknown_issuer_gets_a_plain_summary(knowledge: Knowledge) -> None:
    claims = {"iss": "https://issuer.example", "aud": ["a", "b"], "sub": "s", "client_id": "c"}
    summary = rows({}, claims, knowledge)
    assert summary == {
        "Issuer": "https://issuer.example",
        "Token": "token for a, b",
        "Client": "c",
        "Lifetime": "1 h",
    }


def test_no_claims_no_summary(knowledge: Knowledge) -> None:
    assert build_summary({}, None, None, knowledge, lifetime=None) == []


def test_summary_tolerates_odd_types(knowledge: Knowledge) -> None:
    claims = {"iss": 5, "aud": {"x": 1}, "upn": ["a", {"b": 1}], "roles": "Admin", "scp": 7}
    summary = rows({}, claims, knowledge)
    assert summary["Token"] == "access token"
    assert summary["Granted"] == "roles Admin"
    assert "Issuer" not in summary
    assert "User" not in summary


def test_describe_value(knowledge: Knowledge) -> None:
    assert describe_value("azpacr", "2", knowledge) == "certificate"
    assert describe_value("azpacr", 2, knowledge) == "certificate"
    assert describe_value("amr", ["pwd", "mfa", "pwd", "zzz", {"a": 1}], knowledge) == (
        "password, multiple factor authentication"
    )
    assert describe_value("amr", ["zzz"], knowledge) is None
    assert describe_value("acct", {"a": 1}, knowledge) is None
    assert describe_value("unknown", "x", knowledge) is None


def test_claim_info_labels_known_configured_and_custom_claims(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(
        "claims:\n  dept: Department\n  sub: Pairwise subject\n"
        "claim_values:\n  dept:\n    '4711': Finance\n  hasgroups:\n    true: too many groups\n",
        encoding="utf-8",
    )
    knowledge = load_knowledge(load_config(path, env={}))
    info = describe_claims(
        {"iss": "i", "sub": "s", "dept": 4711, "costCentre": "x", "hasgroups": True}, knowledge
    )
    assert info["iss"] == {
        "label": "Issuer",
        "known": True,
        "value_note": None,
        "source": SOURCE_PACKAGED,
    }
    assert info["sub"]["label"] == "Pairwise subject"
    assert info["sub"]["source"] == SOURCE_CONFIGURATION
    assert info["dept"] == {
        "label": "Department",
        "known": True,
        "value_note": "Finance",
        "source": SOURCE_CONFIGURATION,
    }
    assert info["costCentre"] == {"label": None, "known": False, "value_note": None, "source": None}
    assert info["hasgroups"]["value_note"] == "too many groups"


@pytest.mark.parametrize(
    ("claims", "user"),
    [
        ({"upn": "ann@contoso.com"}, "ann@contoso.com"),
        ({"upn": "ann@contoso.com", "unique_name": "ann@contoso.com"}, "ann@contoso.com"),
        (
            {"upn": "ann@contoso.com", "unique_name": "ann@contoso.com", "name": "Ann"},
            "ann@contoso.com (Ann)",
        ),
        ({"upn": 42}, "42"),
        ({"email": ["ann@contoso.com", "a@b.example"]}, "ann@contoso.com, a@b.example"),
    ],
)
def test_user_row(knowledge: Knowledge, claims: dict[str, Any], user: str) -> None:
    assert rows({}, claims, knowledge)["User"] == user
