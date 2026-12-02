from typing import Any

import pytest

from jwtscope.errors import ConfigError
from jwtscope.profiles import (
    check_profile,
    check_profiles,
    conditions_hold,
    fill,
    first_kind,
    issuers_for_tenant,
    load_profiles,
    load_summary_claims,
    load_token_kinds,
    match_profile,
    rule_holds,
    tenant_id,
)

from . import idp

NOW = 1_796_216_400


def matched(header: dict[str, Any], claims: dict[str, Any] | None) -> Any:
    return match_profile(load_profiles(), header, claims)


# ---- the packaged profiles ----


@pytest.mark.parametrize(
    ("header", "claims", "profile", "captures"),
    [
        (idp.entra_header(), idp.entra_v2_app(NOW), "entra-v2", {"tenant": idp.TENANT}),
        (idp.entra_header(), idp.entra_v1_delegated(NOW), "entra-v1", {"tenant": idp.TENANT}),
        (idp.graph_header(), idp.graph_claims(NOW), "microsoft-graph", {"tenant": idp.TENANT}),
        (
            idp.adfs_2012r2_header(),
            idp.adfs_2012r2(NOW),
            "adfs-2012r2",
            {"host": idp.ADFS_HOST},
        ),
        (idp.adfs_2016_header(), idp.adfs_2016(NOW), "adfs", {"host": idp.ADFS_HOST}),
        (
            {},
            {"iss": f"https://login.microsoftonline.us/{idp.TENANT}/v2.0"},
            "entra-national-v2",
            {"host": "login.microsoftonline.us", "tenant": idp.TENANT},
        ),
        ({}, {"iss": f"https://sts.chinacloudapi.cn/{idp.TENANT}/"}, "entra-china-v1", {}),
        (
            {},
            {"iss": f"https://contoso.ciamlogin.com/{idp.TENANT}/v2.0"},
            "entra-external-id",
            {"subdomain": "contoso"},
        ),
        (
            {},
            {"iss": f"https://contoso.b2clogin.com/{idp.TENANT}/v2.0/", "tfp": "B2C_1_signin"},
            "azure-ad-b2c",
            {"policy": "B2C_1_signin"},
        ),
        ({}, {"iss": "https://contoso.okta.com/oauth2/default"}, "okta", {"server": "default"}),
        ({}, {"iss": "https://contoso.eu.auth0.com/"}, "auth0", {"tenant": "contoso"}),
        (
            {},
            {"iss": "https://sso.example.com/realms/staff"},
            "keycloak",
            {"realm": "staff", "host": "sso.example.com"},
        ),
        ({}, {"iss": "https://accounts.google.com"}, "google", {}),
        (
            {},
            {"iss": "https://cognito-idp.eu-west-2.amazonaws.com/eu-west-2_AbCdEf"},
            "amazon-cognito",
            {"region": "eu-west-2", "pool": "eu-west-2_AbCdEf"},
        ),
        ({"typ": "AT+JWT"}, {"iss": "https://issuer.example"}, "oauth-jwt-access-token", {}),
    ],
)
def test_packaged_profiles_recognise_their_issuers(
    header: dict[str, Any], claims: dict[str, Any], profile: str, captures: dict[str, str]
) -> None:
    found = matched(header, claims)
    assert found is not None
    assert found["id"] == profile
    assert captures.items() <= found["captures"].items()


def test_unknown_issuer_matches_no_profile() -> None:
    assert matched({}, {"iss": "https://issuer.example"}) is None
    assert matched({}, None) is None


def test_graph_by_audience_or_nonce() -> None:
    claims = {**idp.entra_v1_delegated(NOW), "aud": "00000003-0000-0000-c000-000000000000"}
    assert matched(idp.entra_header(), claims)["id"] == "microsoft-graph"  # type: ignore[index]
    assert matched(idp.graph_header(), idp.entra_v1_delegated(NOW))["id"] == "microsoft-graph"  # type: ignore[index]


def test_entra_text_is_filled_from_the_token_but_trust_values_stay_placeholders() -> None:
    found = matched(idp.entra_header(), idp.entra_v2_app(NOW))
    assert found is not None
    assert found["issuer"] == f"Microsoft Entra ID v2.0, tenant {idp.TENANT}"
    assert found["token_kind"] == "access token, application permissions (no user)"
    assert found["verify_hint"] is not None
    assert "<your tenant id>" in found["verify_hint"]
    assert idp.TENANT not in found["verify_hint"]
    assert found["unpinned_issuer_warning"] is not None
    assert "--tenant" in found["unpinned_issuer_warning"]


def test_entra_token_kinds() -> None:
    delegated = matched(idp.entra_header(), idp.entra_v1_delegated(NOW))
    assert delegated["token_kind"] == "access token, delegated permissions (signed in user)"  # type: ignore[index]
    id_claims = {"iss": idp.V2_ISSUER, "aud": idp.CLIENT, "nonce": "n", "tid": idp.TENANT}
    assert matched({}, id_claims)["token_kind"] == "ID token"  # type: ignore[index]


def test_group_overage_note_appears_only_with_overage() -> None:
    plain = matched(idp.entra_header(), idp.entra_v1_delegated(NOW))
    overage = matched(idp.entra_header(), idp.with_group_overage(idp.entra_v1_delegated(NOW)))
    assert plain["notes"] == []  # type: ignore[index]
    assert "group overage" in overage["notes"][0]  # type: ignore[index]
    flagged = {**idp.entra_v1_delegated(NOW), "hasgroups": True}
    assert "group overage" in matched({}, flagged)["notes"][0]  # type: ignore[index]


def test_adfs_2012r2_audience_names_the_relying_party() -> None:
    found = matched(idp.adfs_2012r2_header(), idp.adfs_2012r2(NOW))
    assert found["audience"] == f"relying party {idp.RELYING_PARTY}"  # type: ignore[index]
    assert "ISO 8601" in found["notes"][0]  # type: ignore[index]
    assert found["token_kind"] == "access token"  # type: ignore[index]


def test_b2c_policy_note_needs_its_capture() -> None:
    issuer = f"https://contoso.b2clogin.com/{idp.TENANT}/v2.0/"
    assert matched({}, {"iss": issuer, "acr": "b2c_1_susi"})["notes"] == ["user flow b2c_1_susi"]  # type: ignore[index]
    assert matched({}, {"iss": issuer})["notes"] == []  # type: ignore[index]


def test_okta_note_without_server_is_left_out() -> None:
    assert matched({}, {"iss": "https://contoso.okta.com"})["notes"] == []  # type: ignore[index]


def test_user_profiles_are_tried_first() -> None:
    own = {
        "id": "ours",
        "name": "Our gateway",
        "match": [{"claim": "iss", "pattern": "https://sts\\.windows\\.net/.+"}],
        "issuer_text": "gateway",
    }
    found = match_profile(load_profiles([own]), {}, idp.entra_v1_delegated(NOW))
    assert found is not None
    assert found["id"] == "ours"
    assert found["issuer"] == "gateway"
    assert found["verify_hint"] is None


# ---- rules ----


@pytest.mark.parametrize(
    ("rule", "claims", "holds"),
    [
        ({"claim": "a", "present": True}, {"a": None}, True),
        ({"claim": "a", "present": False}, {"a": 1}, False),
        ({"claim": "a", "present": False}, {}, True),
        ({"claim": "a", "equals": "x"}, {"a": "X"}, False),
        ({"claim": "a", "equals": "x", "ignore_case": True}, {"a": "X"}, True),
        ({"claim": "a", "equals": True}, {"a": 1}, False),
        ({"claim": "a", "equals": 1}, {"a": True}, False),
        ({"claim": "a", "equals": 1}, {"a": 1}, True),
        ({"claim": "a", "one_of": ["x", "y"]}, {"a": ["z", "y"]}, True),
        ({"claim": "a", "one_of": ["x", "y"]}, {"a": "z"}, False),
        ({"claim": "a", "contains": "read"}, {"a": "read write"}, True),
        ({"claim": "a", "contains": "rea"}, {"a": "read write"}, False),
        ({"claim": "a", "contains": "Admin"}, {"a": ["Admin", "User"]}, True),
        ({"claim": "a", "contains": "Admin"}, {"a": 5}, False),
        ({"claim": "a", "pattern": "a+"}, {"a": "aaa"}, True),
        ({"claim": "a", "pattern": "a+"}, {"a": "aab"}, False),
        ({"claim": "a", "pattern": "a+"}, {"a": 5}, False),
        ({"claim": "a", "pattern": "a+"}, {}, False),
        ({"claim": "a", "equals": "x"}, {}, False),
    ],
)
def test_rule_holds(rule: dict[str, Any], claims: dict[str, Any], holds: bool) -> None:
    assert (rule_holds(rule, {}, claims) is not None) is holds


def test_rules_read_the_header_and_capture_named_groups() -> None:
    rule = {"header": "kid", "pattern": "(?P<ring>[a-z]+)-(?P<n>\\d+)"}
    assert rule_holds(rule, {"kid": "blue-7"}, None) == {"ring": "blue", "n": "7"}
    assert rule_holds({"claim": "a", "present": True}, {}, None) is None


def test_conditions_need_every_match_and_one_alternative() -> None:
    entry = {
        "match": [{"claim": "a", "present": True}],
        "any_of": [{"claim": "b", "equals": 1}, {"claim": "c", "equals": 2}],
    }
    assert conditions_hold(entry, {}, {"a": 0, "c": 2}) == {}
    assert conditions_hold(entry, {}, {"a": 0}) is None
    assert conditions_hold(entry, {}, {"c": 2}) is None


def test_fill_leaves_out_text_with_a_missing_placeholder() -> None:
    assert fill("tenant {tenant}", {"tenant": "t"}) == "tenant t"
    assert fill("tenant {tenant}", {}) is None
    assert fill("<your tenant id>", {}) == "<your tenant id>"


def test_first_kind_and_generic_kinds() -> None:
    kinds = load_token_kinds()
    assert first_kind(kinds, {"typ": "at+jwt"}, {}) == "access token"
    assert first_kind(kinds, {}, {"token_use": "id"}) == "ID token"
    assert first_kind(kinds, {}, {"scope": "a"}) == "access token"
    assert first_kind(kinds, {}, {"sub": "a"}) is None


def test_summary_claims_name_every_row() -> None:
    wanted = load_summary_claims()
    assert {"user", "user_detail", "user_method", "client", "client_method", "granted"} <= set(
        wanted
    )


# ---- tenants ----


def test_tenant_id_is_a_guid_in_lower_case() -> None:
    assert tenant_id(f"  {idp.TENANT.upper()} ") == idp.TENANT
    with pytest.raises(ValueError, match="not a domain name"):
        tenant_id("contoso.onmicrosoft.com")


def test_issuers_for_tenant_cover_v1_v2_and_national_clouds() -> None:
    issuers = issuers_for_tenant(load_profiles(), idp.TENANT)
    assert idp.V1_ISSUER in issuers
    assert idp.V2_ISSUER in issuers
    assert f"https://login.microsoftonline.us/{idp.TENANT}/v2.0" in issuers
    assert f"https://sts.chinacloudapi.cn/{idp.TENANT}/" in issuers
    assert len(issuers) == len(set(issuers))


# ---- validation ----

GOOD: dict[str, Any] = {"id": "x", "name": "X", "match": [{"claim": "iss", "equals": "i"}]}


@pytest.mark.parametrize(
    ("profile", "message"),
    [
        ("text", "must be a mapping"),
        ({**GOOD, "colour": 1}, "unknown keys: colour"),
        ({"name": "X", "match": GOOD["match"]}, "needs id"),
        ({**GOOD, "id": " "}, "id must be text"),
        ({"id": "x", "name": "X"}, "needs match or any_of"),
        ({**GOOD, "match": "iss"}, "must be a list of rules"),
        ({**GOOD, "match": ["iss"]}, "must be a mapping such as"),
        ({**GOOD, "match": [{"claim": "a", "equals": 1, "x": 1}]}, "unknown keys: x"),
        ({**GOOD, "match": [{"claim": "a", "header": "b", "present": True}]}, "exactly one claim"),
        ({**GOOD, "match": [{"claim": "", "present": True}]}, "exactly one claim"),
        ({**GOOD, "match": [{"claim": "a"}]}, "exactly one test"),
        ({**GOOD, "match": [{"claim": "a", "present": "yes"}]}, "present must be true or false"),
        ({**GOOD, "match": [{"claim": "a", "equals": [1]}]}, "equals must be text"),
        ({**GOOD, "match": [{"claim": "a", "one_of": []}]}, "one_of must be a non-empty list"),
        ({**GOOD, "match": [{"claim": "a", "contains": 1}]}, "contains must be text"),
        ({**GOOD, "match": [{"claim": "a", "pattern": "("}]}, "not a valid regular expression"),
        (
            {**GOOD, "match": [{"claim": "a", "equals": 1, "ignore_case": "y"}]},
            "ignore_case must be true or false",
        ),
        ({**GOOD, "capture": "x"}, "capture must be a list of rules"),
        ({**GOOD, "issuer_text": 5}, "issuer_text must be text"),
        ({**GOOD, "audience": {"pattern": ".+"}}, "exactly pattern and text"),
        ({**GOOD, "audience": {"pattern": "(", "text": "t"}}, "not a valid regular expression"),
        ({**GOOD, "token_kinds": {"text": "t"}}, "token_kinds must be a list"),
        ({**GOOD, "token_kinds": [{"text": "t"}]}, "needs match or any_of"),
        ({**GOOD, "token_kinds": [{"match": []}]}, "must have text"),
        ({**GOOD, "token_kinds": [{"text": "t", "when": 1}]}, "unknown keys: when"),
        ({**GOOD, "notes": [""]}, "must be text"),
        ({**GOOD, "notes": [{"text": " "}]}, "text must be text"),
        ({**GOOD, "tenant_issuers": ["https://x/"]}, "containing {tenant}"),
    ],
)
def test_bad_profiles_are_refused_by_name(profile: Any, message: str) -> None:
    with pytest.raises(ConfigError, match="profiles"):
        check_profiles([profile])
    with pytest.raises(ConfigError, match=message.replace("(", "\\(").replace("{", "\\{")):
        check_profile(profile, "profiles[0]")


def test_profile_lists_are_checked() -> None:
    check_profiles([GOOD, {**GOOD, "id": "y", "notes": ["plain", {"text": "when", "match": []}]}])
    with pytest.raises(ConfigError, match="must be a list of profiles"):
        check_profiles(GOOD)
    with pytest.raises(ConfigError, match="repeats 'x'"):
        check_profiles([GOOD, GOOD])


def test_issuers_for_tenant_skip_duplicates_and_templates_it_cannot_fill() -> None:
    profiles: Any = [
        {"tenant_issuers": ["https://x.example/{tenant}/", "https://y.example/{region}/"]},
        {"tenant_issuers": ["https://x.example/{tenant}/"]},
        {},
    ]
    assert issuers_for_tenant(profiles, "t") == ["https://x.example/t/"]
