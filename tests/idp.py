"""Synthetic tokens shaped like those of Microsoft Entra ID and AD FS.

The claim sets follow the published token references; every identifier is made up.
:func:`rs256` signs with a key made for the test, so profiles and verification can be
tested end to end without a network. :func:`graph_token` signs the way Microsoft Graph
does, over a hash of the header's nonce, so it fails verification exactly as real Graph
tokens do outside Graph.
"""

import base64
import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Final

TENANT: Final = "8d3f0c9e-5b1a-4c7d-9e2f-0a1b2c3d4e5f"
OTHER_TENANT: Final = "0b6f2d4a-1c3e-4f5a-8b7c-9d0e1f2a3b4c"
CLIENT: Final = "3f9a1c2e-7b4d-4e8f-a1b2-c3d4e5f60718"
OBJECT: Final = "6c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5"
API: Final = "api://orders"
GRAPH: Final = "https://graph.microsoft.com"
ADFS_HOST: Final = "adfs.contoso.com"
RELYING_PARTY: Final = "https://api.contoso.com/orders"
USER_ADMINISTRATOR: Final = "fe930be7-5e62-47db-91af-98c3a49a38b1"
WINDOWS_ACCOUNT: Final = (
    "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname"
)
V1_ISSUER: Final = f"https://sts.windows.net/{TENANT}/"
V2_ISSUER: Final = f"https://login.microsoftonline.com/{TENANT}/v2.0"
ADFS_TRUST: Final = f"http://{ADFS_HOST}/adfs/services/trust"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _part(document: dict[str, Any]) -> str:
    return b64(json.dumps(document).encode("utf-8"))


def compact(header: dict[str, Any], claims: dict[str, Any]) -> str:
    """An unsigned token for decoding: the signature segment is a placeholder."""
    return f"{_part(header)}.{_part(claims)}.c2lnbmF0dXJl"


def rs256(header: dict[str, Any], claims: dict[str, Any], key: Any) -> str:
    """Sign with RS256 over exactly the header given."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    signing_input = f"{_part({'alg': 'RS256', **header})}.{_part(claims)}"
    signature = key.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{b64(signature)}"


def graph_token(header: dict[str, Any], claims: dict[str, Any], key: Any) -> str:
    """Sign over a header whose nonce is replaced by its SHA-256 hash, then put the nonce
    back: only Microsoft Graph, which hashes it again, can validate the result."""
    hashed = {**header, "nonce": hashlib.sha256(header["nonce"].encode()).hexdigest()}
    _, body, signature = rs256(hashed, claims, key).split(".")
    return f"{_part({'alg': 'RS256', **header})}.{body}.{signature}"


def _times(now: int) -> dict[str, int]:
    return {"iat": now - 60, "nbf": now - 60, "exp": now + 3540}


def entra_header(kid: str = "entra-key-1") -> dict[str, Any]:
    return {"typ": "JWT", "alg": "RS256", "kid": kid, "x5t": kid}


def entra_v2_app(now: int) -> dict[str, Any]:
    """An application token (client credentials) from the v2.0 endpoint, with a custom claim."""
    return {
        "aud": API,
        "iss": V2_ISSUER,
        **_times(now),
        "aio": "E2RgYPhpZ3l1cmVkU2Vzc2lvbkRhdGE=",
        "azp": CLIENT,
        "azpacr": "2",
        "idtyp": "app",
        "oid": OBJECT,
        "rh": "0.ARoAQ29udG9zbw.",
        "roles": ["Orders.Read.All", "Orders.Write"],
        "sub": OBJECT,
        "tid": TENANT,
        "uti": "c3VwZXJ1bmlxdWU",
        "ver": "2.0",
        "costCentre": "4711",
    }


def entra_v1_delegated(now: int) -> dict[str, Any]:
    """A delegated token (a signed in user) from the v1.0 endpoint."""
    return {
        "aud": API,
        "iss": V1_ISSUER,
        **_times(now),
        "acr": "1",
        "aio": "AUQAu/8ZAAAA",
        "amr": ["pwd", "mfa"],
        "appid": CLIENT,
        "appidacr": "1",
        "family_name": "Smith",
        "given_name": "Alice",
        "ipaddr": "203.0.113.7",
        "name": "Alice Smith",
        "oid": OBJECT,
        "rh": "0.ARoAQ29udG9zbw.",
        "scp": "Orders.Read Orders.Write",
        "sub": "l3_roISQU222bULS9yi2k0XpqpOiMz5H3ZACo1GeXA",
        "tid": TENANT,
        "unique_name": "alice@contoso.com",
        "upn": "alice@contoso.com",
        "uti": "fqiBqXLPj0eQa82S-IYFAA",
        "ver": "1.0",
        "wids": [USER_ADMINISTRATOR],
    }


def with_group_overage(claims: dict[str, Any]) -> dict[str, Any]:
    """The same token for a user in too many groups: a link to Graph replaces the groups."""
    endpoint = f"https://graph.microsoft.com/v1.0/users/{OBJECT}/getMemberObjects"
    return {
        **claims,
        "_claim_names": {"groups": "src1"},
        "_claim_sources": {"src1": {"endpoint": endpoint}},
    }


def graph_claims(now: int) -> dict[str, Any]:
    """A delegated token for Microsoft Graph."""
    return {**entra_v1_delegated(now), "aud": GRAPH, "scp": "User.Read Mail.Read"}


def graph_header(kid: str = "entra-key-1") -> dict[str, Any]:
    return {**entra_header(kid), "nonce": "HbJ3oP6qOmfGsDbx0qTzbiJXfWExxLDThbG7fYB05nA"}


def adfs_2012r2_header(x5t: str = "adfs-thumbprint") -> dict[str, Any]:
    return {"typ": "JWT", "alg": "RS256", "x5t": x5t}


def adfs_2012r2(now: int) -> dict[str, Any]:
    """An AD FS on Windows Server 2012 R2 access token: x5t and no kid, an ISO 8601
    auth_time, claim type URIs and an audience naming the relying party."""
    signed_in = datetime.fromtimestamp(now - 3660, UTC).isoformat(timespec="milliseconds")
    return {
        "aud": f"microsoft:identityserver:{RELYING_PARTY}",
        "iss": ADFS_TRUST,
        "iat": now - 60,
        "exp": now + 3540,
        "upn": "alice@contoso.com",
        WINDOWS_ACCOUNT: "CONTOSO\\alice",
        "group": ["Domain Users", "Order Admins"],
        "auth_time": signed_in.replace("+00:00", "Z"),
        "authmethod": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
        "ver": "1.0",
        "appid": CLIENT,
    }


def adfs_2016_header(x5t: str = "adfs-thumbprint") -> dict[str, Any]:
    return {"typ": "JWT", "alg": "RS256", "x5t": x5t, "kid": x5t}


def adfs_2016(now: int) -> dict[str, Any]:
    """An AD FS 2016 or later access token for a web API."""
    return {
        "aud": RELYING_PARTY,
        "iss": ADFS_TRUST,
        **_times(now),
        "apptype": "Confidential",
        "appid": CLIENT,
        "authmethod": "http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password",
        "auth_time": now - 120,
        "ver": "1.0",
        "scp": "openid user_impersonation",
        "upn": "alice@contoso.com",
        "unique_name": "CONTOSO\\alice",
    }


def rsa_public_jwk(public_key: Any) -> dict[str, Any]:
    """The public JWK of an RSA key, built from its numbers."""
    numbers = public_key.public_numbers()

    def b64int(value: int) -> str:
        return b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))

    return {"kty": "RSA", "n": b64int(numbers.n), "e": b64int(numbers.e)}


def entra_jwks(public_jwk: dict[str, Any], kid: str = "entra-key-1") -> dict[str, Any]:
    """A key set shaped like Entra ID's: extra members the keys loader must ignore."""
    key = {
        **public_jwk,
        "kid": kid,
        "x5t": kid,
        "use": "sig",
        "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
        "cloud_instance_name": "microsoftonline.com",
    }
    return {"keys": [key]}
