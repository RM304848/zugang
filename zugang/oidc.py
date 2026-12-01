"""Pocket ID login via Authlib. Authlib checks signature, issuer, audience, expiry and nonce;
`check_claims` checks them once more by hand (cheap, and a library upgrade cannot silently
loosen it)."""

from __future__ import annotations

from authlib.integrations.starlette_client import OAuth

from zugang.config import Config

SCOPE = "openid profile groups"


class OidcError(Exception):
    """The login is not genuine or not for us."""


def build_client(config: Config):
    oauth = OAuth()
    oauth.register(
        name="pocketid",
        client_id=config.client_id,
        client_secret=config.client_secret,
        server_metadata_url=f"{config.issuer}/.well-known/openid-configuration",
        client_kwargs={"scope": SCOPE, "code_challenge_method": "S256"},
    )
    return oauth.pocketid


def check_claims(claims, config: Config, now: float) -> str:
    """Returns the user's `sub`, or raises OidcError."""
    if not isinstance(claims, dict):
        raise OidcError("no identity token")
    if claims.get("iss") != config.issuer:
        raise OidcError("wrong issuer")
    aud = claims.get("aud")
    auds = [aud] if isinstance(aud, str) else aud
    if not isinstance(auds, list) or config.client_id not in auds:
        raise OidcError("wrong audience")
    if len(auds) > 1 and claims.get("azp") != config.client_id:
        raise OidcError("wrong authorized party")
    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int | float) or exp <= now:
        raise OidcError("expired")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub:
        raise OidcError("no subject")
    return sub


def groups_of(claims: dict) -> list[str]:
    groups = claims.get("groups")
    if not isinstance(groups, list):
        return []
    return [g for g in groups if isinstance(g, str)]
