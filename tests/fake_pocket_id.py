"""An invented Pocket ID: discovery, keys and token endpoint, all mocked. No network."""

from __future__ import annotations

import base64
import json
import time
from urllib.parse import parse_qs, urlparse

import httpx
from joserfc import jwt
from joserfc.jwk import RSAKey

ISSUER = "https://id.example.test"
CLIENT_ID = "client-demo"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FakePocketId:
    def __init__(self, router) -> None:
        self.key = RSAKey.generate_key(2048, parameters={"kid": "good", "use": "sig"})
        self.evil_key = RSAKey.generate_key(2048, parameters={"kid": "good", "use": "sig"})
        self.nonce: str | None = None
        self.claims: dict = {}          # overrides for the next id_token
        self.sign_with = self.key
        self.unsigned = False
        router.get(f"{ISSUER}/.well-known/openid-configuration").mock(
            return_value=httpx.Response(200, json={
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/api/oidc/token",
                "end_session_endpoint": f"{ISSUER}/api/oidc/end-session",
                "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
                "id_token_signing_alg_values_supported": ["RS256"],
            }))
        router.get(f"{ISSUER}/.well-known/jwks.json").mock(
            return_value=httpx.Response(200, json={"keys": [self.key.as_dict(private=False)]}))
        router.post(f"{ISSUER}/api/oidc/token").mock(side_effect=self._token)

    def id_token(self) -> str:
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "sub-anna", "iat": now,
                  "exp": now + 300, "nonce": self.nonce, "name": "Anna",
                  "preferred_username": "anna", "groups": ["app-demo-user"]}
        claims.update(self.claims)
        if self.unsigned:
            head = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
            return f"{head}.{_b64(json.dumps(claims).encode())}."
        return jwt.encode({"alg": "RS256", "kid": "good"}, claims, self.sign_with)

    def _token(self, request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"access_token": "at", "token_type": "Bearer",
                                         "expires_in": 300, "id_token": self.id_token()})

    def start(self, client) -> str:
        """Open /auth/login; remember nonce; return state."""
        r = client.get("/auth/login", follow_redirects=False)
        assert r.status_code in (302, 303, 307), r.text
        query = parse_qs(urlparse(r.headers["location"]).query)
        self.nonce = query["nonce"][0]
        return query["state"][0]

    def finish(self, client, state: str):
        return client.get("/auth/callback", params={"code": "c", "state": state},
                          follow_redirects=False)
