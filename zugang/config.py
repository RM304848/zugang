"""Reads the settings from the environment. Nothing else reads the environment."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

ALL_ROLES = ("user", "superuser", "admin")
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


class StartupError(Exception):
    """The app must not start like this. The text is for the person starting it."""


@dataclass(frozen=True)
class Config:
    app: str
    roles: tuple[str, ...]
    pocket_id: bool
    only_this_computer: bool
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""
    public_url: str = ""
    base_path: str = ""     # where the app sits behind the public host, e.g. "/bindung"

    @property
    def secure_cookies(self) -> bool:
        return self.public_url.startswith("https://")

    def group(self, role: str) -> str:
        return f"app-{self.app}-{role}"


_BASIS = re.compile(r"/[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9-]*)*")


def base_path(value: str) -> str:
    """`<APP>_BASE_PATH`: "" (at the root) or a path like "/bindung" (no trailing slash)."""
    value = value.strip().rstrip("/")
    if value and not _BASIS.fullmatch(value):
        raise StartupError(f"BASE_PATH muss wie „/bindung“ aussehen, nicht {value!r}.")
    return value


def read(app: str, roles: tuple[str, ...], env: Mapping[str, str]) -> Config:
    if not app or not app.replace("-", "").isalnum() or app != app.lower():
        raise StartupError(f"Ungültiger App-Name: {app!r}")
    if not roles or any(r not in ALL_ROLES for r in roles):
        raise StartupError(f"Rollen müssen aus {ALL_ROLES} stammen, nicht {roles!r}.")
    prefix = app.upper().replace("-", "_") + "_"
    login = env.get(prefix + "LOGIN", "").strip()
    if login not in ("", "pocket-id"):
        raise StartupError(
            f"{prefix}LOGIN darf nur „pocket-id“ sein. Kein Login und lokaler Login "
            "werden auf dem Startbildschirm gewählt, nicht per Einstellung.")
    only = env.get(prefix + "ONLY_THIS_COMPUTER", "").strip() == "1"
    basis = base_path(env.get(prefix + "BASE_PATH", ""))
    public = env.get(prefix + "PUBLIC_URL", "").strip().rstrip("/")
    if public and not public.startswith("https://"):
        raise StartupError(f"{prefix}PUBLIC_URL muss mit https:// beginnen.")
    if login == "":
        return Config(app, tuple(roles), False, only, public_url=public, base_path=basis)
    values = {k: env.get(prefix + k, "").strip()
              for k in ("OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "PUBLIC_URL")}
    for key, value in values.items():
        if not value:
            raise StartupError(f"{prefix}{key} fehlt (nötig für Pocket ID).")
    for key in ("OIDC_ISSUER", "PUBLIC_URL"):
        if not values[key].startswith("https://"):
            raise StartupError(f"{prefix}{key} muss mit https:// beginnen.")
    return Config(app, tuple(roles), True, only, values["OIDC_ISSUER"].rstrip("/"),
                  values["OIDC_CLIENT_ID"], values["OIDC_CLIENT_SECRET"],
                  values["PUBLIC_URL"].rstrip("/"), base_path=basis)
