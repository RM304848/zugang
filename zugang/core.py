"""The public interface: `Zugang(...)` and `Identity`."""

from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlencode

from fastapi import APIRouter, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, PackageLoader, select_autoescape
from starlette.middleware.sessions import SessionMiddleware

from zugang import config as cfg_mod
from zugang import oidc, passwords
from zugang.config import LOOPBACK, StartupError
from zugang.store import Store, User

log = logging.getLogger("zugang")

__all__ = ["Identity", "ModeError", "StartupError", "User", "Zugang"]


class ModeError(Exception):
    """A change of login mode that is not allowed. The text is for the person."""


@dataclass(frozen=True)
class Identity:
    """The same in every mode. This is all an app's permission function gets."""

    user_id: str                 # zugang's own UUID; the owner ID to store in records
    name: str
    external_id: str | None      # Pocket ID `sub` (None in the standalone modes)
    groups: frozenset[str]       # e.g. app-demo-user, household
    roles: frozenset[str]        # e.g. user, admin: only from this app's app-<app>-* groups


def safe_next(value: str | None) -> str:
    """Only a path on this site; anything else becomes `/`."""
    if (value and value.startswith("/") and not value.startswith("//")
            and "\\" not in value and "\n" not in value and "\r" not in value):
        return value
    return "/"


class Zugang:
    LOCAL_SESSION_SECONDS = 30 * 24 * 3600
    OIDC_SESSION_SECONDS = 24 * 3600

    def __init__(self, app: str, roles: tuple[str, ...], store: Path | str, *,
                 env: Mapping[str, str] | None = None, templates: Path | str | None = None,
                 clock: Callable[[], float] = time.time,
                 legacy_verify: Callable[[str, str], bool] | None = None) -> None:
        # `legacy_verify(stored_hash, password)`: for an app that brings hashes of its own
        # old login. A correct answer logs the person in and the hash becomes argon2.
        self._legacy_verify = legacy_verify
        self.config = cfg_mod.read(app, tuple(roles), os.environ if env is None else env)
        self.store = Store(store)
        self.clock = clock
        self._throttle = passwords.Throttle(clock)
        loaders = [PackageLoader("zugang", "templates")]
        if templates:
            loaders.insert(0, FileSystemLoader(str(templates)))
        self._jinja = Environment(loader=ChoiceLoader(loaders),
                                  autoescape=select_autoescape(["html"]))
        self._client = oidc.build_client(self.config) if self.config.pocket_id else None
        self.users = Users(self)
        self.cookie = f"{app}_zugang"
        # Behind the public host the app sits under this path (`<APP>_BASE_PATH`). The app
        # itself sees paths without it (the proxy strips it), so only what goes out gets it.
        self.base = self.config.base_path
        self._jinja.globals["B"] = self.base

    def zu(self, path: str) -> str:
        """`path` as the browser needs it: with the app's base path in front."""
        return self.base + path

    def add_template_globals(self, **names) -> None:
        """For the app's own page templates (`templates=`): names they use, e.g. `statisch`."""
        self._jinja.globals.update(names)

    # ------------------------------------------------------------------ mode
    @property
    def mode(self) -> str | None:
        """"pocket-id" (from the environment), "none" / "local" (chosen), or None (not yet)."""
        if self.config.pocket_id:
            return "pocket-id"
        return self.store.get_setting("mode")

    @property
    def public(self) -> bool:
        """Reachable from the internet (PUBLIC_URL set). The bind address does not show that
        (Tailscale Funnel proxies from localhost), so this decides, not the address."""
        return bool(self.config.public_url)

    def check_startup(self, host: str) -> None:
        """Call before the server starts, with the address it will listen on."""
        mode = self.mode
        if self.public and mode == "none":
            raise StartupError(
                f"„Kein Login“ geht nicht mit einer öffentlichen Adresse ({self._prefix}PUBLIC_URL "
                "ist gesetzt). Den Modus lokal wählen: vorher ohne PUBLIC_URL auf "
                "127.0.0.1 starten.")
        local = host in LOOPBACK
        if mode in ("none", None) and not local and not self.config.only_this_computer:
            what = ("Der Login-Modus ist noch nicht gewählt: der Startbildschirm darf nicht "
                    "im Netz erreichbar sein, sonst wählt der Erste, der ihn öffnet."
                    if mode is None else
                    "„Kein Login“ geht nur auf diesem Computer.")
            raise StartupError(
                f"{what} Der Server hört auf {host}. Entweder auf 127.0.0.1 starten oder, "
                f"im Container (Port nur auf 127.0.0.1 veröffentlicht), "
                f"{self._prefix}ONLY_THIS_COMPUTER=1 setzen.")

    @property
    def _prefix(self) -> str:
        return self.config.app.upper().replace("-", "_") + "_"

    def set_mode(self, mode: str, *, name: str | None = None, password: str | None = None,
                 _initial: bool = False) -> None:
        """Switch between the two standalone modes, keeping the user (login-mode rule 2)."""
        if self.config.pocket_id:
            raise ModeError("Der Modus kommt aus der Konfiguration (Pocket ID).")
        if mode not in ("none", "local"):
            raise ModeError("Wählbar sind nur „none“ und „local“.")
        if mode == "none" and self.public:
            raise ModeError("„Kein Login“ geht nicht mit einer öffentlichen Adresse.")
        if password is not None and len(password) < passwords.MIN_LENGTH:
            raise ModeError(f"Das Passwort braucht mindestens {passwords.MIN_LENGTH} Zeichen.")
        users = self.store.list_users()
        all_roles = self.config.roles
        if mode == "none":
            if len(users) > 1:
                raise ModeError("„Kein Login“ geht nur, solange es einen einzigen Nutzer gibt.")
        else:
            missing = [u for u in users if not u.has_password]
            if not users and not (name and name.strip() and password):
                raise ModeError("Für den lokalen Login brauchen wir Name und Passwort.")
            if users and len(users) == 1 and password is None and missing:
                raise ModeError("Der Nutzer braucht ein Passwort.")
            if len(users) > 1 and missing:
                raise ModeError("Alle Nutzer brauchen ein Passwort.")
        if _initial and not self.store.set_setting_once("mode", mode):
            raise ModeError("Der Modus ist schon gewählt.")
        if mode == "none":
            if users:
                self.store.set_roles(users[0].id, all_roles)
            else:
                self.store.add_user(name.strip() if name and name.strip() else "Lokal",
                                    None, all_roles)
        elif not users:
            self.store.add_user(name.strip(), passwords.hash_password(password), all_roles)
        elif password is not None:
            self.store.set_password_hash(users[0].id, passwords.hash_password(password))
        self.store.set_setting("mode", mode)

    # -------------------------------------------------------------- identity
    def _identity(self, user: User, groups: frozenset[str] | None = None) -> Identity:
        if groups is None:
            roles = user.roles & set(self.config.roles)
            groups = frozenset(self.config.group(r) for r in roles)
        else:
            roles = frozenset(r for r in self.config.roles if self.config.group(r) in groups)
        return Identity(user.id, user.name, user.external_id, groups, frozenset(roles))

    def _current(self, request: Request) -> Identity | None:
        mode = self.mode
        if mode is None:
            return None
        if mode == "none":
            users = self.store.list_users()
            if len(users) != 1:
                return None
            return self._identity(users[0])
        token = request.cookies.get(self.cookie)
        found = self.store.get_session(token, self.clock()) if token else None
        if found is None:
            return None
        user, groups = found
        if mode == "local":
            return self._identity(user) if groups is None else None
        if groups is None:
            return None
        identity = self._identity(user, frozenset(groups))
        return identity if identity.roles else None

    def require(self, request: Request) -> Identity:
        """FastAPI dependency: the logged-in Identity, or a redirect to the login."""
        identity = self._current(request)
        if identity is not None:
            return identity
        mode = self.mode
        login = {None: "/einrichten", "local": "/anmeldung", "pocket-id": "/auth/login"}.get(mode)
        if login is None:
            raise HTTPException(500, "Login-Zustand unklar.")
        target = self.zu(login)
        if mode in ("local", "pocket-id") and request.method == "GET":
            target += f"?next={quote(safe_next(request.url.path))}"
        raise HTTPException(303, headers={"Location": target})

    # ---------------------------------------------------------------- pages
    def _page(self, name: str, status: int = 200, **ctx) -> HTMLResponse:
        return HTMLResponse(self._jinja.get_template(name).render(
            title=ctx.pop("title", "Anmeldung"), error=ctx.pop("error", None),
            min_length=passwords.MIN_LENGTH, **ctx), status_code=status)

    def _start_session(self, user_id: str, groups: list[str] | None, redirect: str,
                       id_token: str | None = None) -> Response:
        """`redirect` is a path inside the app (no base path)."""
        now = self.clock()
        seconds = self.OIDC_SESSION_SECONDS if groups is not None else self.LOCAL_SESSION_SECONDS
        token = self.store.create_session(user_id, groups, now + seconds, now, id_token)
        response = RedirectResponse(self.zu(redirect), status_code=303)
        response.set_cookie(self.cookie, token, max_age=seconds, httponly=True, samesite="lax",
                            secure=self.config.secure_cookies, path="/")
        return response

    # --------------------------------------------------------------- wiring
    def install(self, app: FastAPI) -> None:
        """Adds the login pages (and, for Pocket ID, the middleware for the round trip)."""
        if self.config.pocket_id:
            app.add_middleware(
                SessionMiddleware, secret_key=self.store.secret("state_secret"),
                session_cookie="zugang_state", same_site="lax", max_age=600,
                https_only=self.config.secure_cookies)
        app.include_router(self._router())

    def _router(self) -> APIRouter:
        r = APIRouter()
        z = self

        def standalone_only():
            if z.config.pocket_id:
                raise HTTPException(404)

        def public_refusal():
            # Public: the first visitor must not choose the mode. It is chosen on this
            # computer beforehand (see check_startup).
            return z._page("denied.html", 403, title="Nicht eingerichtet",
                           message="Der Login-Modus ist nicht eingerichtet. Hier kann er "
                                   "nicht gewählt werden.")

        @r.get("/einrichten")
        def setup_page():
            standalone_only()
            if z.mode is not None:
                return RedirectResponse(z.zu("/"), status_code=303)
            if z.public:
                return public_refusal()
            return z._page("setup.html", title="Willkommen")

        @r.post("/einrichten")
        def setup_do(mode: str = Form(""), name: str = Form(""), password: str = Form("")):
            standalone_only()
            if z.mode is not None:
                return z._page("denied.html", 403, title="Schon eingerichtet",
                               message="Der Login-Modus ist schon gewählt.")
            if z.public:
                return public_refusal()
            if mode not in ("none", "local"):
                return z._page("setup.html", 400, title="Willkommen",
                               error="Bitte einen der beiden Wege wählen.")
            try:
                z.set_mode(mode, name=name or None, password=password or None, _initial=True)
            except ModeError as e:
                code = 403 if z.mode is not None else 400
                return z._page("setup.html", code, title="Willkommen", error=str(e))
            return RedirectResponse(z.zu("/"), status_code=303)

        @r.get("/anmeldung")
        def login_page(next: str | None = None):
            if z.config.pocket_id:
                return RedirectResponse(z.zu("/auth/login"), status_code=303)
            if z.mode != "local":
                return RedirectResponse(z.zu("/"), status_code=303)
            return z._page("login.html", next=safe_next(next) if next else None)

        @r.post("/anmeldung")
        def login_do(name: str = Form(""), password: str = Form(""), next: str | None = None):
            if z.mode != "local":
                raise HTTPException(404)
            wait = z._throttle.wait(name)
            if wait:
                return z._page("login.html", 429,
                               error=f"Zu viele Versuche. Bitte in {wait} Sekunden "
                                     "erneut versuchen.")
            found = z.store.find_by_name(name)
            ok = passwords.verify(password, found[1] if found else None)
            if (found and not ok and found[1] and not found[1].startswith("$argon2")
                    and z._legacy_verify and z._legacy_verify(found[1], password)):
                ok = True
                z.store.set_password_hash(found[0].id, passwords.hash_password(password))
            if not found or not ok:
                z._throttle.fail(name)
                return z._page("login.html", 401, error="Name oder Passwort stimmt nicht.")
            z._throttle.ok(name)
            return z._start_session(found[0].id, None, safe_next(next))

        @r.post("/abmelden")
        async def logout(request: Request):
            token = request.cookies.get(z.cookie)
            id_token = z.store.session_id_token(token) if token else None
            if token:
                z.store.delete_session(token)
            target = z.zu("/")
            if z._client:
                # Also end the Pocket ID session, so the next visit asks for a sign-in again.
                # The id_token_hint lets Pocket ID do that without a confirmation page.
                end = (await z._client.load_server_metadata()).get("end_session_endpoint")
                if end:
                    hint = {"id_token_hint": id_token} if id_token else {}
                    target = end + "?" + urlencode({
                        "client_id": z.config.client_id,
                        "post_logout_redirect_uri": f"{z.config.public_url}/", **hint})
            response = RedirectResponse(target, status_code=303)
            response.delete_cookie(z.cookie, path="/")
            return response

        @r.get("/auth/login")
        async def oidc_login(request: Request, next: str | None = None):
            if not z.config.pocket_id:
                raise HTTPException(404)
            request.session["next"] = safe_next(next)
            return await z._client.authorize_redirect(
                request, f"{z.config.public_url}/auth/callback")

        @r.get("/auth/callback")
        async def oidc_callback(request: Request):
            if not z.config.pocket_id:
                raise HTTPException(404)
            target = safe_next(request.session.pop("next", None))
            try:
                token = await z._client.authorize_access_token(request)
                claims = token.get("userinfo")
                sub = oidc.check_claims(claims, z.config, z.clock())
            except Exception as e:  # fail closed on anything: bad state, bad signature, network
                log.warning("Pocket ID login refused: %s: %s", type(e).__name__, e)
                request.session.clear()
                return z._page("denied.html", 403, title="Anmeldung fehlgeschlagen",
                               message="Die Anmeldung konnte nicht bestätigt werden.")
            request.session.clear()
            groups = oidc.groups_of(claims)
            roles = [role for role in z.config.roles if z.config.group(role) in groups]
            if not roles:
                return z._page("denied.html", 403, title="Kein Zugang",
                               message="Dein Konto hat keinen Zugang zu dieser App.")
            user = z.users.upsert_external(sub, claims, roles)
            return z._start_session(user.id, groups, target, token.get("id_token"))

        return r


class Users:
    """User management for an app's command line and settings page."""

    def __init__(self, z: Zugang) -> None:
        self._z = z

    def list(self) -> list[User]:
        return self._z.store.list_users()

    def create(self, name: str, password: str | None, roles: tuple[str, ...]) -> str:
        z = self._z
        if not name.strip():
            raise ModeError("Der Name darf nicht leer sein.")
        if any(r not in z.config.roles for r in roles):
            raise ModeError("Unbekannte Rolle.")
        if password is not None and len(password) < passwords.MIN_LENGTH:
            raise ModeError(f"Das Passwort braucht mindestens {passwords.MIN_LENGTH} Zeichen.")
        if z.store.find_by_name(name):
            raise ModeError(f"Den Nutzer „{name}“ gibt es schon.")
        return z.store.add_user(name.strip(), password and passwords.hash_password(password),
                                roles)

    def set_password(self, user_id: str, password: str) -> None:
        if len(password) < passwords.MIN_LENGTH:
            raise ModeError(f"Das Passwort braucht mindestens {passwords.MIN_LENGTH} Zeichen.")
        self._z.store.set_password_hash(user_id, passwords.hash_password(password))

    def change_password(self, user_id: str, current: str, new: str,
                        keep_token: str | None = None) -> None:
        """From the app's settings page: the current password must be right.

        A wrong one counts like a wrong login (same growing wait), so a stolen cookie cannot
        be used to guess the password here. Other sessions end; `keep_token` stays.
        """
        z = self._z
        user = z.store.get_user(user_id)
        found = z.store.find_by_name(user.name) if user else None
        if not found:
            raise ModeError("Den Nutzer gibt es nicht.")
        wait = z._throttle.wait(user.name)
        if wait:
            raise ModeError(f"Zu viele Versuche. Bitte in {wait} Sekunden erneut versuchen.")
        stored = found[1]
        ok = passwords.verify(current, stored)
        if (not ok and stored and not stored.startswith("$argon2") and z._legacy_verify
                and z._legacy_verify(stored, current)):
            ok = True
        if not ok:
            z._throttle.fail(user.name)
            raise ModeError("Das aktuelle Passwort stimmt nicht.")
        if len(new) < passwords.MIN_LENGTH:
            raise ModeError(f"Das Passwort braucht mindestens {passwords.MIN_LENGTH} Zeichen.")
        z._throttle.ok(user.name)
        z.store.set_password_hash(user_id, passwords.hash_password(new), keep_token)

    def set_roles(self, user_id: str, roles: tuple[str, ...]) -> None:
        if any(r not in self._z.config.roles for r in roles):
            raise ModeError("Unbekannte Rolle.")
        self._z.store.set_roles(user_id, roles)

    def delete(self, user_id: str) -> None:
        """Removes the user with roles and sessions. What happens to the app's data is the
        app's business (access.md, point 7)."""
        self._z.store.delete_user(user_id)

    def link_external_id(self, user_id: str, sub: str) -> None:
        """An admin links an existing user to a Pocket ID account (login-mode rule 2)."""
        other = self._z.store.find_by_external_id(sub)
        if other and other.id != user_id:
            raise ModeError("Dieses Pocket-ID-Konto ist schon verknüpft.")
        self._z.store.set_external_id(user_id, sub)

    def upsert_external(self, sub: str, claims: dict, roles: list[str]) -> User:
        store = self._z.store
        user = store.find_by_external_id(sub)
        if user is None:
            base = str(claims.get("preferred_username") or claims.get("name")
                       or claims.get("email") or sub)[:60]
            name = base if not store.find_by_name(base) else f"{base} ({sub[:6]})"
            store.add_user(name, None, roles, external_id=sub)
            user = store.find_by_external_id(sub)
        else:
            store.set_roles(user.id, roles)
            user = store.find_by_external_id(sub)
        return user
