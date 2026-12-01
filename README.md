# zugang

The shared login building block for the home apps (Bindung, finos, Rezeptologie, rezepte).
It does the **mechanics** of logging in. It never decides who may see or change a record:
that stays in each app's own permission function (`homeserver/docs/access.md`).

## What an app gets

Three login modes, one result. Whatever the mode, the app receives an `Identity`:

| Field | Meaning |
|---|---|
| `user_id` | zugang's UUID for the user. Store this as the owner of records. Same across mode switches. |
| `external_id` | Pocket ID's `sub` (None in the standalone modes) |
| `groups` | all group names, e.g. `app-bindung-user`, `household` |
| `roles` | `user` / `superuser` / `admin`, only from this app's `app-<app>-*` groups |

| Mode | Chosen by | Notes |
|---|---|---|
| no login | start screen on first run | one local user holds all roles; only on this computer |
| local login | start screen on first run | argon2 passwords, growing wait after wrong ones |
| Pocket ID | environment variable only | OIDC via Authlib; groups from the `groups` claim |

## Use

```python
from fastapi import Depends, FastAPI
from zugang import Identity, Zugang

z = Zugang(app="bindung", roles=("user", "admin"), store=data_dir / "bindung.sqlite")
z.check_startup(host)          # before uvicorn starts; raises StartupError if unsafe
app = FastAPI()
z.install(app)                 # adds /einrichten /anmeldung /abmelden /auth/login /auth/callback

@app.get("/")
def home(who: Identity = Depends(z.require)):   # not logged in: redirect to the login
    ...                                         # hand `who` to YOUR permission function
```

`z.users` (list, create, set_password, set_roles, link_external_id) is for your command
line and settings page; `z.set_mode("none" | "local", ...)` for the settings page
(a switch keeps the user; "no login" only while there is one user). `z.mode` tells where you are.

`store` is a SQLite file. zugang creates four tables there (`zugang_user`, `zugang_role`,
`zugang_session`, `zugang_setting`); for a SQLite app use the app's own file, so backup and
restore cover them. Rezeptologie (Neo4j) uses a separate file.

## Settings (environment; `<APP>` is the upper-case app name)

| Variable | Meaning |
|---|---|
| `<APP>_LOGIN=pocket-id` | Pocket ID mode. Nothing else is accepted (the standalone modes are never set here). |
| `<APP>_OIDC_ISSUER` | `https://id.example` |
| `<APP>_OIDC_CLIENT_ID`, `<APP>_OIDC_CLIENT_SECRET` | the app's OIDC client (secret only in `.env`) |
| `<APP>_PUBLIC_URL` | `https://app.example`; the return address is `<it>/auth/callback` |
| `<APP>_ONLY_THIS_COMPUTER=1` | container only: allow "no login" / the start screen on `0.0.0.0`, together with a port published on `127.0.0.1` only |

`check_startup` refuses: "no login" or an unchosen mode on a non-local address (without
the setting above), and an incomplete or non-https Pocket ID configuration.

## Pocket ID client

Scopes `openid profile groups`; return address `<PUBLIC_URL>/auth/callback`; limit the client
to the app's groups. A Pocket ID session lasts 24 hours (group changes apply then), a local one 30 days.
An unknown person in the app's groups is created as a new user on first login; an admin can
link an existing user beforehand with `z.users.link_external_id(user_id, sub)`.

## Tests

```
python3.12 -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/pytest
```
No test touches the network: Pocket ID's discovery, keys and token endpoint are mocked
(`tests/fake_pocket_id.py`). `tests/example_app.py` is the smallest app using the package.

## Install in an app

Pin an exact version (`zugang==0.1.0`) from a built wheel (`pip wheel .`) kept in the app's
repo; Docker builds cannot see this folder. How the wheel is distributed is decided in step 4.
