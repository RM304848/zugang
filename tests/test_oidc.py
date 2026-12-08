"""A forged, expired or wrongly addressed login is refused. Nothing touches the network."""

import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import POCKET_ENV
from tests.example_app import build
from tests.fake_pocket_id import CLIENT_ID, ISSUER


@pytest.fixture
def c(tmp_path, pocket):
    app, z = build(tmp_path, env=POCKET_ENV, host="0.0.0.0")
    client = TestClient(app, base_url="https://demo.example.test")
    client.z = z
    return client


def refused(client, r):
    assert r.status_code in (400, 401, 403), r.status_code
    assert "demo_zugang" not in client.cookies
    assert client.get("/", follow_redirects=False).status_code in (302, 303)
    assert client.z.users.list() == []


def test_valid_login_works(c, pocket):
    assert pocket.finish(c, pocket.start(c)).status_code in (302, 303)
    assert c.get("/").status_code == 200


def test_logout_also_ends_pocket_id_session(c, pocket):
    assert pocket.finish(c, pocket.start(c)).status_code in (302, 303)
    r = c.post("/abmelden", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith(f"{ISSUER}/api/oidc/end-session?")
    assert "post_logout_redirect_uri=https%3A%2F%2Fdemo.example.test%2F" in r.headers["location"]
    assert "id_token_hint=" in r.headers["location"]
    assert c.get("/", follow_redirects=False).status_code in (302, 303)


def test_forged_signature_refused(c, pocket):
    pocket.sign_with = pocket.evil_key        # same kid, different key
    refused(c, pocket.finish(c, pocket.start(c)))


def test_unsigned_token_refused(c, pocket):
    pocket.unsigned = True                    # alg: none
    refused(c, pocket.finish(c, pocket.start(c)))


def test_expired_token_refused(c, pocket):
    pocket.claims = {"exp": int(time.time()) - 3600, "iat": int(time.time()) - 7200}
    refused(c, pocket.finish(c, pocket.start(c)))


def test_wrong_audience_refused(c, pocket):
    pocket.claims = {"aud": "client-of-another-app"}
    refused(c, pocket.finish(c, pocket.start(c)))


def test_audience_list_without_us_refused(c, pocket):
    pocket.claims = {"aud": ["other-1", "other-2"]}
    refused(c, pocket.finish(c, pocket.start(c)))


def test_wrong_issuer_refused(c, pocket):
    pocket.claims = {"iss": "https://evil.example.test"}
    refused(c, pocket.finish(c, pocket.start(c)))


def test_wrong_nonce_refused(c, pocket):
    state = pocket.start(c)
    pocket.nonce = "something-else"
    refused(c, pocket.finish(c, state))


def test_wrong_state_refused(c, pocket):
    pocket.start(c)
    refused(c, pocket.finish(c, "made-up-state"))


def test_callback_without_start_refused(c, pocket):
    pocket.nonce = "n"
    refused(c, pocket.finish(c, "anything"))


def test_state_cannot_be_reused(c, pocket):
    state = pocket.start(c)
    assert pocket.finish(c, state).status_code in (302, 303)
    c2 = TestClient(c.app, base_url="https://demo.example.test")
    c2.z = c.z
    assert pocket.finish(c2, state).status_code in (400, 401, 403)


def test_missing_sub_refused(c, pocket):
    pocket.claims = {"sub": ""}
    refused(c, pocket.finish(c, pocket.start(c)))


def test_user_outside_the_apps_groups_refused(c, pocket):
    pocket.claims = {"groups": ["app-other-user", "household"]}
    refused(c, pocket.finish(c, pocket.start(c)))


def test_no_groups_claim_refused(c, pocket):
    pocket.claims = {"groups": None}
    refused(c, pocket.finish(c, pocket.start(c)))


def test_groups_map_to_roles_and_other_apps_give_nothing(c, pocket):
    pocket.claims = {"groups": ["app-demo-admin", "app-other-user", "household"]}
    pocket.finish(c, pocket.start(c))
    me = c.get("/").json()
    assert me["roles"] == ["admin"]                  # only app-demo-* groups become roles
    assert me["groups"] == ["app-demo-admin", "app-other-user", "household"]  # passed on as is


def test_role_the_app_does_not_use_gives_no_access(c, pocket):
    pocket.claims = {"groups": ["app-demo-superuser"]}   # the example app has no superuser
    refused(c, pocket.finish(c, pocket.start(c)))


def test_oidc_session_lasts_24_hours(tmp_path, pocket):
    t = [time.time()]
    app, _z = build(tmp_path, env=POCKET_ENV, clock=lambda: t[0])
    c = TestClient(app, base_url="https://demo.example.test")
    pocket.finish(c, pocket.start(c))
    assert c.get("/").status_code == 200
    t[0] += 25 * 3600
    assert c.get("/", follow_redirects=False).status_code in (302, 303)


def test_cookie_is_secure_in_pocket_mode(c, pocket):
    r = pocket.finish(c, pocket.start(c))
    assert "secure" in r.headers["set-cookie"].lower()


def test_discovery_issuer_must_match_configuration(tmp_path, pocket):
    _app, z = build(tmp_path, env={**POCKET_ENV, "DEMO_OIDC_ISSUER": ISSUER + "/"})
    assert z.config.issuer == ISSUER


def test_client_id_is_what_we_configured():
    assert POCKET_ENV["DEMO_OIDC_CLIENT_ID"] == CLIENT_ID
