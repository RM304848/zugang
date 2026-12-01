"""The same example app in all three modes yields the same Identity shape."""

import re

from fastapi.testclient import TestClient

from tests.conftest import POCKET_ENV
from tests.example_app import build

SHAPE = {"user_id", "name", "external_id", "groups", "roles"}


def test_start_screen_offers_only_the_two_standalone_modes(tmp_path):
    app, _ = build(tmp_path)
    c = TestClient(app)
    r = c.get("/", follow_redirects=False)
    assert r.status_code in (302, 303) and r.headers["location"].startswith("/einrichten")
    page = c.get("/einrichten").text
    assert ("Jeder, der diesen Computer benutzt, kann die App öffnen. "
            "Gut für den eigenen Computer.") in page
    assert ("Jede Person hat ein eigenes Passwort und sieht nur die eigenen Daten. "
            "Gut für gemeinsam genutzte Computer oder mehrere Personen.") in page
    assert "Pocket" not in page and "pocket" not in page
    assert sorted(re.findall(r'name="mode" value="([^"]+)"', page)) == ["local", "none"]


def test_start_screen_cannot_choose_pocket_id(tmp_path):
    app, z = build(tmp_path)
    r = TestClient(app).post("/einrichten", data={"mode": "pocket-id"})
    assert r.status_code == 400 and z.mode is None


def test_start_screen_is_gone_after_choice(tmp_path):
    app, z = build(tmp_path)
    c = TestClient(app)
    c.post("/einrichten", data={"mode": "none"})
    assert c.get("/einrichten", follow_redirects=False).status_code in (303, 403)
    # a second visitor cannot re-choose and become admin
    r = c.post("/einrichten", data={"mode": "local", "name": "evil", "password": "long-enough-pw"})
    assert r.status_code == 403 and z.mode == "none"


def test_no_login_mode(tmp_path):
    app, z = build(tmp_path)
    c = TestClient(app)
    c.post("/einrichten", data={"mode": "none"})
    me = c.get("/").json()
    assert set(me) == SHAPE
    assert me["roles"] == ["admin", "user"]
    assert me["groups"] == ["app-demo-admin", "app-demo-user"]
    assert me["external_id"] is None
    assert len(z.users.list()) == 1 and z.users.list()[0].id == me["user_id"]


def test_local_login_mode(tmp_path):
    app, _z = build(tmp_path)
    c = TestClient(app)
    c.post("/einrichten", data={"mode": "local", "name": "rahul", "password": "long-enough-pw"})
    assert c.get("/", follow_redirects=False).status_code in (302, 303)
    r = c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"},
               follow_redirects=False)
    assert r.status_code in (302, 303)
    me = c.get("/").json()
    assert set(me) == SHAPE and me["name"] == "rahul"
    assert me["roles"] == ["admin", "user"]


def test_pocket_id_mode(tmp_path, pocket):
    app, z = build(tmp_path, env=POCKET_ENV, host="0.0.0.0")
    c = TestClient(app, base_url="https://demo.example.test")
    assert c.get("/", follow_redirects=False).status_code in (302, 303)
    assert z.mode == "pocket-id"
    r = pocket.finish(c, pocket.start(c))
    assert r.status_code in (302, 303), r.text
    me = c.get("/").json()
    assert set(me) == SHAPE
    assert me["external_id"] == "sub-anna"
    assert me["groups"] == ["app-demo-user"] and me["roles"] == ["user"]


def test_pocket_id_mode_has_no_start_screen(tmp_path, pocket):
    app, _ = build(tmp_path, env=POCKET_ENV)
    c = TestClient(app, base_url="https://demo.example.test")
    assert c.get("/einrichten", follow_redirects=False).status_code in (303, 403, 404)
    assert c.post("/einrichten", data={"mode": "none"}).status_code in (403, 404)
