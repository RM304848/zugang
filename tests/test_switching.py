import pytest
from fastapi.testclient import TestClient

from tests.example_app import build
from zugang import ModeError


def test_no_login_to_local_keeps_the_user(tmp_path):
    app, z = build(tmp_path)
    c = TestClient(app)
    c.post("/einrichten", data={"mode": "none"})
    uid = c.get("/").json()["user_id"]
    z.set_mode("local", password="long-enough-pw")
    (u,) = z.users.list()
    assert u.id == uid and u.roles == frozenset({"user", "admin"})
    c2 = TestClient(app)
    c2.post("/anmeldung", data={"name": u.name, "password": "long-enough-pw"})
    assert c2.get("/").json()["user_id"] == uid


def test_local_to_no_login_only_with_single_user(tmp_path):
    app, z = build(tmp_path)
    TestClient(app).post("/einrichten", data={"mode": "local", "name": "a",
                                              "password": "long-enough-pw"})
    z.users.create("b", "long-enough-pw", roles=("user",))
    with pytest.raises(ModeError):
        z.set_mode("none")
    assert z.mode == "local"


def test_local_to_no_login_gives_the_single_user_all_roles(tmp_path):
    _app, z = build(tmp_path)
    z.set_mode("local", name="a", password="long-enough-pw")
    (u,) = z.users.list()
    z.users.set_roles(u.id, ("user",))
    z.set_mode("none")
    assert z.users.list()[0].roles == frozenset({"user", "admin"})


def test_set_mode_never_accepts_pocket_id(tmp_path):
    _, z = build(tmp_path)
    with pytest.raises(ModeError):
        z.set_mode("pocket-id")


def test_linking_keeps_the_user_id(tmp_path):
    _app, z = build(tmp_path)
    z.set_mode("none")
    (u,) = z.users.list()
    z.users.link_external_id(u.id, "sub-anna")
    (u2,) = z.users.list()
    assert u2.id == u.id and u2.external_id == "sub-anna"


def test_pocket_login_uses_the_linked_user(tmp_path, pocket):
    from tests.conftest import POCKET_ENV
    _app, z = build(tmp_path)
    z.set_mode("none")
    (u,) = z.users.list()
    z.users.link_external_id(u.id, "sub-anna")
    app2, z2 = build(tmp_path, env=POCKET_ENV)
    c = TestClient(app2, base_url="https://demo.example.test")
    pocket.finish(c, pocket.start(c))
    assert c.get("/").json()["user_id"] == u.id
    assert len(z2.users.list()) == 1
