import sqlite3

from fastapi.testclient import TestClient

from tests.example_app import build


def setup(tmp_path, clock=None):
    kw = {"clock": clock} if clock else {}
    app, z = build(tmp_path, **kw)
    c = TestClient(app)
    c.post("/einrichten", data={"mode": "local", "name": "rahul", "password": "long-enough-pw"})
    return app, z, c


def test_wrong_password_and_unknown_name_look_the_same(tmp_path):
    _, _, c = setup(tmp_path)
    a = c.post("/anmeldung", data={"name": "rahul", "password": "wrong-wrong"})
    b = c.post("/anmeldung", data={"name": "nobody", "password": "wrong-wrong"})
    assert a.status_code == b.status_code == 401
    assert a.text == b.text


def test_wait_grows_after_failures_and_blocks_right_password(tmp_path):
    t = [1000.0]
    _, _, c = setup(tmp_path, clock=lambda: t[0])
    for _ in range(3):
        c.post("/anmeldung", data={"name": "rahul", "password": "wrong-wrong"})
    r = c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"})
    assert r.status_code == 429
    t[0] += 60
    r = c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"},
               follow_redirects=False)
    assert r.status_code in (302, 303)


def test_only_argon2_hashes_are_stored(tmp_path):
    _, _z, _ = setup(tmp_path)
    con = sqlite3.connect(tmp_path / "demo.sqlite")
    (h,) = con.execute("SELECT password_hash FROM zugang_user").fetchone()
    assert h.startswith("$argon2id$") and "long-enough-pw" not in h
    assert "long-enough-pw" not in open(tmp_path / "demo.sqlite", "rb").read().decode("latin-1")


def test_session_token_not_stored_in_clear(tmp_path):
    _, _, c = setup(tmp_path)
    c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"})
    token = c.cookies.get("demo_zugang")
    assert token
    raw = open(tmp_path / "demo.sqlite", "rb").read().decode("latin-1")
    assert token not in raw


def test_cookie_flags(tmp_path):
    _, _, c = setup(tmp_path)
    r = c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"},
               follow_redirects=False)
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie


def test_session_expires(tmp_path):
    t = [1000.0]
    _, _, c = setup(tmp_path, clock=lambda: t[0])
    c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"})
    assert c.get("/").status_code == 200
    t[0] += 31 * 24 * 3600
    assert c.get("/", follow_redirects=False).status_code in (302, 303)


def test_logout_ends_session(tmp_path):
    _, _, c = setup(tmp_path)
    c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"})
    c.post("/abmelden")
    assert c.get("/", follow_redirects=False).status_code in (302, 303)


def test_short_password_refused_on_setup(tmp_path):
    app, z = build(tmp_path)
    r = TestClient(app).post("/einrichten",
                             data={"mode": "local", "name": "r", "password": "short"})
    assert r.status_code == 400 and z.mode is None


def test_login_next_cannot_leave_the_site(tmp_path):
    _, _, c = setup(tmp_path)
    r = c.post("/anmeldung?next=//evil.example", data={"name": "rahul",
               "password": "long-enough-pw"}, follow_redirects=False)
    assert r.headers["location"] == "/"


# ---- legacy hashes (an app that came from its own login brings old hashes along)

def _legacy_app(tmp_path):
    from tests.example_app import build

    app, z = build(tmp_path, legacy_verify=lambda stored, pw: stored == f"old${pw}")
    c = TestClient(app)
    c.post("/einrichten", data={"mode": "local", "name": "rahul", "password": "long-enough-pw"})
    uid = z.users.list()[0].id
    with z.store.tx() as con:
        con.execute("UPDATE zugang_user SET password_hash = ? WHERE id = ?",
                    ("old$alt-passwort", uid))
    return z, c


def test_legacy_hash_logs_in_once_and_becomes_argon2(tmp_path):
    z, c = _legacy_app(tmp_path)
    r = c.post("/anmeldung", data={"name": "rahul", "password": "alt-passwort"},
               follow_redirects=False)
    assert r.status_code == 303
    assert z.store.find_by_name("rahul")[1].startswith("$argon2id$")
    r = c.post("/anmeldung", data={"name": "rahul", "password": "alt-passwort"},
               follow_redirects=False)
    assert r.status_code == 303


def test_legacy_hash_wrong_password_is_refused_and_kept(tmp_path):
    z, c = _legacy_app(tmp_path)
    r = c.post("/anmeldung", data={"name": "rahul", "password": "falsch-falsch"})
    assert r.status_code == 401
    assert z.store.find_by_name("rahul")[1] == "old$alt-passwort"


def test_without_the_hook_a_legacy_hash_never_matches(tmp_path):
    from tests.example_app import build

    app, z = build(tmp_path)
    c = TestClient(app)
    c.post("/einrichten", data={"mode": "local", "name": "rahul", "password": "long-enough-pw"})
    with z.store.tx() as con:
        con.execute("UPDATE zugang_user SET password_hash = 'old$x'")
    assert c.post("/anmeldung", data={"name": "rahul", "password": "x"}).status_code == 401


# ---- change password from the app's settings page

def test_change_password_needs_the_current_one_and_keeps_only_this_session(tmp_path):
    import pytest

    from zugang import ModeError

    t = [1000.0]
    _, z, c = setup(tmp_path, clock=lambda: t[0])
    c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"})
    other = TestClient(c.app)
    other.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"})
    uid = z.users.list()[0].id
    with pytest.raises(ModeError):
        z.users.change_password(uid, "wrong-wrong", "brand-new-pw-1")
    t[0] += 60                                     # the wait after a wrong one has passed
    z.users.change_password(uid, "long-enough-pw", "brand-new-pw-1",
                            keep_token=c.cookies.get("demo_zugang"))
    assert c.get("/").status_code == 200          # this session stays
    assert other.get("/", follow_redirects=False).status_code == 303  # the other one ends
    assert c.post("/anmeldung", data={"name": "rahul", "password": "brand-new-pw-1"},
                  follow_redirects=False).status_code == 303


def test_wrong_current_password_counts_as_a_failed_attempt(tmp_path):
    import pytest

    from zugang import ModeError

    t = [1000.0]
    _, z, _ = setup(tmp_path, clock=lambda: t[0])
    uid = z.users.list()[0].id
    for _ in range(3):
        with pytest.raises(ModeError):
            z.users.change_password(uid, "wrong-wrong", "brand-new-pw-1")
    with pytest.raises(ModeError, match="Zu viele"):
        z.users.change_password(uid, "long-enough-pw", "brand-new-pw-1")


def test_delete_user_removes_roles_and_sessions(tmp_path):
    _, z, c = setup(tmp_path)
    z.users.create("anna", "long-enough-pw", ("user",))
    c.post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"})
    ids = {u.name: u.id for u in z.users.list()}
    z.users.delete(ids["rahul"])
    assert [u.name for u in z.users.list()] == ["anna"]
    assert c.get("/", follow_redirects=False).status_code == 303
    with z.store.tx() as con:
        assert con.execute("SELECT COUNT(*) FROM zugang_role WHERE user_id = ?",
                           (ids["rahul"],)).fetchone()[0] == 0


def test_app_templates_can_use_app_globals(tmp_path):
    from fastapi import FastAPI

    from zugang import Zugang

    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "setup.html").write_text("{{ wort() }}")
    z = Zugang(app="demo", roles=("user",), store=tmp_path / "d.sqlite", env={},
               templates=tmp_path / "t")
    z.add_template_globals(wort=lambda: "Servus")
    app = FastAPI()
    z.install(app)
    assert TestClient(app).get("/einrichten").text == "Servus"
