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
