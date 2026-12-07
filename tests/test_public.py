"""With PUBLIC_URL set the app is reachable from the internet (Funnel), whatever the address."""

import pytest
from fastapi.testclient import TestClient

from tests.example_app import build
from zugang import ModeError, StartupError

PUBLIC = {"DEMO_PUBLIC_URL": "https://demo.example.test"}


def test_public_url_with_mode_none_is_refused_at_startup(tmp_path):
    app, _z = build(tmp_path)
    TestClient(app).post("/einrichten", data={"mode": "none"})
    with pytest.raises(StartupError, match="öffentlichen"):
        build(tmp_path, env=PUBLIC, host="127.0.0.1")
    with pytest.raises(StartupError, match="öffentlichen"):
        build(tmp_path, env={**PUBLIC, "DEMO_ONLY_THIS_COMPUTER": "1"}, host="0.0.0.0")


def test_public_url_refuses_choosing_mode_none(tmp_path):
    _app, z = build(tmp_path, env=PUBLIC)
    with pytest.raises(ModeError):
        z.set_mode("none", _initial=True)
    assert z.mode is None


def test_public_url_with_no_mode_shows_no_setup_form(tmp_path):
    app, z = build(tmp_path, env=PUBLIC)
    c = TestClient(app)
    r = c.get("/einrichten")
    assert r.status_code == 403
    assert 'name="mode"' not in r.text and "<form" not in r.text
    r = c.post("/einrichten", data={"mode": "local", "name": "evil", "password": "long-enough-pw"})
    assert r.status_code == 403 and z.mode is None
    r = c.post("/einrichten", data={"mode": "none"})
    assert r.status_code == 403 and z.mode is None


def test_public_url_must_be_https_in_standalone_mode(tmp_path):
    with pytest.raises(StartupError, match="https"):
        build(tmp_path, env={"DEMO_PUBLIC_URL": "http://demo.example.test"})


def test_local_setup_on_this_computer_still_works(tmp_path):
    app, z = build(tmp_path)
    c = TestClient(app)
    r = c.post("/einrichten", data={"mode": "local", "name": "rahul", "password": "long-enough-pw"},
               follow_redirects=False)
    assert r.status_code == 303 and z.mode == "local"


def test_public_app_with_chosen_local_mode_starts_and_logs_in(tmp_path):
    app, _ = build(tmp_path)
    TestClient(app).post("/einrichten", data={"mode": "local", "name": "rahul",
                                              "password": "long-enough-pw"})
    app, _z = build(tmp_path, env=PUBLIC)
    r = TestClient(app).post("/anmeldung", data={"name": "rahul", "password": "long-enough-pw"},
                             follow_redirects=False)
    assert r.status_code == 303
    assert "secure" in r.headers["set-cookie"].lower()
