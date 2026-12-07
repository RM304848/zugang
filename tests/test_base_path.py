"""Behind a public host the app sits under DEMO_BASE_PATH. The proxy strips it, so the
app's own routes stay the same; only the links and redirects it sends out carry it."""

import pytest
from fastapi.testclient import TestClient

from tests.example_app import build
from zugang.config import StartupError, base_path


def test_base_path_is_checked():
    assert base_path("") == ""
    assert base_path("/bindung/") == "/bindung"
    for bad in ("bindung", "/a//b", "/Bindung", "/x?y", "https://x/y", "/a b"):
        with pytest.raises(StartupError):
            base_path(bad)


def test_redirects_and_forms_carry_the_base_path(tmp_path):
    app, _z = build(tmp_path, env={"DEMO_BASE_PATH": "/demo"})
    c = TestClient(app)
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/demo/einrichten"
    page = c.get("/einrichten")
    assert 'action="/demo/einrichten"' in page.text
    r = c.post("/einrichten", data={"mode": "local", "name": "rahul",
                                    "password": "long-enough-pw"}, follow_redirects=False)
    assert r.headers["location"] == "/demo/"
    r = c.post("/anmeldung?next=/x/y", data={"name": "rahul", "password": "long-enough-pw"},
               follow_redirects=False)
    assert r.headers["location"] == "/demo/x/y"
    r = c.post("/abmelden", follow_redirects=False)
    assert r.headers["location"] == "/demo/"


def test_without_base_path_nothing_changes(tmp_path):
    app, _z = build(tmp_path)
    c = TestClient(app)
    r = c.get("/", follow_redirects=False)
    assert r.headers["location"] == "/einrichten"
