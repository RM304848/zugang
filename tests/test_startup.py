import pytest
from fastapi.testclient import TestClient

from tests.example_app import build
from zugang import StartupError


def choose_none(tmp_path, env=None):
    app, z = build(tmp_path, env)
    TestClient(app).post("/einrichten", data={"mode": "none"})
    return z


def test_no_login_refuses_non_local_address(tmp_path):
    choose_none(tmp_path)
    with pytest.raises(StartupError, match="nur auf diesem Computer"):
        build(tmp_path, host="0.0.0.0")


@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
def test_no_login_allowed_on_loopback(tmp_path, host):
    choose_none(tmp_path)
    build(tmp_path, host=host)


def test_no_login_in_container_needs_explicit_setting(tmp_path):
    choose_none(tmp_path)
    build(tmp_path, env={"DEMO_ONLY_THIS_COMPUTER": "1"}, host="0.0.0.0")
    with pytest.raises(StartupError):
        build(tmp_path, env={"DEMO_ONLY_THIS_COMPUTER": "0"}, host="0.0.0.0")


def test_unchosen_mode_refuses_to_start_on_network(tmp_path):
    """Else whoever opened the start screen first would choose for everybody."""
    with pytest.raises(StartupError):
        build(tmp_path, host="0.0.0.0")
    build(tmp_path, host="127.0.0.1")


def test_local_login_may_listen_on_network(tmp_path):
    app, _z = build(tmp_path)
    TestClient(app).post("/einrichten", data={"mode": "local", "name": "rahul",
                                              "password": "long-enough-pw"})
    build(tmp_path, host="0.0.0.0")


@pytest.mark.parametrize("missing", ["DEMO_OIDC_ISSUER", "DEMO_OIDC_CLIENT_ID",
                                     "DEMO_OIDC_CLIENT_SECRET", "DEMO_PUBLIC_URL"])
def test_pocket_id_needs_complete_configuration(tmp_path, missing):
    from tests.conftest import POCKET_ENV
    env = {k: v for k, v in POCKET_ENV.items() if k != missing}
    with pytest.raises(StartupError, match=missing):
        build(tmp_path, env=env, host="0.0.0.0")


def test_pocket_id_needs_https(tmp_path):
    from tests.conftest import POCKET_ENV
    with pytest.raises(StartupError, match="https"):
        build(tmp_path, env={**POCKET_ENV, "DEMO_OIDC_ISSUER": "http://id.example.test"})


def test_unknown_login_value_is_refused(tmp_path):
    with pytest.raises(StartupError):
        build(tmp_path, env={"DEMO_LOGIN": "none"})  # standalone modes are never set by env
