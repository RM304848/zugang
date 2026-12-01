import pytest
import respx

from tests.fake_pocket_id import CLIENT_ID, ISSUER, FakePocketId

POCKET_ENV = {
    "DEMO_LOGIN": "pocket-id",
    "DEMO_OIDC_ISSUER": ISSUER,
    "DEMO_OIDC_CLIENT_ID": CLIENT_ID,
    "DEMO_OIDC_CLIENT_SECRET": "secret",
    "DEMO_PUBLIC_URL": "https://demo.example.test",
}


@pytest.fixture
def pocket():
    # assert_all_mocked: any request we did not mock fails the test (no network, ever).
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        yield FakePocketId(router)
