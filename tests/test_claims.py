"""The second, hand-written check of the token claims (independent of Authlib)."""

import pytest

from zugang.config import Config
from zugang.oidc import OidcError, check_claims, groups_of

CFG = Config("demo", ("user",), True, False, "https://id.example.test", "cid", "s",
             "https://demo.example.test")
OK = {"iss": "https://id.example.test", "aud": "cid", "exp": 2000, "sub": "s1"}


def test_good_claims():
    assert check_claims(OK, CFG, 1000) == "s1"
    assert check_claims({**OK, "aud": ["cid"]}, CFG, 1000) == "s1"


@pytest.mark.parametrize("change", [
    {"iss": "https://evil.example.test"}, {"iss": None}, {"aud": "other"}, {"aud": None},
    {"aud": ["other"]}, {"aud": ["cid", "other"]}, {"exp": 999}, {"exp": None},
    {"exp": True}, {"exp": "9999"}, {"sub": ""}, {"sub": None}, {"sub": 5},
])
def test_bad_claims(change):
    with pytest.raises(OidcError):
        check_claims({**OK, **change}, CFG, 1000)


def test_not_a_dict():
    with pytest.raises(OidcError):
        check_claims(None, CFG, 1000)


def test_groups_of_is_defensive():
    assert groups_of({"groups": ["a", 5, None]}) == ["a"]
    assert groups_of({"groups": "app-demo-user"}) == []
    assert groups_of({}) == []
