"""
Contract tests — fail against the starter stubs; make them pass.

Each test mints its OWN tiny tokens in-test (no dataset, no server), so they run
anywhere. They exercise the pure issue/verify functions directly.
"""
import time

import jwt  # PyJWT
import pytest

from jwtauth import issue_token, verify_token, InvalidToken

SECRET = "test-secret-not-real"
ISS = "https://auth.test.example"
AUD = "test-api"


def test_issue_and_verify_roundtrip():
    """A freshly issued token must verify and round-trip its claims."""
    token = issue_token(
        {"sub": "ava.ng", "role": "admin"}, SECRET,
        expires_in=3600, issuer=ISS, audience=AUD,
    )
    assert isinstance(token, str) and token.count(".") == 2
    claims = verify_token(token, SECRET, issuer=ISS, audience=AUD)
    assert claims["sub"] == "ava.ng"
    assert claims["role"] == "admin"


def test_reject_tampered_and_alg_none():
    """A tampered body and an alg:none token must both be rejected."""
    token = issue_token({"sub": "ava.ng"}, SECRET, issuer=ISS, audience=AUD)

    # tamper: swap the payload segment for a different one (signature won't match)
    h, _p, s = token.split(".")
    forged_payload = jwt.encode(
        {"sub": "attacker", "role": "admin", "iss": ISS, "aud": AUD,
         "exp": int(time.time()) + 3600},
        SECRET, algorithm="HS256",
    ).split(".")[1]
    tampered = f"{h}.{forged_payload}.{s}"
    with pytest.raises(InvalidToken):
        verify_token(tampered, SECRET, issuer=ISS, audience=AUD)

    # alg:none — unsigned token must never be honoured
    alg_none = jwt.encode(
        {"sub": "attacker", "role": "admin", "iss": ISS, "aud": AUD,
         "exp": int(time.time()) + 3600},
        key=None, algorithm="none",
    )
    with pytest.raises(InvalidToken):
        verify_token(alg_none, SECRET, issuer=ISS, audience=AUD)


def test_expired_token_rejected():
    """A token whose exp is in the past must be rejected."""
    expired = issue_token(
        {"sub": "ava.ng"}, SECRET, expires_in=-1, issuer=ISS, audience=AUD,
    )
    with pytest.raises(InvalidToken):
        verify_token(expired, SECRET, issuer=ISS, audience=AUD)
