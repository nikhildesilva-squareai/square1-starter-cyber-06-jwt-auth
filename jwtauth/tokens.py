"""
Token issuing + verification — the heart of the project.

Sign with HS256 and verify the HARD way: check the signature, then exp, iss, and
aud. Use PyJWT with an EXPLICIT algorithms allow-list so a token's own header can
never pick the algorithm — that is what stops the alg:none attack. The contract
tests define the behaviour; make them pass, then run the verifier over the
labelled token set.
"""
from __future__ import annotations


class InvalidToken(Exception):
    """Raised when a token fails verification for any reason."""


def issue_token(claims: dict, secret: str, *, expires_in: int = 3600,
                issuer: str | None = None, audience: str | None = None) -> str:
    """Sign and return an HS256 JWT.

    TODO:
      - copy `claims`, then set `iat` (now) and `exp` (now + expires_in)
      - set `iss` = issuer and `aud` = audience when provided
      - encode with PyJWT: jwt.encode(payload, secret, algorithm="HS256")
    Return the compact token string.
    """
    raise NotImplementedError("Implement issue_token")


def verify_token(token: str, secret: str, *, issuer: str | None = None,
                 audience: str | None = None, now: int | None = None) -> dict:
    """Verify a token and return its claims, or raise InvalidToken.

    TODO (reject every forged / stale / misrouted token):
      - decode with an EXPLICIT allow-list: jwt.decode(..., algorithms=["HS256"])
        so the header's `alg` (e.g. "none") can NEVER be honoured
      - verify the signature (wrong key / tampered body -> reject)
      - verify `exp` (expired -> reject); if `now` is given, check against it so
        grading is reproducible against the dataset's frozen anchor
      - require the expected `issuer` and `audience` when provided
      - on ANY failure (PyJWT exception, malformed input) raise InvalidToken
    Return the decoded claims dict on success.
    """
    raise NotImplementedError("Implement verify_token")
