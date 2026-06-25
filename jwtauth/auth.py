"""
Login + refresh flow.

Authenticate a demo user (verify the supplied password against the account's
stored hash), then mint an access + refresh token pair. `refresh` exchanges a
valid refresh token for a fresh access token. Keep the access token short-lived
and the refresh token longer-lived.
"""
from __future__ import annotations


def login(username: str, password: str, users: list, secret: str,
          *, issuer: str | None = None, audience: str | None = None) -> dict:
    """Authenticate and return {"access": <jwt>, "refresh": <jwt>}.

    TODO:
      - find the user by `username` in `users` (the parsed users.json)
      - verify `password` against the stored `password_hash`
        (argon2-cffi or hashlib.pbkdf2_hmac — the shipped hashes are FAKE demos,
         so wire your own hashing for real accounts)
      - on success, issue a short-lived access token and a longer-lived refresh
        token (carry `sub`, `role`, and a token-type claim)
      - raise jwtauth.InvalidToken (or ValueError) on bad credentials
    """
    raise NotImplementedError("Implement login")


def refresh(refresh_token: str, secret: str, *, issuer: str | None = None,
            audience: str | None = None, now: int | None = None) -> str:
    """Verify a refresh token and return a fresh access token.

    TODO:
      - verify the refresh token (reuse verify_token) and confirm it is a
        refresh-type token, not an access token
      - issue and return a new short-lived access token for the same subject
    """
    raise NotImplementedError("Implement refresh")
