"""
JWT Auth System — entry point.

  python cli.py issue  --sub ava.ng --role admin
  python cli.py verify <token>
  python cli.py login  --user ava.ng --password <pw>
  python cli.py score  dataset/tokens.csv   # accuracy + confusion matrix by reason

Wires the jwtauth/ functions together. The demo signing material + expected
issuer/audience + frozen "now" anchor come from dataset/demo_keys.json.

Authorized use: defensive/educational only — point this at the bundled synthetic
data, never at a system you don't own.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys

from jwtauth import issue_token, verify_token, login, InvalidToken


def load_keys(path: str = "dataset/demo_keys.json") -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def cmd_issue(args, keys) -> None:
    claims = {"sub": args.sub, "role": args.role}
    tok = issue_token(
        claims, keys["hs256_secret"],
        issuer=keys["expected_issuer"], audience=keys["expected_audience"],
    )
    print(tok)


def cmd_verify(args, keys) -> None:
    try:
        claims = verify_token(
            args.token, keys["hs256_secret"],
            issuer=keys["expected_issuer"], audience=keys["expected_audience"],
            now=keys["anchor_now_unix"],
        )
        print("VALID", json.dumps(claims, sort_keys=True))
    except InvalidToken as e:
        print("INVALID", e)
        sys.exit(1)


def cmd_login(args, keys) -> None:
    with open("dataset/users.json", encoding="utf-8") as fh:
        users = json.load(fh)
    pair = login(
        args.user, args.password, users, keys["hs256_secret"],
        issuer=keys["expected_issuer"], audience=keys["expected_audience"],
    )
    print(json.dumps(pair, indent=2))


def cmd_score(args, keys) -> None:
    """Run the verifier over the labelled set; print accuracy + confusion matrix."""
    rows = []
    with open(args.tokens, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            rows.append(row)

    correct = 0
    # confusion by reason: reason -> [accepted, rejected]
    by_reason: dict[str, list[int]] = {}
    for row in rows:
        try:
            verify_token(
                row["token"], keys["hs256_secret"],
                issuer=keys["expected_issuer"], audience=keys["expected_audience"],
                now=keys["anchor_now_unix"],
            )
            accepted = True
        except InvalidToken:
            accepted = False
        truth = (row["label"] == "valid")
        if accepted == truth:
            correct += 1
        slot = by_reason.setdefault(row["reason"], [0, 0])
        slot[0 if accepted else 1] += 1

    print(f"accuracy: {correct}/{len(rows)} = {correct / len(rows):.4f}")
    print("reason            accepted  rejected")
    for reason in sorted(by_reason):
        a, r = by_reason[reason]
        print(f"  {reason:<16} {a:>8}  {r:>8}")


def main() -> None:
    p = argparse.ArgumentParser(description="JWT Auth System")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("issue"); pi.add_argument("--sub", required=True); pi.add_argument("--role", default="user")
    pv = sub.add_parser("verify"); pv.add_argument("token")
    pl = sub.add_parser("login"); pl.add_argument("--user", required=True); pl.add_argument("--password", required=True)
    ps = sub.add_parser("score"); ps.add_argument("tokens")

    args = p.parse_args()
    keys = load_keys()
    {"issue": cmd_issue, "verify": cmd_verify, "login": cmd_login, "score": cmd_score}[args.cmd](args, keys)


if __name__ == "__main__":
    main()
