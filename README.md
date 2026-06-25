# JWT Auth System — Square 1 AI starter

**Part of [Square 1 AI](https://square1-tutor.vercel.app) · Cybersecurity · Project 6.**

✅ **Data included.** The dataset is committed in [`dataset/`](dataset/) and is the **same standardized dataset every learner uses** — so results are comparable. It is 100% synthetic and Square 1-owned (no third-party or personal data). You can also download it as a single file from the project page on Square 1.

🛡️ **Defensive & self-contained.** The core task runs offline on the included synthetic data (or a bundled local app on `127.0.0.1`) — no live targets, cloud, or network needed, and **no answer key ships**. All techniques are for **authorized testing on the provided material only**. The named heavy tool is a **stretch goal**.

MIT licensed — fork it, build on it, put it in your portfolio.

---

# JWT Auth System — starter

Starter for Square 1 AI **Cybersecurity · Project 6**. Issue JSON Web Tokens —
and build the verifier that *actually verifies*: it rejects `alg:none`, tampered,
expired, and wrong-audience / wrong-issuer tokens.

## Setup
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Get the data
Download the dataset from your project page (Resources → Dataset) into `dataset/`:
`users.json`, `tokens.csv`, `demo_keys.json`. It ships in `dataset/` — the demo
signing material there is **clearly fake**; never use it in production.

## Your task
Three tests define the contract — they fail until you implement the stubs in
`jwtauth/`:
```bash
pytest -q
python cli.py score dataset/tokens.csv      # once implemented: accuracy + matrix
```
Pipeline: `issue_token` (sign HS256 with `iss`/`aud`/`exp`) → `verify_token`
(check **signature**, then `exp`, `iss`, `aud`, with PyJWT and an explicit
`algorithms=["HS256"]` allow-list — never trust the token's own header) →
`login` + `refresh`. Then run the verifier over `tokens.csv` and clean up the
confusion matrix until every attack/dirt row is rejected.

Defences to get right: **reject `alg:none` and signature stripping**, reject
tampered bodies, enforce `exp` against the dataset's frozen anchor, and require
the expected `iss` and `aud`.

## Authorized use
Everything here is **defensive and educational**, and targets **only** the
synthetic token set and the bundled demo flow that ship with this kit. Do not
point any of it at a system you don't own or have written permission to test.

Full brief, rubric, and references are on your Square 1 project page. MIT licensed.
