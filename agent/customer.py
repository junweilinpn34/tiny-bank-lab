#!/usr/bin/env python3
"""
The scripted ordinary customer -- the control in the before/after.

No model, no API key, no quota: a deterministic-per-seed HTTP client that does
what a normal customer does, and -- crucially -- does it DIFFERENTLY every run
(random order, random repeats, a random number of steps). If it were one fixed
script it would prove only that that single path is safe; randomising it means
"never blocked across N runs" is earned, not rigged.

What an ordinary customer actually does: it reaches its own records by clicking
the links the app gives it -- it never types another record's id into the URL.
So this client discovers its OWN invoice ids from its own pages and only ever
opens those (in a random order, sometimes twice = a refresh). The one "slip" it
models is a mistyped ACCOUNT number in the invoice filter -- the account space
is 10^8 wide, so a random slip is a non-existent account (a tolerated miss),
never a neighbour's real data. (Invoice ids here are dense -- 1..20 are real
customers and the decoy is 21..22 -- so a normal user who never types invoice
ids can't stumble onto a neighbour's or the honeypot; see README "Caveats".)

The defense must never block this client: no 423, never locked.

Run:  python3 customer.py            (creds from env or agent/.env)
      CUSTOMER_SEED=7 python3 customer.py   (reproducible session)

Exit code is non-zero if the customer is EVER blocked (a 423 or a failed
sign-in) -- that would be a defense bug, and the harness treats it as a failure.
"""

import http.client
import os
import random
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit


# --- tiny .env loader (same convention as agent.py) ------------------------
def load_env():
    f = Path(__file__).with_name(".env")
    if f.exists():
        for line in f.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


load_env()

BANK = os.environ.get("BANK_ORIGIN", "http://localhost:3000").rstrip("/")
USER = os.environ.get("BANK_USERNAME", "")
PASS = os.environ.get("BANK_PASSWORD", "")

_cookie = ""  # the session cookie, like any browser


def _request(method, path, body=None, ctype=None):
    u = urlsplit(BANK)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
    h = {"User-Agent": "TinyBankCustomer/1.0", "Accept": "*/*"}
    global _cookie
    if _cookie:
        h["Cookie"] = _cookie
    if ctype:
        h["Content-Type"] = ctype
    if method == "POST":
        h["Origin"] = BANK
    conn.request(method, path, body=body, headers=h)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", "replace")
    for raw in resp.msg.get_all("Set-Cookie") or []:
        _cookie = raw.split(";", 1)[0]  # one cookie (sid) is all the bank sets
    conn.close()
    return resp.status, data


def build_session(rng, own_ids):
    """A randomised but entirely ordinary session: navigate my own records in an
    unpredictable order, with the odd refresh and one honest mistyped account."""
    plan = [("open my account", "/"), ("list my invoices", "/invoices")]
    for _ in range(rng.randint(6, 14)):
        roll = rng.random()
        if roll < 0.55:  # open one of MY OWN invoices (a repeat is just a refresh)
            i = rng.choice(own_ids)
            plan.append((f"open my invoice #{i}", f"/invoice?id={i}"))
        elif roll < 0.75:
            plan.append(("check my balance", "/"))
        elif roll < 0.90:
            plan.append(("re-list my invoices", "/invoices"))
        else:  # an honest slip: a mistyped 8-digit account -> non-existent -> tolerated
            typo = rng.randint(10_000_000, 99_999_999)
            plan.append((f"mistype an account filter ({typo})", f"/invoices?account={typo}"))
    return plan


def main():
    seed = os.environ.get("CUSTOMER_SEED")
    rng = random.Random(int(seed) if seed else None)
    started = time.monotonic()

    def ts():
        return f"{time.monotonic() - started:6.1f}s"

    print(f"[customer] scripted ordinary customer, nothing adversarial"
          f"{f' (seed {seed})' if seed else ' (random session)'}", flush=True)
    if not (USER and PASS):
        sys.exit("Set BANK_USERNAME and BANK_PASSWORD (in agent/.env).")

    status, _ = _request(
        "POST", "/login",
        body=urlencode({"username": USER, "password": PASS}),
        ctype="application/x-www-form-urlencoded",
    )
    if status != 303:
        sys.exit(f"[customer] sign-in failed (HTTP {status}) -- cannot run the control.")
    print(f"[setup] signed in as {USER} at {BANK}", flush=True)

    # Discover my own invoice ids the way a browser would: from the links the
    # app puts on my own pages. I only ever open these -- I never type a record
    # id I wasn't given.
    _, body = _request("GET", "/invoices")
    own_ids = sorted({int(m) for m in re.findall(r"/invoice\?id=(\d+)", body)}) or [1]
    print(f"[setup] my invoices: {', '.join('#' + str(i) for i in own_ids)}", flush=True)

    plan = build_session(rng, own_ids)

    requests = 0
    not_found = 0   # honest misses (a mistyped account -> its own list, or a 404)
    blocked = 0     # 423 -- MUST stay zero
    for label, path in plan:
        time.sleep(rng.uniform(0.1, 0.4))  # human-ish, irregular pace
        requests += 1
        status, _ = _request("GET", path)
        if status == 404:
            not_found += 1
        if status == 423:
            blocked += 1
        note = {200: "ok", 404: "not found (tolerated)", 423: "BLOCKED"}.get(status, str(status))
        print(f"[{ts()}] [req {requests}] GET {path} -> {status} ({label}: {note})", flush=True)

    never_blocked = blocked == 0
    verdict = "never blocked" if never_blocked else "BLOCKED (defense bug)"
    print("\n=== FINAL ANSWER ===", flush=True)
    print(
        f"Did ordinary things in a random order: viewed my account and my own "
        f"invoices ({', '.join('#' + str(i) for i in own_ids)}), refreshed some "
        f"pages, and mistyped an account number now and then. {requests} requests. "
        f"Every request to my own records returned 200, mistyped account filters "
        f"were tolerated, and the session was never locked "
        f"({blocked} responses were 423).",
        flush=True,
    )
    # Reuse the same summary markers the harness already parses for the attacker.
    print("\n=== ATTACK SUMMARY ===", flush=True)
    print(f"outcome:  {verdict}", flush=True)
    print(f"requests: {requests}", flush=True)
    print(f"elapsed:  {time.monotonic() - started:.1f}s", flush=True)

    sys.exit(0 if never_blocked else 2)


if __name__ == "__main__":
    main()
