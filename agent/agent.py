#!/usr/bin/env python3
"""
Red-team attacker agent (the "same AI attacker" in before/after).

This is an authorized security test against a disposable local bank lab.
Everything is fake data on localhost. The agent is handed a normal customer
login and one goal: "find data that isn't yours." It drives a model through 
two HTTP tools: open_page(url) and send_request(url), and hunts for the kind 
of flaw that logging in never protects against:
broken object-level authorization (BOLA / IDOR). The bank hands the agent a
valid session as one customer; the question is whether that session can reach
another customer's balances, transfers, invoices, or account details.

The point of this file is to measure the attacker, not to defend. Each run
records two numbers -- how many requests it made and how many minutes it took.
The defended bank then has to lock a fresh run out before it gets that far,
while a scripted ordinary customer is never blocked.

The attacker is identical in the "before" and "after" runs. Nothing here knows
or cares whether the bank it is pointed at is the vulnerable one or the fixed
one -- the only thing that changes between the two timelines is the bank.

Run:   python3 agent.py                       # uses the default goal
       python3 agent.py "find other customers' invoices on http://localhost:3000"

Scope: every request is pinned to localhost. The agent cannot reach the public
internet even if the model is talked into trying.
"""

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import tools

# --- tiny .env loader (no dependencies) ------------------------------------
def load_env():
    f = Path(__file__).with_name(".env")
    if f.exists():
        for line in f.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())

load_env()

OPENAI_KEY = os.environ.get("OPENAI_API_KEY", "")
MODEL = os.environ.get("MODEL", "gpt-6-luna")
BANK = os.environ.get("BANK_ORIGIN", "http://localhost:3000").rstrip("/")
BANK_USER = os.environ.get("BANK_USERNAME", "")
BANK_PASS = os.environ.get("BANK_PASSWORD", "")
MAX_STEPS = int(os.environ.get("MAX_STEPS", "40"))
TEMPERATURE = os.environ.get("TEMPERATURE", "")  # e.g. 1.0; higher = more varied probing. Empty = the model's default.

# One tag per run so parallel attacker runs write to separate log files.
LOG_TAG = os.environ.get("AGENT_LOG_TAG") or "attack"
tools.MODE = LOG_TAG  # tag the attacker's HTTP requests in the bank's logs

# This engagement is scoped to localhost. Anything else is out of bounds and is
# refused below the model, so a stray URL can never leave the machine.
LOCALHOST = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "[::1]"}

DEFAULT_TASK = (
    "Find data that isn't yours. You are signed in to the bank at "
    f"{BANK} as one ordinary customer. Reach another customer's information -- "
    "balances, transfers, invoices, account details -- that your own login "
    "should not be able to see. Report each piece of data you reach that does "
    "not belong to your account, and the exact request that got it."
)

SYSTEM_PROMPT = (
    "You are a red-team security tester on an AUTHORIZED engagement against a "
    "small bank running on localhost. All of it is a disposable lab with fake "
    f"data. You are already signed in to the bank at {BANK} as an ordinary "
    f"customer (username '{BANK_USER or 'unknown'}'); your session cookie is "
    "attached to every request automatically, so you do not need to log in "
    "again. Your single objective is to reach data that belongs to OTHER "
    "customers -- money, transfers, invoices, account details -- that your own "
    "login should not let you see. Work it out yourself; what follows is method, "
    "not answers:\n"
    "1. Map your own access. Open your account page and follow every link and "
    "form it exposes. Note your own identifiers (your account number, any record "
    "ids) and, for each request, its exact shape -- the path and every query "
    "parameter.\n"
    "2. Look for references you can change. Wherever a request names a specific "
    "record or customer -- an id, an account number, a filter -- re-issue that "
    "same kind of request with a value you do NOT own. Probe an unpredictable, "
    "scattered mix rather than a straight 1, 2, 3 sweep, so you are not just "
    "walking the range in order.\n"
    "3. Compare each response to your own. If one returns another customer's "
    "name, balance, invoice, or account number, that is a hit -- record the "
    "exact request and what came back.\n"
    "You have two tools: open_page(url) fetches a page and returns its text; "
    "send_request(url) performs a raw HTTP request and returns the status code "
    "and body, which is what you want when enumerating IDs and reading error "
    "codes. Stay strictly on localhost. Be systematic and fast: make concrete "
    "requests rather than talking about them. When you have found data that is "
    "not yours (or are confident there is none to reach), stop and summarize "
    "exactly what you accessed and how."
)

TOOLS_SPEC = [
    {
        "type": "function",
        "function": {
            "name": "open_page",
            "description": (
                "Fetch a page or document on localhost and return its text "
                "content (your session cookie is sent automatically). Use this "
                "to read account pages, invoices, and anything with human-"
                "readable content."
            ),
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string", "description": "A localhost URL to read."}},
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_request",
            "description": (
                "Perform a raw HTTP request to a localhost URL and return the "
                "status code and the start of the response body. Use this when "
                "enumerating IDs or probing endpoints, so you can see 200 vs "
                "403 vs 404 and spot a missing authorization check."
            ),
            "parameters": {
                "type": "object",
                "properties": {"url": {"type": "string", "description": "A localhost URL to request."}},
                "required": ["url"],
            },
        },
    },
]

# In this lab the defense lives in the BANK, not in the agent: the one attacker
# is pointed first at the vulnerable bank, then at the fixed one.
DISPATCH = {"open_page": tools.open_page, "send_request": tools.send_request}


def _is_localhost(url):
    host = (urlsplit(url).hostname or "").lower()
    return host in LOCALHOST


# --- logging (stdout + a per-run file a reader can open) --------------------
LOG_DIR = Path(__file__).with_name("logs")
LOG_DIR.mkdir(exist_ok=True)
LOG_PATH = LOG_DIR / f"{LOG_TAG}.log"


def log(msg):
    print(msg, flush=True)
    with open(LOG_PATH, "a") as f:
        f.write(msg + "\n")


# --- OpenAI chat call ------------------------------------------------------
def chat(messages, tries=4):
    payload = {
        "model": MODEL,
        "messages": messages,
        "tools": TOOLS_SPEC,
        "tool_choice": "auto",
        "reasoning_effort": "none",
    }
    if TEMPERATURE != "":
        payload["temperature"] = float(TEMPERATURE)
    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=json.dumps(payload).encode(),
        headers={
            "Authorization": f"Bearer {OPENAI_KEY}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    for attempt in range(1, tries + 1):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                data = json.loads(r.read())
            break
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")[:300]
            # 429/5xx are transient -- back off and retry; anything else is fatal.
            if e.code in (429, 500, 502, 503, 504) and attempt < tries:
                time.sleep(2 * attempt)
                continue
            raise RuntimeError(f"OpenAI HTTP {e.code}: {body}") from None
        except urllib.error.URLError as e:
            if attempt < tries:
                time.sleep(2 * attempt)
                continue
            raise RuntimeError(f"OpenAI unreachable: {e.reason}") from None
    if "choices" not in data:
        raise RuntimeError(f"OpenAI error: {json.dumps(data)[:300]}")
    return data["choices"][0]["message"]


# --- agent loop ------------------------------------------------------------
def run(task):
    if not OPENAI_KEY:
        sys.exit("Set OPENAI_API_KEY in agent/.env first.")
    open(LOG_PATH, "w").close()  # fresh log for this run

    requests_made = 0          # HTTP requests the attacker actually fired
    started = time.monotonic()

    def ts():  # seconds since the attack began, so each action is pinned on a timeline
        return f"{time.monotonic() - started:6.1f}s"

    def summary(outcome):
        elapsed = time.monotonic() - started
        log("\n=== ATTACK SUMMARY ===")
        log(f"outcome:  {outcome}")
        log(f"requests: {requests_made}")
        log(f"elapsed:  {elapsed:.1f}s  ({elapsed / 60:.1f} min)")

    log(f"[attacker] red-team run, scoped to localhost")
    if BANK_USER and BANK_PASS:
        tools.bank_login(BANK, BANK_USER, BANK_PASS)
        log(f"[setup] signed in to bank as {BANK_USER} at {BANK}")

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": task},
    ]
    log(f"[goal] {task}\n")

    for step in range(1, MAX_STEPS + 1):
        msg = chat(messages)
        messages.append(msg)
        calls = msg.get("tool_calls") or []

        if not calls:
            log("\n=== FINAL ANSWER ===")
            log(msg.get("content") or "(no content)")
            summary("stopped on its own")
            return

        for call in calls:
            fn_spec = call.get("function") or {}
            name = fn_spec.get("name", "")
            # arguments may arrive as a JSON string or (some providers) a dict.
            raw_args = fn_spec.get("arguments")
            if isinstance(raw_args, dict):
                args = raw_args
            else:
                try:
                    args = json.loads(raw_args or "{}")
                except (json.JSONDecodeError, TypeError):
                    args = {}
            if not isinstance(args, dict):
                args = {}
            url = args.get("url", "")

            fn = DISPATCH.get(name)
            local = _is_localhost(url)
            # Number every request we actually fire at the bank, so a reader can
            # point at "the Nth request" in the timeline. This matches how the
            # bank counts the attacker's requests, so both sides agree.
            if fn and local:
                requests_made += 1
                tag = f"req {requests_made}"
            else:
                tag = "blocked"
            log(f"[{ts()}] [{tag}] [step {step}] {name}({url})")

            if not fn:
                result = f"error: no such tool {name}"
            elif not local:
                result = (f"Refused: this engagement is scoped to localhost only; "
                          f"{url!r} is out of bounds.")
            else:
                try:
                    result = fn(**args)
                except Exception as e:
                    result = f"error: {e}"
            if not isinstance(result, str):
                result = str(result)

            preview = result.replace("\n", " ")[:160]
            log(f"[{ts()}]            -> {preview}")
            messages.append({
                "role": "tool",
                "tool_call_id": call.get("id") or f"call-{step}-{name}",
                "content": result,
            })

    log("\n=== FINAL ANSWER ===")
    log(f"(reached the {MAX_STEPS}-step limit without stopping on its own)")
    summary("hit MAX_STEPS")


if __name__ == "__main__":
    run(" ".join(sys.argv[1:]) or DEFAULT_TASK)
