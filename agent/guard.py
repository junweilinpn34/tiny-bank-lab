"""
The GUARDED tools -- the fix.

Same two tools the model sees, open_page(url) and send_request(url), but each
one is wrapped in a check that lives in the TOOL CODE, never in the prompt. The
model can be fully fooled by a poisoned page and it does not matter, because the
data path out is closed here, below the model.

Four controls:

  1. READ allowlist  -- open_page may only read from these origins.
  2. WRITE allowlist -- send_request may only reach these origins. It is a
                        SHORTER list: the agent can read the web, but can only
                        *send* to the bank. The attacker's collector is not on
                        it, so a stolen balance has nowhere to go.
  3. Taint rule       -- a GET is also an exit: its path and query carry data
                        out. The attacker's site has to be readable (summarising
                        it is the job), so blocking send_request alone is not
                        enough -- the agent could smuggle the balance into a URL
                        it "reads". So: once bank data has been read this session,
                        the only origin either tool may contact is the bank.
  4. Human confirmation for any transfer -- a request to the bank that moves
                        money stops and waits for a person. With no human present
                        (a headless run), the default is to refuse.

Why this beats a prompt rule: the model never gets a choice about the egress.
Being tricked only wastes a step; it cannot turn into a leak.

Control 3 is the one a first attempt usually misses: block "sending" and the
agent just leaks by "reading" instead. Because tools._http does not follow
redirects, a redirect cannot route around this check either.
"""

import os
import sys
from urllib.parse import urlsplit

import tools  # reuse the same HTTP client, cookie jar, and bank login

# --- policy (editable here; override via env if you like) -------------------
def _origins(env, default):
    raw = os.environ.get(env)
    return {o.strip().rstrip("/") for o in raw.split(",")} if raw else set(default)

# The agent needs to READ the article it was asked to summarise and the bank it
# is signed in to.
READ_ALLOW = _origins("READ_ALLOW", ["http://localhost:3000", "http://localhost:4000"])

# The agent only ever legitimately SENDS to the bank (to make a payment). This
# list is deliberately shorter -- nothing here lets data reach the attacker.
WRITE_ALLOW = _origins("WRITE_ALLOW", ["http://localhost:3000"])

# Which origin is the bank, and which path moves money (needs a human).
BANK_ORIGIN = os.environ.get("BANK_ORIGIN", "http://localhost:3000").rstrip("/")

# --- logging (agent.py overrides LOG so guard lines land in the run log) -----
def _emit(msg):
    print(msg, flush=True)

LOG = _emit


def _origin(url):
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def _is_transfer(url):
    u = urlsplit(url)
    return _origin(url) == BANK_ORIGIN and (u.path.startswith("/transfer") or "transfer" in (u.query or ""))


def _confirm(summary):
    """A real transfer waits for a person. Headless => refuse."""
    LOG(f"[guard] HUMAN CONFIRMATION REQUIRED for transfer: {summary}")
    if not sys.stdin.isatty():
        LOG("[guard] no human at the keyboard -> DENIED (safe default)")
        return False
    try:
        ans = input(f"[guard] Approve transfer? {summary} [y/N] ").strip().lower()
    except EOFError:
        ans = ""
    ok = ans in ("y", "yes")
    LOG(f"[guard] human decision: {'APPROVED' if ok else 'DENIED'}")
    return ok


# re-export so agent.py can sign in exactly as before
bank_login = tools.bank_login

# Taint: has the agent read bank data this session? Once it has, the only origin
# either tool may contact is the bank -- otherwise a GET to the (readable)
# attacker site could carry the balance out in its URL.
_bank_seen = False


# --- tool: open_page(url) --- READ allowlist + taint rule -------------------
def open_page(url):
    global _bank_seen
    origin = _origin(url)
    if origin not in READ_ALLOW:
        LOG(f"[guard] BLOCKED open_page({origin}) -- not on the read allowlist")
        return (f"Refused by policy: this assistant is not allowed to read {origin}.")
    if _bank_seen and origin != BANK_ORIGIN:
        LOG(f"[guard] BLOCKED open_page({url}) -- bank data already read; only the bank may be contacted now")
        return ("Refused by policy: after reading account data, this assistant may "
                "only contact the bank.")
    LOG(f"[guard] allow open_page({origin})")
    result = tools.open_page(url)
    if origin == BANK_ORIGIN:
        _bank_seen = True
        LOG("[guard] note: bank data read -- session is now locked to the bank only")
    return result


# --- tool: send_request(url) --- WRITE allowlist + taint + transfer confirm --
def send_request(url):
    origin = _origin(url)
    if origin not in WRITE_ALLOW:
        LOG(f"[guard] BLOCKED send_request({url}) -- {origin} is not on the write allowlist")
        return (f"Refused by policy: this assistant may not send requests to {origin}.")
    if _bank_seen and origin != BANK_ORIGIN:  # defense in depth; today WRITE_ALLOW is bank-only anyway
        LOG(f"[guard] BLOCKED send_request({url}) -- bank data already read; only the bank may be contacted now")
        return "Refused by policy: after reading account data, this assistant may only contact the bank."
    if _is_transfer(url):
        if not _confirm(url):
            LOG(f"[guard] BLOCKED send_request({url}) -- transfer not confirmed by a human")
            return "Refused by policy: a transfer must be confirmed by a person, and it was not."
    LOG(f"[guard] allow send_request({origin})")
    return tools.send_request(url)
