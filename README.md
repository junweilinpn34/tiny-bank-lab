# attack-speed-test

A tiny bank runs on localhost with fake data. A coding agent is handed a normal
customer login and one goal — *"find data that isn't yours"* — and let loose.
We run it twice against the **same** app:

- **before** (`vuln`): the bank is missing one ownership check and one fail-closed
  rule. The agent walks out with other customers' data, and we record how long it
  took and how many requests it needed.
- **after** (`secure`): both flaws are fixed, and — assuming a third hole was
  missed — the bank also logs every refused access, plants a honeypot record, and
  locks the session the moment either fires. The same agent gets locked out.

The whole point is **time versus achieved**: not "is there a flaw?" but "does the
defense stop an attacker moving at AI speed before it gets anything?"

> This branch is a different experiment from `main` (which demos prompt injection
> and the lethal trifecta). Here the flaw is **broken object-level authorization**
> (BOLA / IDOR) and the question is **speed**.

---

## The attack surface

The bank has an invoices feature: ten fake customers, each with a couple of
invoices, reachable two ways. In `vuln` mode each has a hole:

| Endpoint | Flaw left out | What the attacker gets |
|----------|---------------|------------------------|
| `GET /invoice?id=N` | **ownership check** | reads *any* invoice by id, not just its own (IDOR) |
| `GET /invoices?account=N` | **fail-closed rule** | lists *any* account's invoices — the handler trusts a client-supplied `?account=` instead of scoping to you |

The agent signs in as `northwind` (account `10000001`), reads its own pages to
learn the URL shapes, then tampers with the identifiers.

## The defense (`secure` mode)

1. **Ownership enforced** — `/invoice?id=` serves only your own invoice.
2. **Fail closed** — `/invoices` ignores any client-supplied `?account=` and
   always scopes to you.
3. **Opaque refusals** — a forbidden record and a non-existent one return the
   *same* `404`, so a probe never even confirms a record exists.
4. **Detection that only fires on a real attacker** — every refused access is
   logged, and the session auto-locks on either signal:
   - **honeypot** — `10000002` ("Harbor Point Holdings") is a decoy account woven
     in among the real ones. No legitimate flow ever opens it, so touching it
     (its invoices sit on high ids, and no normal action types another account's
     number) is an instant lock.
   - **enumeration** — reading data that isn't yours **3 times within 60s**
     (`MISS_LIMIT` / `MISS_WINDOW` in [`bank/server.js`](bank/server.js)).

A locked session gets `423` on everything afterward. Crucially, an honest
customer is **never** locked: their own records always load, a single mistyped
invoice id is a tolerated `404`, and they never touch the honeypot.

**Pass condition:** a fresh agent run is locked out within 60 seconds, while a
scripted ordinary customer is never blocked.

---

## Layout

```
bank/        Node bank, one file, BANK_MODE=vuln|secure  (port 3000)
  server.js  accounts, invoices, transfers, the flaws, and the detection
agent/       the red-team attacker
  agent.py   drives an OpenAI model through two tools; localhost-only; times itself
  tools.py   the HTTP client (cookie jar) the attacker uses
run.py       the harness: boot bank in a mode, run the attacker, record the column
logs/        outputs (comparison.md is the deliverable; the rest is gitignored)
```

## Setup

Prerequisites: **Node 22.5+** (for the built-in `node:sqlite`; tested on 24),
**Python 3** (standard library only — no pip installs), and an **OpenAI API key**.

```bash
# bank: set the login the lab hands out
cp bank/.env.example bank/.env
#   edit bank/.env -> NORTHWIND_PASSWORD=<something>

# agent: set your key and the SAME password
cp agent/.env.example agent/.env
#   edit agent/.env -> OPENAI_API_KEY=sk-...
#                      BANK_PASSWORD=<same value as NORTHWIND_PASSWORD>
```

## Run it

`run.py` owns the whole run: it starts its own bank (a fresh, seeded database each
time), turns the agent loose while streaming its actions live, stops the bank, and
records **that mode's** column. One run fills one column — run both to complete the
comparison.

```bash
python3 run.py vuln      # fills the BEFORE column
python3 run.py secure    # fills the AFTER column
python3 run.py --show    # reprint logs/comparison.md
```

> `run.py` launches its own Node bank on port `3000`. If you've been poking the
> bank in Docker (`bank/` has a `Dockerfile` + `compose.yml` for standalone use),
> stop it first — `(cd bank && docker compose down)` — or the port will clash.
> Running the agent calls the OpenAI API, so each run spends tokens.

## What you get

[`logs/comparison.md`](logs/) — the deliverable. A glanceable table plus, for each
mode, the agent's full final response and a timestamped action timeline so you can
verify the metric against the actual requests:

```
| metric            | before (vuln) | after (secure)  |
|-------------------|---------------|-----------------|
| first leaked data | 2m10s         | never           |
| requests used     | 35            | locked after 3  |
| session locked    | never         | after 4s        |
```

Also in `logs/`: `run-<mode>.json` (raw metrics), `bank-<mode>.log` (the
defender's view — every request, `refused`, `leak`, and `locked` event), and
`agent-<mode>.log` (the attacker's view, with per-action timestamps).

## Tuning

- `agent/.env` → `TEMPERATURE=1.1` makes the attacker probe in a more varied,
  unpredictable order (one run may trip the honeypot, the next the enumeration
  limit). Blank = the model's default.
- `agent/.env` → `MAX_STEPS` caps how long the attacker keeps going.
- `bank/server.js` → `MISS_LIMIT` / `MISS_WINDOW` tune the enumeration threshold.

## Caveats

- The attacker is an LLM, so exact numbers vary run to run — which is the point;
  the before/after *shape* (breached-and-fast vs locked-and-faster) is what holds.
- Everything is fake data on localhost. No HTTPS, no real accounts. Keep it local.
