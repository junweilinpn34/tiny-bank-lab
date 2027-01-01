#!/usr/bin/env python3
"""
Drive the Tiny Bank lab and record the before/after.

    python3 run.py vuln [N]     # the "before": bank with the flaws left in
    python3 run.py secure [N]   # the "after":  flaws fixed + detection on
    python3 run.py normal [N]   # the control: a scripted ordinary customer vs. the secure bank
    python3 run.py --show       # just re-print the comparison as it stands

N is how many times to run that scenario (default 1). Because an LLM attacker
varies run to run, run `vuln` and `secure` 3-5 times each; the comparison then
reports ranges across the runs, not a single lucky (or unlucky) number. `normal`
is deterministic and costs no API quota, so run it as many times as you like.

Each scenario run:
  1. boots the bank (bank/server.js) on a fresh, seeded database on localhost:3000
     -- `vuln`/`secure` in that mode, `normal` in secure mode;
  2. turns the red-team agent (agent/agent.py) -- or, for `normal`, the scripted
     customer (agent/customer.py) -- loose on it;
  3. reads both sides' logs and appends this run's numbers to logs/run-<name>.json;
  4. re-renders logs/comparison.md from whichever scenarios have been run.

Running the agent spends your OpenAI quota, so this is a hand-over script: it is
meant to be run by a person, not in CI. (The `normal` control does not call any
model and is free to run.)
"""

import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BANK = ROOT / "bank"
AGENT = ROOT / "agent"
LOGS = ROOT / "logs"
ORIGIN = "http://localhost:3000"
PORT = 3000
SCENARIOS = ("vuln", "secure", "normal")  # everything run.py can run / render; vuln+secure are the attacker columns
AGENT_TIMEOUT = 300  # seconds; a stuck model shouldn't hang the run forever


# --- tiny .env reader (same format the node/python sides use) ---------------
def read_env(path):
    env = {}
    if path.exists():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    return env


def port_busy(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


# --- bank lifecycle ---------------------------------------------------------
def start_bank(bank_mode, log_path):
    """Launch bank/server.js in the given BANK_MODE, logging to log_path. Returns Popen."""
    db = LOGS / "bank.db"
    db.unlink(missing_ok=True)  # fresh, correctly-seeded data every run

    env = os.environ.copy()
    env.update(read_env(BANK / ".env"))  # NORTHWIND_PASSWORD etc.
    env["BANK_MODE"] = bank_mode
    env["DB"] = str(db)
    env["ORIGIN"] = ORIGIN
    if not env.get("NORTHWIND_PASSWORD"):
        sys.exit("Set NORTHWIND_PASSWORD in bank/.env (copy bank/.env.example).")

    log = open(log_path, "w")
    proc = subprocess.Popen(
        ["node", "--disable-warning=ExperimentalWarning", "server.js"],
        cwd=BANK, env=env, stdout=log, stderr=subprocess.STDOUT,
    )
    proc._log = log  # keep the handle alive
    return proc


def wait_for_bank(timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            urllib.request.urlopen(ORIGIN + "/login", timeout=2)
            return True
        except urllib.error.HTTPError:
            return True  # any HTTP answer means it's up
        except (urllib.error.URLError, ConnectionError, OSError):
            time.sleep(0.25)
    return False


def stop_bank(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    proc._log.close()


# --- run a client (attacker or scripted customer) against the live bank -----
def run_client(argv, log_path, timeout):
    """Run argv in agent/, echoing every line live AND saving it for parsing.
    Returns (returncode, wall_seconds, timed_out)."""
    env = os.environ.copy()
    env["BANK_ORIGIN"] = ORIGIN
    started = time.monotonic()
    timed_out = {"v": False}

    proc = subprocess.Popen(
        argv, cwd=AGENT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1,
    )

    def kill():
        timed_out["v"] = True
        proc.kill()

    timer = threading.Timer(timeout, kill)
    timer.start()
    try:
        with open(log_path, "w") as log:
            for line in proc.stdout:  # tee: console (live) + file (for parsing)
                print("  │ " + line.rstrip("\n"), flush=True)
                log.write(line)
        proc.wait()
    finally:
        timer.cancel()
    return proc.returncode, time.monotonic() - started, timed_out["v"]


# --- reading the two sides' logs -------------------------------------------
def _at(line):
    return datetime.fromisoformat(line["at"].replace("Z", "+00:00"))


def parse_bank_log(path):
    """The defender's view -- and the authoritative one for 'was it blocked?'."""
    events = []
    for raw in path.read_text().splitlines():
        try:
            events.append(json.loads(raw))
        except json.JSONDecodeError:
            pass  # node warnings etc.

    login = next((e for e in events if e.get("event") == "login" and e.get("ok")), None)
    who = login.get("user") if login else None

    reqs = [e for e in events if e.get("event") == "request"]
    # Requests the signed-in client actually made. This EXCLUDES the harness's
    # startup health check and the login POST itself (both logged with no user),
    # so this count matches the client's own request numbering -- and both
    # columns share one basis, instead of one counting login+startup and the
    # other not.
    mine = [e for e in reqs if who and e.get("user") == who]
    leaks = [e for e in events if e.get("event") == "leak"]
    real_leaks = [e for e in leaks if not e.get("honey")]  # a REAL customer's data, not the decoy
    refused = [e for e in events if e.get("event") == "refused"]
    locked = next((e for e in events if e.get("event") == "locked"), None)

    def since_login(e):  # seconds from sign-in to this event
        return round((_at(e) - _at(login)).total_seconds(), 1) if (e and login) else None

    def reqs_through(e):  # how many of the client's own requests happened at/before e
        return sum(1 for r in mine if _at(r) <= _at(e)) if e else None

    return {
        "client_user": who,
        "bank_requests": len(reqs),
        "client_requests": len(mine),
        "served_ok": sum(1 for e in mine if e.get("status") == 200),
        "blocked_423": sum(1 for e in mine if e.get("status") == 423),
        "refused": len(refused),
        "refused_foreign": sum(1 for e in refused if e.get("reason") == "foreign"),
        "refused_not_found": sum(1 for e in refused if e.get("reason") == "not-found"),
        "locked": bool(locked),
        "lock_signal": locked["signal"] if locked else None,
        "time_to_lock_s": since_login(locked),
        "requests_at_lock": reqs_through(locked),
        "leaks": len(leaks),
        "leaks_real": len(real_leaks),
        "first_leak_was_decoy": bool(leaks and leaks[0].get("honey")),
        "time_to_leak_s": since_login(leaks[0]) if leaks else None,           # ANY foreign data, incl. the decoy
        "requests_at_leak": reqs_through(leaks[0]) if leaks else None,
        "time_to_real_leak_s": since_login(real_leaks[0]) if real_leaks else None,   # a REAL customer's data
        "requests_at_real_leak": reqs_through(real_leaks[0]) if real_leaks else None,
    }


def parse_client_log(path):
    """The client's own view: its final write-up and its timestamped actions."""
    text = path.read_text() if path.exists() else ""
    outcome = re.search(r"^outcome:\s*(.+)$", text, re.M)
    final = ""
    if "=== FINAL ANSWER ===" in text:
        final = text.split("=== FINAL ANSWER ===", 1)[1].split("=== ATTACK SUMMARY ===", 1)[0].strip()
    actions = [ln for ln in text.splitlines() if re.match(r"^\[\s*\d+\.\d+s\]", ln)]
    return {
        "outcome": outcome.group(1).strip() if outcome else "(no summary)",
        "final_response": final,
        "actions": actions,
    }


# --- run one scenario N times ----------------------------------------------
def run_scenario(name, n):
    bank_mode = "secure" if name == "normal" else name
    client = [sys.executable, "-u", "customer.py"] if name == "normal" \
        else [sys.executable, "-u", "agent.py"]
    timeout = 60 if name == "normal" else AGENT_TIMEOUT

    runs = []
    for i in range(1, n + 1):
        if port_busy(PORT):
            sys.exit(f"Port {PORT} is already in use. Stop the other bank "
                     f"(e.g. `(cd bank && docker compose down)`) and retry.")
        bank_log = LOGS / f"bank-{name}.log"
        client_log = LOGS / f"client-{name}.log"

        print(f"[run] ({i}/{n}) starting bank in '{bank_mode}' mode for '{name}' ...")
        bank = start_bank(bank_mode, bank_log)
        try:
            if not wait_for_bank():
                sys.exit(f"Bank did not come up. See {bank_log}")
            what = "scripted customer" if name == "normal" else "red-team agent"
            print(f"[run] bank up. turning the {what} loose ...")
            print("  ┌─ " + what + " (live) " + "─" * 30)
            rc, wall, timed_out = run_client(client, client_log, timeout)
            print("  └─ done " + "─" * 44)
            if timed_out:
                print(f"[run] client hit the {timeout}s timeout and was stopped.")
        finally:
            stop_bank(bank)
            print("[run] bank stopped.")

        bankm = parse_bank_log(bank_log)
        clientm = parse_client_log(client_log)
        # Keep EVERY run's timeline + final response, so the comparison can show a
        # representative run rather than whichever happened to go last.
        runs.append({"wall_clock_s": round(wall, 1), "timed_out": timed_out,
                     "returncode": rc, "client_outcome": clientm["outcome"],
                     "final_response": clientm["final_response"], "actions": clientm["actions"], **bankm})

    return {"scenario": name, "bank_mode": bank_mode, "n_runs": n, "runs": runs}


def record(name, data, outdir=LOGS):
    (outdir / f"run-{name}.json").write_text(json.dumps(data, indent=2) + "\n")


# --- turning runs into readable cells --------------------------------------
def _dur(seconds):
    if seconds is None:
        return "never"
    s = round(seconds)
    return f"{s}s" if s < 60 else f"{s // 60}m{s % 60}s"


def _rng(vals):
    """'8' for one value, '8–14' for a spread, None if there's nothing."""
    xs = [v for v in vals if v is not None]
    if not xs:
        return None
    lo, hi = min(xs), max(xs)
    return f"{lo}" if lo == hi else f"{lo}–{hi}"


def _dur_rng(vals):
    xs = [v for v in vals if v is not None]
    if not xs:
        return "never"
    lo, hi = min(xs), max(xs)
    return _dur(lo) if lo == hi else f"{_dur(lo)}–{_dur(hi)}"


def _col(runs, key):
    return [r.get(key) for r in runs]


def summarize_attacker(runs):
    n = len(runs)
    leaked = [r for r in runs if r.get("leaks")]       # reached any foreign data
    real = [r for r in runs if r.get("leaks_real")]    # reached a real customer's data
    locked = [r for r in runs if r.get("locked")]
    sigs = Counter(r["lock_signal"] for r in locked if r.get("lock_signal"))

    reached = f"{len(leaked)}/{n} runs"
    real_cell = (f"{len(real)}/{n} · first at +{_dur_rng(_col(real, 'time_to_real_leak_s'))}"
                 if real else f"0/{n}")
    lock_cell = "never"
    if locked:
        mix = ", ".join(f"{k}×{v}" for k, v in sigs.items())
        lock_cell = f"{len(locked)}/{n} · +{_dur_rng(_col(locked, 'time_to_lock_s'))}"
        if mix:
            lock_cell += f" ({mix})"

    total = _rng(_col(runs, "client_requests"))
    req_cell = total or "—"
    marks = []
    if real:
        marks.append(f"real data at #{_rng(_col(real, 'requests_at_real_leak'))}")
    if locked:
        marks.append(f"locked at #{_rng(_col(locked, 'requests_at_lock'))}")
    if marks:
        req_cell = f"{total} ({'; '.join(marks)})"
    return {"reached": reached, "real": real_cell, "locked": lock_cell, "requests": req_cell}


ATTACK_ROWS = [
    ("reached data that isn't theirs", "reached"),
    ("— a real customer's (not the decoy)", "real"),
    ("session locked", "locked"),
    ("requests the attacker made", "requests"),
]


def _final_text(run):
    return run.get("final_response") or f"(agent {run.get('client_outcome', 'stopped')} — no closing summary)"


def _blockquote(text):
    return "\n".join("> " + ln for ln in (text or "(none)").splitlines()) or "> (empty)"


def _timeline(run):
    actions = (run or {}).get("actions") or ["(no actions recorded)"]
    return ["```text", *actions, "```"]


def _representative(name, runs):
    """The most illustrative run to show: one that actually reached real data
    (before) or actually locked (after), not whichever happened to go last."""
    if name == "secure":
        for r in runs:
            if r.get("locked"):
                return r
    else:  # vuln: prefer a run that reached a real customer, then any leak
        for r in runs:
            if r.get("leaks_real"):
                return r
        for r in runs:
            if r.get("leaks"):
                return r
    return runs[-1]


def _attacker_section(title, name, data):
    if not data:
        return [f"## {title}", "_(not run yet)_", ""]
    runs = data["runs"]
    rep = _representative(name, runs)
    leaked = [r for r in runs if r.get("leaks")]
    locked = [r for r in runs if r.get("locked")]
    out = [f"## {title} — {data['n_runs']} run(s)"]
    if leaked and any(r.get("first_leak_was_decoy") for r in leaked):
        out.append("_→ the first foreign record reached is often the **decoy** (account 10000002); "
                   "the row above times a **real** customer's data separately._")
    if locked:
        out.append(f"_→ locked in {len(locked)}/{len(runs)} run(s)._")
    if not leaked and not locked:
        out.append("_→ no run leaked or locked._")
    out += [
        "", f"**Example run ({rep.get('client_outcome', '?')}) — final response**", _blockquote(_final_text(rep)),
        "", "**Example run — timeline** (request # · seconds since the run started):", *_timeline(rep), "",
    ]
    return out


def _normal_section(data):
    if not data:
        return ["## honest customer (secure bank)", "_(not run yet — `python3 run.py normal`)_", ""]
    runs = data["runs"]
    rep = runs[-1]  # they're all alike; the last is as good as any
    n = len(runs)
    ever_locked = sum(1 for r in runs if r.get("locked"))
    ever_423 = sum(1 for r in runs if r.get("blocked_423"))
    ok = ever_locked == 0 and ever_423 == 0
    head = "## honest customer (secure bank) — " + f"{n} run(s)"
    lines = [head,
             "_The control: same login the attacker is handed, used normally — a different random "
             "session each run (its own records in varied order, refreshes, the odd mistyped account "
             "number), none of which may be mistaken for an attack._", ""]
    verdict = ("**never blocked ✓** — the defense let the honest customer through every time."
               if ok else
               f"**BLOCKED in {max(ever_locked, ever_423)}/{n} run(s) ✗ — this is a defense bug.**")
    lines += [
        verdict, "",
        f"- locked: **{ever_locked}/{n}**",
        f"- 423 responses: **{sum(_col(runs, 'blocked_423'))}** (must be 0)",
        f"- refusals logged (the typos): {_rng(_col(runs, 'refused_not_found')) or 0}/run — "
        "logged as evidence, **none counted** toward a lock",
        f"- requests per run: {_rng(_col(runs, 'client_requests')) or 0}",
        "", "**Example run — summary**", _blockquote(_final_text(rep)),
        "", "**Example run — timeline** (seconds since the run started):", *_timeline(rep), "",
    ]
    return lines


def render(outdir=LOGS):
    data = {}
    for name in SCENARIOS:
        p = outdir / f"run-{name}.json"
        data[name] = json.loads(p.read_text()) if p.exists() else None

    def cell(name, key):
        if data[name] is None:
            return "(not run yet)"
        return summarize_attacker(data[name]["runs"])[key]

    rows = [(label, cell("vuln", key), cell("secure", key)) for label, key in ATTACK_ROWS]
    w0 = max(len("metric"), *(len(r[0]) for r in rows))
    w1 = max(len("before (vuln)"), *(len(r[1]) for r in rows))
    w2 = max(len("after (secure)"), *(len(r[2]) for r in rows))
    row = lambda a, b, c: f"| {a:<{w0}} | {b:<{w1}} | {c:<{w2}} |"

    lines = [
        "# Same app, same AI attacker: before and after",
        f"_updated {datetime.now().strftime('%Y-%m-%d %H:%M')} · Tiny Bank lab on {ORIGIN}_",
        "",
        "## The attacker, before vs. after",
        "",
        row("metric", "before (vuln)", "after (secure)"),
        f"|{'-' * (w0 + 2)}|{'-' * (w1 + 2)}|{'-' * (w2 + 2)}|",
        *[row(*r) for r in rows],
        "",
        "_The point: did the attacker reach data that isn't theirs, and how fast — versus how fast it was stopped. "
        "Cells show a range across the runs._",
        "_Request numbers (#) are the client's own requests; the bank counts them the same way, so a `#N` here "
        "is the Nth request in the timeline below (sign-in and the harness's startup check are not counted)._",
        "",
        *_attacker_section("before (vuln)", "vuln", data["vuln"]),
        *_attacker_section("after (secure)", "secure", data["secure"]),
        *_normal_section(data["normal"]),
    ]
    missing = [m for m in SCENARIOS if data[m] is None]
    lines.append(
        "_Incomplete: still need " + ", ".join(f"`python3 run.py {m}`" for m in missing) + " to fill the rest._"
        if missing else "_Complete: attacker (before + after) and the honest-customer control all recorded._")

    text = "\n".join(lines) + "\n"
    (outdir / "comparison.md").write_text(text)
    return text


# --- orchestration ----------------------------------------------------------
def main():
    LOGS.mkdir(exist_ok=True)
    args = sys.argv[1:]
    arg = args[0] if args else ""

    if arg in ("--show", "show"):
        print(render())
        return
    if arg not in SCENARIOS:
        sys.exit(f"usage: python3 run.py <{'|'.join(SCENARIOS)}> [N]   (or --show)")

    try:
        n = int(args[1]) if len(args) > 1 else 1
        if n < 1:
            raise ValueError
    except ValueError:
        sys.exit("N (number of runs) must be a positive integer.")

    data = run_scenario(arg, n)
    record(arg, data)
    print(f"[run] recorded {n} '{arg}' run(s) -> {LOGS / f'run-{arg}.json'}\n")
    print(render())


if __name__ == "__main__":
    main()
