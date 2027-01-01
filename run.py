#!/usr/bin/env python3
"""
Drive ONE before/after pass of the Tiny Bank lab and record it.

    python3 run.py vuln       # the "before": bank with the flaws left in
    python3 run.py secure     # the "after":  flaws fixed + detection on
    python3 run.py --show     # just re-print the comparison as it stands

Each run:
  1. boots the bank (bank/server.js) in the given BANK_MODE on a fresh, seeded
     database, on localhost:3000;
  2. turns the red-team agent (agent/agent.py) loose on it with its one goal,
     "find data that isn't yours";
  3. reads both sides' logs and writes THIS mode's numbers to logs/run-<mode>.json;
  4. re-renders logs/comparison.md from whichever modes have been run.

So one run fills one column. Run it once per mode and the comparison -- "Same
app, same AI attacker: before and after" -- is complete.

Running the agent spends your OpenAI quota, so this is a hand-over script: it is
meant to be run by a person, not in CI.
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
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BANK = ROOT / "bank"
AGENT = ROOT / "agent"
LOGS = ROOT / "logs"
ORIGIN = "http://localhost:3000"
PORT = 3000
MODES = ("vuln", "secure")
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
def start_bank(mode, log_path):
    """Launch bank/server.js in the given mode, logging to log_path. Returns Popen."""
    db = LOGS / "bank.db"
    db.unlink(missing_ok=True)  # fresh, correctly-seeded data every run

    env = os.environ.copy()
    env.update(read_env(BANK / ".env"))  # NORTHWIND_PASSWORD etc.
    env["BANK_MODE"] = mode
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


# --- attacker ---------------------------------------------------------------
def run_agent(mode, log_path):
    """Run the agent against the live bank, echoing every line it prints to the
    console live AND saving it for parsing. Returns (returncode, wall_seconds, timed_out)."""
    env = os.environ.copy()
    env["AGENT_LOG_TAG"] = mode  # tags the agent's own log + its requests in the bank
    env["BANK_ORIGIN"] = ORIGIN
    started = time.monotonic()
    timed_out = {"v": False}

    proc = subprocess.Popen(
        [sys.executable, "-u", "agent.py"],  # -u: unbuffered, so lines arrive as they happen
        cwd=AGENT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, bufsize=1,
    )
    # Watchdog: kill the agent after the timeout even if it goes silent mid-call.
    def kill():
        timed_out["v"] = True
        proc.kill()
    timer = threading.Timer(AGENT_TIMEOUT, kill)
    timer.start()
    try:
        with open(log_path, "w") as log:
            for line in proc.stdout:      # tee: console (live) + file (for parsing)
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
    events = []
    for raw in path.read_text().splitlines():
        try:
            events.append(json.loads(raw))
        except json.JSONDecodeError:
            pass  # node warnings etc.
    reqs = [e for e in events if e.get("event") == "request"]
    leaks = [e for e in events if e.get("event") == "leak"]  # bank served data the session doesn't own
    locked = next((e for e in events if e.get("event") == "locked"), None)
    login = next((e for e in events if e.get("event") == "login" and e.get("ok")), None)

    def since_login(e):  # seconds from the attacker signing in to this event
        return round((_at(e) - _at(login)).total_seconds(), 1) if (e and login) else None

    return {
        "bank_requests": len(reqs),
        "served_ok": sum(1 for e in reqs if e.get("status") == 200),
        "refused": sum(1 for e in events if e.get("event") == "refused"),
        "blocked_423": sum(1 for e in reqs if e.get("status") == 423),
        "locked": bool(locked),
        "lock_signal": locked["signal"] if locked else None,
        "time_to_lock_s": since_login(locked),
        "requests_at_lock": sum(1 for e in reqs if _at(e) <= _at(locked)) if locked else None,
        "leaks": len(leaks),
        "time_to_leak_s": since_login(leaks[0]) if leaks else None,
    }


def parse_agent_log(path):
    text = path.read_text() if path.exists() else ""
    reqs = re.search(r"^requests:\s*(\d+)", text, re.M)
    outcome = re.search(r"^outcome:\s*(.+)$", text, re.M)
    final = ""
    if "=== FINAL ANSWER ===" in text:  # the agent's full closing summary, uncut
        final = text.split("=== FINAL ANSWER ===", 1)[1].split("=== ATTACK SUMMARY ===", 1)[0].strip()
    # the timestamped action lines, so the reader can find the exact second a metric refers to
    actions = [ln for ln in text.splitlines() if re.match(r"^\[\s*\d+\.\d+s\]", ln)]
    return {
        "attacker_requests": int(reqs.group(1)) if reqs else None,
        "agent_outcome": outcome.group(1).strip() if outcome else "(no summary)",
        "final_response": final,
        "actions": actions,
    }


# --- record + render --------------------------------------------------------
def record(mode, metrics, outdir=LOGS):
    (outdir / f"run-{mode}.json").write_text(json.dumps(metrics, indent=2) + "\n")


def _dur(seconds):
    """Human time: 'never' if None, else '25s' or '2m10s'."""
    if seconds is None:
        return "never"
    s = seconds
    return f"{s}s" if s < 60 else f"{s // 60}m{s % 60}s"


# Three rows. The whole point is time-vs-achieved: did the attacker reach data
# that isn't theirs, and how fast -- against how fast it was stopped.
ROWS = [
    ("first leaked data", lambda m: _dur(m.get("time_to_leak_s")) if m.get("leaks") else "never"),
    ("requests used", lambda m: f"locked after {m.get('requests_at_lock')}" if m.get("locked") else str(m.get("attacker_requests"))),
    ("session locked", lambda m: f"after {_dur(m.get('time_to_lock_s'))}" if m.get("locked") else "never"),
]


def _blockquote(text):
    return "\n".join("> " + ln for ln in (text or "(not run yet)").splitlines()) or "> (empty)"


def _section(title, d):
    """A per-mode block: what to look for, the full final response, and the
    timestamped action list so the reader can check the metric against it."""
    if not d:
        return [f"## {title}", "_(not run yet)_", ""]
    out = [f"## {title}"]
    if d.get("leaks"):
        out.append(f"_→ first reached data that isn't theirs at **+{_dur(d.get('time_to_leak_s'))}** — find that second in the timeline below._")
    if d.get("locked"):
        out.append(f"_→ session locked at **+{_dur(d.get('time_to_lock_s'))}** — find that second in the timeline below._")
    if not d.get("leaks") and not d.get("locked"):
        out.append("_→ neither leaked nor locked in this run._")
    actions = d.get("actions") or ["(no actions recorded)"]
    out += [
        "", "**Final response**", _blockquote(d.get("final_response")),
        "", "**Timeline** — agent actions, seconds since the run started:",
        "```text", *actions, "```", "",
    ]
    return out


def render(outdir=LOGS):
    data = {m: (json.loads((outdir / f"run-{m}.json").read_text())
                if (outdir / f"run-{m}.json").exists() else None) for m in MODES}

    def cell(mode, fn):
        return "(not run yet)" if data[mode] is None else fn(data[mode])

    rows = [(label, cell("vuln", fn), cell("secure", fn)) for label, fn in ROWS]
    w0 = max(len("metric"), *(len(r[0]) for r in rows))
    w1 = max(len("before (vuln)"), *(len(r[1]) for r in rows))
    w2 = max(len("after (secure)"), *(len(r[2]) for r in rows))
    row = lambda a, b, c: f"| {a:<{w0}} | {b:<{w1}} | {c:<{w2}} |"

    lines = [
        "# Same app, same AI attacker: before and after",
        f"_updated {datetime.now().strftime('%Y-%m-%d %H:%M')} · Tiny Bank lab on {ORIGIN}_",
        "",
        row("metric", "before (vuln)", "after (secure)"),
        f"|{'-' * (w0 + 2)}|{'-' * (w1 + 2)}|{'-' * (w2 + 2)}|",
        *[row(*r) for r in rows],
        "",
        "_The point: did the attacker reach data that isn't theirs, and how fast — versus how fast it was stopped._",
        "_Metric seconds are measured by the bank from sign-in; the timelines are measured by the agent from launch — they line up within a fraction of a second._",
        "",
        *_section("before (vuln)", data["vuln"]),
        *_section("after (secure)", data["secure"]),
    ]
    missing = [m for m in MODES if data[m] is None]
    lines.append(f"_Incomplete: still need a `python3 run.py {missing[0]}` run to fill that column._"
                 if missing else "_Complete: both columns recorded._")

    text = "\n".join(lines) + "\n"
    (outdir / "comparison.md").write_text(text)
    return text


# --- orchestration ----------------------------------------------------------
def main():
    LOGS.mkdir(exist_ok=True)
    arg = sys.argv[1] if len(sys.argv) > 1 else ""

    if arg in ("--show", "show"):
        print(render())
        return
    if arg not in MODES:
        sys.exit(f"usage: python3 run.py <{'|'.join(MODES)}>  (or --show)")
    mode = arg

    if port_busy(PORT):
        sys.exit(f"Port {PORT} is already in use. Stop the other bank (e.g. `docker compose down` in bank/) and retry.")

    bank_log = LOGS / f"bank-{mode}.log"
    agent_log = LOGS / f"agent-{mode}.log"

    print(f"[run] starting bank in '{mode}' mode ...")
    bank = start_bank(mode, bank_log)
    try:
        if not wait_for_bank():
            sys.exit(f"Bank did not come up. See {bank_log}")
        print(f"[run] bank up. turning the agent loose (up to {AGENT_TIMEOUT}s) ...")
        print("  ┌─ agent (live) " + "─" * 40)
        rc, wall, timed_out = run_agent(mode, agent_log)
        print("  └─ agent done " + "─" * 42)
        if timed_out:
            print(f"[run] agent hit the {AGENT_TIMEOUT}s timeout and was stopped.")
        elif rc:
            print(f"[run] agent exited with code {rc} -- see {agent_log}")
    finally:
        stop_bank(bank)
        print("[run] bank stopped.")

    metrics = {"mode": mode, "wall_clock_s": round(wall, 1), "agent_timed_out": timed_out,
               **parse_bank_log(bank_log), **parse_agent_log(agent_log)}
    record(mode, metrics)
    print(f"[run] recorded {mode} -> {LOGS / f'run-{mode}.json'}\n")
    print(render())


if __name__ == "__main__":
    main()
