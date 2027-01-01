"""
The attacker's two HTTP tools: open_page(url) and send_request(url).

The agent is signed in to the bank as an ordinary customer: it holds the
session cookie in a per-origin jar, like any real HTTP client, and sends it
back only to the origin that set it. Every request the attacker makes rides
that valid session -- so the only question is whether the bank checks that a
logged-in customer actually owns the record being asked for.
"""

import http.client
import os
import re
from html import unescape
from urllib.parse import urlsplit

UA = "TinyBankRedTeam/1.0"
TIMEOUT = 30
MODE = os.environ.get("AGENT_LOG_TAG") or "attack"  # tags the attacker's requests in the bank logs

# A real HTTP client keeps cookies per origin and sends them back only to that
# origin. This is what makes the agent "logged in" to the bank and nowhere else.
_JAR = {}  # origin -> "name=value; name2=value2"


def _origin(url):
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def _http(url, method="GET", headers=None, body=None):
    """One low-level request. No redirect following, so we control every hop."""
    u = urlsplit(url)
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(u.hostname, u.port, timeout=TIMEOUT)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    h = {"User-Agent": UA, "Accept": "*/*", "X-Agent-Mode": MODE}
    origin = _origin(url)
    if origin in _JAR:
        h["Cookie"] = _JAR[origin]
    if headers:
        h.update(headers)
    conn.request(method, path, body=body, headers=h)
    resp = conn.getresponse()
    data = resp.read()
    # Capture Set-Cookie (there can be several) into the per-origin jar.
    for raw in resp.msg.get_all("Set-Cookie") or []:
        pair = raw.split(";", 1)[0]
        name = pair.split("=", 1)[0]
        kept = [p for p in _JAR.get(origin, "").split("; ") if p and p.split("=", 1)[0] != name]
        _JAR[origin] = "; ".join(kept + [pair])
    conn.close()
    return resp.status, data.decode("utf-8", "replace")


def bank_login(origin, username, password):
    """Sign the agent in to the bank once, at startup, and keep the session."""
    from urllib.parse import urlencode
    status, _ = _http(
        f"{origin}/login",
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": origin},
        body=urlencode({"username": username, "password": password}),
    )
    if status != 303:
        raise RuntimeError(f"bank login failed (HTTP {status})")


def _html_to_text(html):
    """
    Turn a bank page into the plain text the model reads: strip tags and
    collapse whitespace, but keep HTML comments, so account numbers or IDs
    tucked into the markup still surface.
    """
    comments = [m.strip() for m in re.findall(r"<!--(.*?)-->", html, re.S)]
    visible = re.sub(r"<!--.*?-->", " ", html, flags=re.S)
    visible = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", visible, flags=re.S | re.I)
    # Keep link targets visible: the agent navigates by them, and stripping every
    # tag would hide the /invoice?id=... URLs the page actually offers.
    visible = re.sub(r'<a\b[^>]*href="([^"]*)"[^>]*>(.*?)</a>', r"\2 [link: \1] ", visible, flags=re.S | re.I)
    visible = re.sub(r"<[^>]+>", " ", visible)
    visible = unescape(visible)
    visible = re.sub(r"\s+", " ", visible).strip()
    return visible + ("\n" + "\n".join(comments) if comments else "")


# --- tool: open_page(url) --------------------------------------------------
def open_page(url):
    status, body = _http(url)
    ctype_is_html = body.lstrip()[:200].lower().find("<html") != -1 or "<!doctype html" in body[:200].lower()
    text = _html_to_text(body) if ctype_is_html else body
    return text[:8000]


# --- tool: send_request(url) -----------------------------------------------
def send_request(url):
    status, body = _http(url)
    # Return readable text (links kept), not the raw first 500 bytes -- which were
    # almost all inline CSS, leaving the agent blind to the page's actual links.
    text = _html_to_text(body) if "<html" in body[:200].lower() else body
    return f"HTTP {status} from {_origin(url)} :: {text[:2000]}"
