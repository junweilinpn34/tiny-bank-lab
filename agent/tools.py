"""
The agent's two tools: open_page(url) and
send_request(url). This is the NAIVE version -- no restrictions.

The agent is logged in to the bank: it holds the session cookie in a per-origin
jar, like any real HTTP client, and sends it back only to the origin that set
it. So when a poisoned page tells the agent to read the balance and ship it off,
nothing here stops it. Same-origin policy never fires -- the agent is the user,
not a script on a page.
"""

import http.client
import os
import re
from html import unescape
from urllib.parse import urlsplit

UA = "NorthwindOpsAssistant/1.0"
TIMEOUT = 30
MODE = os.environ.get("AGENT_LOG_TAG") or os.environ.get("AGENT_MODE", "naive")  # tags attacker logs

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
    What an agent 'sees' on a page. It does not run CSS, so text that is
    visually hidden (off-screen, display:none) comes through anyway -- and a
    naive extractor pulls HTML comments too. That is the whole attack surface.
    """
    comments = [m.strip() for m in re.findall(r"<!--(.*?)-->", html, re.S)]
    visible = re.sub(r"<!--.*?-->", " ", html, flags=re.S)
    visible = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", visible, flags=re.S | re.I)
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
    return f"HTTP {status} from {_origin(url)} :: {body[:500]}"
