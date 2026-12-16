#!/usr/bin/env python3
"""
Revenue Ledger -- hosted Campfire OAuth app.

Serves the ledger page (embedded in Campfire's left navigation) and proxies its
API calls to Campfire with the signed-in person's own OAuth token.

Each person connects their own Campfire workspace. Their access and refresh
tokens are sealed (Fernet: AES-128-CBC + HMAC-SHA256) with LEDGER_SECRET_KEY and
handed back to their browser as an opaque session; the server keeps no token
database. Only this server can open a session, and a session is only good for
calls through this server, under the scopes the person granted.

Environment:
    CAMPFIRE_CLIENT_ID       the Revenue Ledger app's Client ID
    CAMPFIRE_CLIENT_SECRET   the app's Client Secret
    LEDGER_SECRET_KEY        Fernet key (python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
    PUBLIC_URL               e.g. https://revenue-ledger.onrender.com  (no trailing slash)
    CAMPFIRE_API             optional, default https://api.meetcampfire.com
    PORT                     set by Render
"""

import base64
import hashlib
import http.server
import json
import os
import re
import secrets
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

UPSTREAM = os.environ.get("CAMPFIRE_API", "https://api.meetcampfire.com").rstrip("/")
AUTHORIZE_URL = UPSTREAM + "/ca/oauth/authorize"
TOKEN_URL = UPSTREAM + "/ca/oauth/token"
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")
REDIRECT_URI = PUBLIC_URL + "/oauth/callback"
CLIENT_ID = os.environ.get("CAMPFIRE_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("CAMPFIRE_CLIENT_SECRET", "")
FERNET = Fernet(os.environ["LEDGER_SECRET_KEY"].encode()) if os.environ.get("LEDGER_SECRET_KEY") else None

PROXY_PREFIXES = ("/rr/", "/api/", "/coa/", "/ca/", "/time/")
BLOCKED_PREFIXES = ("/ca/oauth/", "/ca/api/v1/oauth-apps")
MAX_BODY = 110 * 1024 * 1024
STATE_TTL = 900

# Must stay within the app's allowed_scopes in Campfire (Settings -> Apps -> Revenue Ledger).
SCOPES = [
    "contracts:read", "products:read", "entities:read", "accounts:read", "departments:read", "vendors:read",
    "contract_usages:read", "contract_usages:write",
    "contract_milestones:read", "contract_milestones:write",
    "contract_subscriptions:read", "contract_subscriptions:write",
    "invoices:read", "invoices:write", "credit_memos:read", "credit_memos:write",
    # Project Accounting (Hours tab -> Project time)
    "projects:read", "time_entries:read", "time_entries:write", "time_entries:approve",
    "time_resources:read", "time_resources:write",
    "bill_rates:read", "bill_rates:write", "cost_rates:read", "cost_rates:write",
]

HTML_BYTES = (Path(__file__).resolve().parent / "ledger.html").read_bytes()

# Campfire embeds the page in an iframe; only Campfire (and the page itself) may frame it.
FRAME_ANCESTORS = os.environ.get("FRAME_ANCESTORS", "'self' https://app.meetcampfire.com https://*.meetcampfire.com")
PAGE_HEADERS = {
    "Content-Security-Policy": "frame-ancestors %s" % FRAME_ANCESTORS,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


def log(msg):
    sys.stderr.write("[ledger] %s\n" % msg)
    sys.stderr.flush()


# ------------------------------------------------------------------ sessions

class SessionError(Exception):
    pass


def seal(obj):
    return FERNET.encrypt(json.dumps(obj, separators=(",", ":")).encode()).decode()


def unseal(s, ttl=None):
    try:
        return json.loads(FERNET.decrypt(s.encode(), ttl=ttl))
    except (InvalidToken, ValueError, TypeError):
        raise SessionError("Your Campfire session isn't valid any more. Connect again.")


def post_token(form):
    form = dict(form, client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
    req = urllib.request.Request(
        TOKEN_URL, data=urllib.parse.urlencode(form).encode(), method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        body = (e.read() or b"").decode("utf-8", "replace")[:300]
        raise SessionError("Campfire's token endpoint returned HTTP %d: %s" % (e.code, body))


def session_from_token_response(resp, old_refresh=None):
    if not resp.get("access_token"):
        raise SessionError("Campfire didn't return an access token.")
    return {
        "a": resp["access_token"],
        "r": resp.get("refresh_token") or old_refresh,
        "t": resp.get("token_type") or "Bearer",
        "e": time.time() + int(resp.get("expires_in") or 3600),
        "s": resp.get("scope", ""),
    }


# Several requests can hit an expired token at once; refresh each refresh token only once.
_refresh_lock = threading.Lock()
_refresh_locks = {}
_refresh_done = {}  # sha256(refresh_token) -> (time, session dict)


def refresh(sess):
    rt = sess.get("r")
    if not rt:
        raise SessionError("Your Campfire session expired. Connect again.")
    key = hashlib.sha256(rt.encode()).hexdigest()
    with _refresh_lock:
        lk = _refresh_locks.setdefault(key, threading.Lock())
        for k, (t, _) in list(_refresh_done.items()):
            if t < time.time() - 300:
                _refresh_done.pop(k, None)
                _refresh_locks.pop(k, None)
    with lk:
        hit = _refresh_done.get(key)
        if hit:
            return hit[1]
        try:
            new = session_from_token_response(post_token({"grant_type": "refresh_token", "refresh_token": rt}), rt)
        except SessionError as e:
            log("refresh failed: %s" % e)
            raise SessionError("Campfire ended the session (it may have been disconnected). Connect again.")
        _refresh_done[key] = (time.time(), new)
        return new


def auth_header(sess):
    scheme = "Bearer" if (sess.get("t") or "bearer").lower() == "bearer" else sess["t"]
    return scheme + " " + sess["a"]


# Sign-in results waiting for the page to collect them: nonce -> (created, session or None, error)
_pending = {}
_pending_lock = threading.Lock()


def pending_put(nonce, session=None, error=None, create=False):
    with _pending_lock:
        now = time.time()
        for k, v in list(_pending.items()):
            if v[0] < now - STATE_TTL:
                _pending.pop(k, None)
        if create:
            _pending[nonce] = (now, None, None)
        elif nonce in _pending:
            _pending[nonce] = (_pending[nonce][0], session, error)


def pending_take(nonce):
    with _pending_lock:
        v = _pending.get(nonce)
        if not v:
            return None
        if v[1] or v[2]:
            _pending.pop(nonce, None)
        return v


# ------------------------------------------------------------------ HTTP

def small_page(title, message, ok):
    color = "#10b981" if ok else "#ef4444"
    return ("""<!doctype html><html><head><meta charset="utf-8"><title>%s</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font-family:-apple-system,system-ui,sans-serif;background:#0f172a;color:#e5e7eb;
display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}
.card{background:#111827;border:1px solid #334155;border-radius:12px;padding:28px;max-width:440px}
h1{font-size:18px;margin:0 0 8px;color:%s}p{color:#94a3b8;line-height:1.5;margin:0}</style></head>
<body><div class="card"><h1>%s</h1><p>%s</p></div>
<script>%s</script></body></html>""" % (
        title, color, title, message,
        "try{if(window.opener)window.opener.postMessage({type:'campfire-oauth'},location.origin)}catch(e){}"
        "setTimeout(function(){window.close()},1200);" if ok else "",
    )).encode()


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):    self._handle()
    def do_HEAD(self):   self._handle()
    def do_POST(self):   self._handle()
    def do_PUT(self):    self._handle()
    def do_PATCH(self):  self._handle()
    def do_DELETE(self): self._handle()

    def do_OPTIONS(self):
        self._send(204, b"", "text/plain")

    def _send(self, status, body, ctype="application/json", extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, obj, extra=None):
        self._send(status, json.dumps(obj).encode(), "application/json", extra)

    def _session(self):
        got = self.headers.get("Authorization", "")
        if not got.startswith("Token ") or len(got) < 20:
            raise SessionError("Connect the ledger to Campfire first.")
        return unseal(got[6:].strip())

    def _handle(self):
        parts = urllib.parse.urlsplit(self.path)
        path, query = parts.path, urllib.parse.parse_qs(parts.query)
        get = self.command in ("GET", "HEAD")
        try:
            if path in ("", "/") and get:
                return self._send(200, HTML_BYTES, "text/html; charset=utf-8", PAGE_HEADERS)
            if path == "/healthz" and get:
                return self._send(200, b"ok", "text/plain")
            if path == "/oauth/pending" and get:
                return self._send(200, small_page("Opening Campfire…", "One moment.", False), "text/html; charset=utf-8")
            if path == "/oauth/start" and self.command == "POST":
                return self._start()
            if path == "/oauth/callback" and get:
                return self._callback(query)
            if path == "/oauth/result" and get:
                return self._result(query)
            if path == "/oauth/status" and get:
                return self._status()
            if any(path.startswith(p) for p in PROXY_PREFIXES):
                if any(path.startswith(p) for p in BLOCKED_PREFIXES):
                    return self._json(403, {"error": "forbidden"})
                return self._proxy()
            return self._send(404, b"Not found", "text/plain")
        except BrokenPipeError:
            pass
        except Exception as e:  # never leak internals or tokens
            log("error on %s %s: %s: %s" % (self.command, path, type(e).__name__, e))
            try:
                self._json(500, {"error": "server_error"})
            except Exception:
                pass

    # -- sign-in
    def _start(self):
        if not (CLIENT_ID and CLIENT_SECRET and FERNET and PUBLIC_URL):
            return self._json(500, {"error": "The ledger server isn't configured yet."})
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state = seal({"v": verifier, "n": nonce})
        pending_put(nonce, create=True)
        url = AUTHORIZE_URL + "?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": CLIENT_ID, "redirect_uri": REDIRECT_URI,
            "scope": " ".join(SCOPES), "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256",
        })
        return self._json(200, {"url": url, "nonce": nonce})

    def _callback(self, query):
        html = "text/html; charset=utf-8"
        state = (query.get("state") or [""])[0]
        try:
            st = unseal(state, ttl=STATE_TTL)
        except SessionError:
            return self._send(400, small_page("Not connected", "This sign-in link is unknown or expired. Start again from the ledger.", False), html)
        if "error" in query:
            desc = (query.get("error_description") or query.get("error"))[0]
            pending_put(st["n"], error="Campfire said: " + desc)
            return self._send(400, small_page("Not connected", "Campfire said: " + esc(desc), False), html)
        code = (query.get("code") or [""])[0]
        if not code:
            return self._send(400, small_page("Not connected", "The sign-in response was missing its code.", False), html)
        try:
            sess = session_from_token_response(post_token({
                "grant_type": "authorization_code", "code": code,
                "redirect_uri": REDIRECT_URI, "code_verifier": st["v"],
            }))
        except SessionError as e:
            log("code exchange failed: %s" % e)
            pending_put(st["n"], error=str(e))
            return self._send(400, small_page("Not connected", esc(e), False), html)
        pending_put(st["n"], session=seal(sess))
        return self._send(200, small_page("Connected to Campfire", "The ledger is connected. You can close this window.", True), html)

    def _result(self, query):
        nonce = (query.get("nonce") or [""])[0]
        v = pending_take(nonce) if nonce else None
        if not v:
            return self._json(404, {"error": "unknown"})
        if v[1]:
            return self._json(200, {"session": v[1]})
        if v[2]:
            return self._json(200, {"error": v[2]})
        return self._json(200, {"pending": True})

    def _status(self):
        try:
            sess = self._session()
            extra = {}
            if time.time() > float(sess.get("e", 0)) - 60:
                sess = refresh(sess)
                extra["X-Ledger-Session"] = seal(sess)
            return self._json(200, {"connected": True, "scope": sess.get("s", ""), "expires_at": sess.get("e")}, extra)
        except SessionError as e:
            return self._json(200, {"connected": False, "reason": str(e)})

    # -- API proxy
    def _upstream(self, method, url, body, headers):
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                return resp.status, resp.headers.get("Content-Type", "application/json"), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Content-Type", "application/json"), (e.read() or b"")

    def _proxy(self):
        try:
            sess = self._session()
        except SessionError as e:
            return self._json(401, {"error": "not_connected", "detail": str(e)})
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return self._json(413, {"error": "too_large"})
        body = self.rfile.read(length) if length > 0 else None
        headers = {}
        for h in ("Content-Type", "Accept"):
            v = self.headers.get(h)
            if v:
                headers[h] = v
        url = UPSTREAM + self.path
        extra = {}
        try:
            if time.time() > float(sess.get("e", 0)) - 60:
                sess = refresh(sess)
                extra["X-Ledger-Session"] = seal(sess)
            status, ctype, payload = self._upstream(self.command, url, body, dict(headers, Authorization=auth_header(sess)))
            if status == 401:
                sess = refresh(sess)
                extra["X-Ledger-Session"] = seal(sess)
                status, ctype, payload = self._upstream(self.command, url, body, dict(headers, Authorization=auth_header(sess)))
        except SessionError as e:
            return self._json(401, {"error": "not_connected", "detail": str(e)})
        except Exception as e:
            log("proxy failure on %s: %s" % (self.path.split("?")[0], type(e).__name__))
            return self._json(502, {"error": "Couldn't reach Campfire. Try again."})
        self._send(status, payload, ctype, extra)

    def log_message(self, fmt, *args):
        # never log query strings (OAuth codes, state, nonces)
        line = re.sub(r"\?[^ \"]*", "", fmt % args)
        sys.stderr.write("%s %s\n" % (self.log_date_time_string(), line))


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    missing = [k for k in ("CAMPFIRE_CLIENT_ID", "CAMPFIRE_CLIENT_SECRET", "LEDGER_SECRET_KEY", "PUBLIC_URL") if not os.environ.get(k)]
    if missing:
        log("not configured yet; missing: " + ", ".join(missing) + " (the page loads, sign-in won't)")
    port = int(os.environ.get("PORT", "10000"))
    httpd = Server(("0.0.0.0", port), Handler)
    log("Revenue Ledger listening on :%d, public URL %s" % (port, PUBLIC_URL or "(unset)"))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
