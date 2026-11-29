#!/usr/bin/env python3
"""Minimal WhatsApp Cloud API webhook receiver for Fast Family Protection.

Pure Python standard library -- no dependencies, so it runs on any
small hosted service (Render/Railway/Fly.io, a VPS, Cloudflare Workers
via a port, etc.) with just `python3 server.py`.

Endpoints
---------
GET  /webhook  Meta verification handshake:
    ?hub.mode=subscribe&hub.verify_token=<token>&hub.challenge=<value>
    Returns the challenge as plain text with HTTP 200 when the mode is
    "subscribe" and the token matches VERIFY_TOKEN; otherwise 403.
GET  /healthz  Simple liveness check (200, "ok").
GET  /mensajes?clave=<INBOX_KEY>  Simple inbox page (Spanish) listing
    inbound messages newest first. Requires INBOX_KEY; without it (or
    with a wrong key) the page answers 404. The link is the only
    protection, so keep it private.
POST /webhook  Meta event delivery. Verifies X-Hub-Signature-256
    (HMAC-SHA256 of the raw body, keyed by APP_SECRET) when APP_SECRET
    is set, returns 200 immediately, then appends the event to the log
    and extracts inbound messages / delivery statuses.

Storage
-------
events.jsonl  One JSON object per line: every verified POST, as received.
messages.jsonl  One JSON object per line per inbound message or status:
    {"kind": "message"|"status", "message_id": ..., "from": ...,
     "to": ..., "timestamp": ..., "text": ..., "status": ...,
     "received_at": ...}
Deduplication is by message id (in-memory set, seeded from messages.jsonl).

Configuration (environment variables -- never commit real values)
---------------------------------------------------------------
VERIFY_TOKEN  The verify token you invent and also type into Meta.
              Required; the server refuses to start without it.
APP_SECRET    Meta app secret (Gestor de Leads > Settings > Basic).
              Optional but strongly recommended: when set, POSTs with a
              missing/invalid X-Hub-Signature-256 are rejected with 403.
INBOX_KEY     Secret for the /mensajes inbox page. Required for the page
              to work at all: without it the page answers 404. Set it as
              an env var / secret on the host; never put it in code or in
              the repo (the repo is public).
PORT          Listen port, default 8080. Meta requires the public URL
              to be HTTPS on port 443 with a publicly trusted certificate
              (the hosting service / reverse proxy terminates TLS).
LOG_DIR       Directory for events.jsonl / messages.jsonl, default the
              directory this file lives in.

Run locally (for testing only -- Meta cannot reach localhost):
    VERIFY_TOKEN=test-token python3 server.py
"""
import hashlib
import hmac
import html
import json
import os
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERIFY_TOKEN = os.environ.get("VERIFY_TOKEN", "")
APP_SECRET = os.environ.get("APP_SECRET", "")
INBOX_KEY = os.environ.get("INBOX_KEY", "")
PORT = int(os.environ.get("PORT", "8080"))
LOG_DIR = os.environ.get("LOG_DIR", os.path.dirname(os.path.abspath(__file__)))
EVENTS_LOG = os.path.join(LOG_DIR, "events.jsonl")
MESSAGES_LOG = os.path.join(LOG_DIR, "messages.jsonl")

_seen_ids = set()


def _load_seen():
    try:
        with open(MESSAGES_LOG, encoding="utf-8") as fh:
            for line in fh:
                try:
                    _seen_ids.add(json.loads(line).get("message_id"))
                except (ValueError, AttributeError):
                    continue
    except FileNotFoundError:
        pass


def _append(path, obj):
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, ensure_ascii=False) + "\n")


def _verify_signature(raw_body, header):
    """Check X-Hub-Signature-256. Returns True when APP_SECRET is unset."""
    if not APP_SECRET:
        return True
    if not header or not header.startswith("sha256="):
        return False
    expected = hmac.new(APP_SECRET.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + expected, header)


def _extract_events(payload):
    """Yield message/status dicts from a Meta webhook envelope."""
    now = datetime.now(timezone.utc).isoformat()
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            metadata = value.get("metadata", {})
            for msg in value.get("messages", []):
                text = ""
                if msg.get("type") == "text":
                    text = (msg.get("text") or {}).get("body", "")
                elif msg.get("type") == "interactive":
                    inter = msg.get("interactive") or {}
                    text = ((inter.get("button_reply") or {}).get("title")
                            or (inter.get("list_reply") or {}).get("title") or "")
                yield {
                    "kind": "message",
                    "message_id": msg.get("id"),
                    "from": msg.get("from"),
                    "to": metadata.get("display_phone_number"),
                    "timestamp": msg.get("timestamp"),
                    "type": msg.get("type"),
                    "text": text,
                    "received_at": now,
                }
            for st in value.get("statuses", []):
                yield {
                    "kind": "status",
                    "message_id": st.get("id"),
                    "from": None,
                    "to": st.get("recipient_id"),
                    "timestamp": st.get("timestamp"),
                    "status": st.get("status"),
                    "text": "",
                    "errors": st.get("errors"),
                    "received_at": now,
                }


def _load_messages():
    """Read stored inbound messages, newest first."""
    rows = []
    try:
        with open(MESSAGES_LOG, encoding="utf-8") as fh:
            for line in fh:
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if obj.get("kind") == "message":
                    rows.append(obj)
    except FileNotFoundError:
        pass
    rows.reverse()
    return rows


def _fmt_time(iso_str):
    """Format an ISO UTC timestamp for display in New York time."""
    if not iso_str:
        return "—"
    try:
        dt = datetime.fromisoformat(str(iso_str).replace("Z", "+00:00"))
    except ValueError:
        return str(iso_str)
    try:
        from zoneinfo import ZoneInfo
        local = dt.astimezone(ZoneInfo("America/New_York"))
        return local.strftime("%d/%m/%Y %I:%M %p") + " (hora NY)"
    except Exception:
        return dt.strftime("%d/%m/%Y %H:%M") + " UTC"


def _inbox_html(rows):
    """Render the inbox page (Spanish, no external dependencies)."""
    cards = []
    for row in rows:
        sender = html.escape(str(row.get("from") or "—"))
        when = html.escape(_fmt_time(row.get("received_at") or row.get("timestamp")))
        text = (row.get("text") or "").strip()
        if text:
            body = html.escape(text)
        else:
            body = "<i>(mensaje sin texto: %s)</i>" % html.escape(str(row.get("type") or "?"))
        cards.append(
            "<div class='msg'><div class='meta'>De: <b>%s</b> &middot; %s</div>"
            "<div class='text'>%s</div></div>" % (sender, when, body)
        )
    if not cards:
        cards_html = "<p>Todavía no hay mensajes nuevos desde que se activó esta página.</p>"
    else:
        cards_html = "\n".join(cards)
    return (
        "<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>Mensajes de WhatsApp — Fast Family Protection</title>"
        "<style>body{font-family:sans-serif;max-width:640px;margin:24px auto;padding:0 16px;color:#222}"
        ".msg{border:1px solid #ddd;border-radius:8px;padding:12px;margin:12px 0}"
        ".meta{color:#555;font-size:14px;margin-bottom:6px}"
        ".text{white-space:pre-wrap;font-size:16px}</style></head><body>"
        "<h1>Mensajes de WhatsApp</h1>"
        "<p>%d mensaje(s) &middot; <a href=''>Actualizar</a></p>" % len(rows)
        + cards_html +
        "<hr><p><small>Para contestar, dime a quién y qué decir y lo envío yo. "
        "Esta página es privada: no compartas el enlace.</small></p>"
        "</body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep stdout clean; logs go to files
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code, body=b"", content_type="text/plain; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            return self._send(200, "ok")
        if parsed.path == "/mensajes":
            q = parse_qs(parsed.query)
            key = q.get("clave", [""])[0]
            if not INBOX_KEY or not hmac.compare_digest(key, INBOX_KEY):
                return self._send(404, "Not found")
            return self._send(200, _inbox_html(_load_messages()), "text/html; charset=utf-8")
        if parsed.path == "/webhook":
            q = parse_qs(parsed.query)
            mode = q.get("hub.mode", [""])[0]
            token = q.get("hub.verify_token", [""])[0]
            challenge = q.get("hub.challenge", [""])[0]
            if mode == "subscribe" and token and token == VERIFY_TOKEN:
                return self._send(200, challenge)
            return self._send(403, "Forbidden")
        return self._send(404, "Not found")

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/webhook":
            return self._send(404, "Not found")
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if not _verify_signature(raw, self.headers.get("X-Hub-Signature-256")):
            return self._send(403, "Forbidden")
        # Acknowledge fast (Meta retries if no 200 within ~5s), then store.
        self._send(200, "EVENT_RECEIVED")
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            payload = {"_unparsed": raw.decode("utf-8", "replace")}
        _append(EVENTS_LOG, payload)
        for event in _extract_events(payload):
            mid = event.get("message_id")
            if mid and mid in _seen_ids:
                continue  # Meta delivers at-least-once; skip duplicates
            if mid:
                _seen_ids.add(mid)
            _append(MESSAGES_LOG, event)


def main():
    if not VERIFY_TOKEN:
        print("ERROR: set VERIFY_TOKEN before starting (see README.md).",
              file=sys.stderr)
        raise SystemExit(2)
    os.makedirs(LOG_DIR, exist_ok=True)
    _load_seen()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"WhatsApp webhook listening on 0.0.0.0:{PORT} "
          f"(logs in {LOG_DIR})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
