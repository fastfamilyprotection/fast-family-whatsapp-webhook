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
    protection, so keep it private. Each message shows the sender's
    name when known (see CONTACTS_JSON / profile name below) and the
    number otherwise.
GET  /estado?clave=<INBOX_KEY>  Delivery-status page (Spanish) listing
    sent/delivered/read/failed statuses for outgoing messages, newest
    first, with Meta's error code when delivery failed. Same key as
    /mensajes; 404 without it.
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
     "received_at": ..., "name": ...}
    "name" is the sender's WhatsApp profile name when Meta includes it
    in the webhook (value.contacts[].profile.name); it may be missing.
    The inbox page shows the CONTACTS_JSON name first, then the profile
    name, then the number alone.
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
CONTACTS_JSON Optional JSON object mapping phone numbers (digits, with
              the leading 1, e.g. "17862562377") to display names, e.g.
              {"17862562377": "Bibiana Rodriguez"}. The /mensajes page
              shows the mapped name instead of just the number, and the
              same mapping is used on /estado. Set it as an env var on
              the host, never in code or in the repo (the repo is public
              and the mapping contains clients' names and numbers).
              When a number is not in the mapping, the page falls back
              to the sender's WhatsApp profile name, then to the number.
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
try:
    _CONTACTS = json.loads(os.environ.get("CONTACTS_JSON") or "{}")
    if not isinstance(_CONTACTS, dict):
        _CONTACTS = {}
except ValueError:
    _CONTACTS = {}
PORT = int(os.environ.get("PORT", "8080"))
LOG_DIR = os.environ.get("LOG_DIR", os.path.dirname(os.path.abspath(__file__)))
EVENTS_LOG = os.path.join(LOG_DIR, "events.jsonl")
MESSAGES_LOG = os.path.join(LOG_DIR, "messages.jsonl")

_seen_ids = set()


def _seen_key(obj):
    """Dedupe key: messages by id; statuses by id + status. A message
    goes sent -> delivered/read/failed, each a separate Meta event with
    the same id, so keying statuses by id alone would discard every
    status after the first one."""
    mid = obj.get("message_id")
    if not mid:
        return None
    if obj.get("kind") == "status":
        return (mid, str(obj.get("status") or ""))
    return (mid, "message")


def _load_seen():
    try:
        with open(MESSAGES_LOG, encoding="utf-8") as fh:
            for line in fh:
                try:
                    key = _seen_key(json.loads(line))
                except (ValueError, AttributeError):
                    continue
                if key:
                    _seen_ids.add(key)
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
            # WhatsApp profile names Meta sends with the message, if any.
            profiles = {}
            for c in value.get("contacts", []):
                wa_id = c.get("wa_id")
                pname = (c.get("profile") or {}).get("name")
                if wa_id and pname:
                    profiles[wa_id] = pname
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
                    "name": profiles.get(msg.get("from")),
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


def _load_statuses():
    """Read stored delivery statuses, newest first."""
    rows = []
    try:
        with open(MESSAGES_LOG, encoding="utf-8") as fh:
            for line in fh:
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if obj.get("kind") == "status":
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


def _display_name(number, profile_name=None):
    """Best display name for a phone number: CONTACTS_JSON mapping
    first, then the sender's WhatsApp profile name, else None (the
    page then shows the number alone)."""
    if number:
        digits = "".join(ch for ch in str(number) if ch.isdigit())
        for cand in (digits, digits[1:] if digits.startswith("1") else "1" + digits):
            if cand in _CONTACTS:
                return str(_CONTACTS[cand])
    if profile_name:
        return str(profile_name)
    return None


def _inbox_html(rows):
    """Render the inbox page (Spanish, no external dependencies)."""
    cards = []
    for row in rows:
        number = str(row.get("from") or "—")
        name = _display_name(number, row.get("name"))
        if name:
            sender = "%s (%s)" % (html.escape(name), html.escape(number))
        else:
            sender = html.escape(number)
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


_STATUS_ES = {"sent": "Enviado", "delivered": "Entregado", "read": "Leído", "failed": "Fallido"}


def _status_html(rows):
    """Render the delivery-status page (Spanish)."""
    cards = []
    for row in rows:
        status = str(row.get("status") or "?")
        status_es = _STATUS_ES.get(status, status)
        number = str(row.get("to") or "—")
        name = _display_name(number)
        to = "%s (%s)" % (html.escape(name), html.escape(number)) if name else html.escape(number)
        when = html.escape(_fmt_time(row.get("received_at") or row.get("timestamp")))
        mid = str(row.get("message_id") or "—")
        mid_short = html.escape(mid[-12:] if len(mid) > 12 else mid)
        errors = row.get("errors") or []
        if errors:
            err_lines = []
            for e in errors:
                if isinstance(e, dict):
                    err_lines.append("Error %s: %s" % (e.get("code", "?"), e.get("title") or e.get("message") or ""))
                else:
                    err_lines.append(str(e))
            err_html = "<div class='err'>%s</div>" % "<br>".join(html.escape(x) for x in err_lines)
        else:
            err_html = ""
        cards.append(
            "<div class='msg'><div class='meta'>Para: <b>%s</b> &middot; %s</div>"
            "<div class='text'>Estado: <b>%s</b> (%s)</div>"
            "<div class='meta'>ID: ...%s</div>%s</div>"
            % (to, when, status_es, html.escape(status), mid_short, err_html)
        )
    if not cards:
        cards_html = "<p>Todavía no hay estados de mensajes enviados.</p>"
    else:
        cards_html = "\n".join(cards)
    return (
        "<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>Estado de mensajes — Fast Family Protection</title>"
        "<style>body{font-family:sans-serif;max-width:640px;margin:24px auto;padding:0 16px;color:#222}"
        ".msg{border:1px solid #ddd;border-radius:8px;padding:12px;margin:12px 0}"
        ".meta{color:#555;font-size:14px;margin-bottom:6px}"
        ".text{white-space:pre-wrap;font-size:16px}"
        ".err{color:#a00;font-size:14px;margin-top:6px}</style></head><body>"
        "<h1>Estado de mensajes enviados</h1>"
        "<p>%d registro(s) &middot; <a href=''>Actualizar</a></p>" % len(rows)
        + cards_html +
        "<hr><p><small>Esta página es privada: no compartas el enlace.</small></p>"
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
        if parsed.path == "/estado":
            q = parse_qs(parsed.query)
            key = q.get("clave", [""])[0]
            if not INBOX_KEY or not hmac.compare_digest(key, INBOX_KEY):
                return self._send(404, "Not found")
            return self._send(200, _status_html(_load_statuses()), "text/html; charset=utf-8")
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
            key = _seen_key(event)
            if key and key in _seen_ids:
                continue  # Meta delivers at-least-once; skip duplicates
            if key:
                _seen_ids.add(key)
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
