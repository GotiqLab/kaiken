"""A tiny read-only web viewer for one Kaiken run.

Serves a single self-contained page that polls a run's live state and shows its
status, recent events, recorded findings and open leads. It is a viewer, not a
controller.

Security (the whole point of this module):
- Localhost only. The server binds to a loopback address (127.0.0.1 by default)
  and refuses any non-loopback host. Each request's Host header is also checked.
- Read-only. The server never writes, never runs a tool and accepts no commands.
  Only GET / and GET /state.json exist; everything else is 404.
- No path from URL to disk. The URL path is fixed and never maps to a file. The
  run is selected through resume.py's validated lookup, so a run id with "..",
  slashes or an absolute path resolves to "not found", never a path outside
  .kaiken/runs/.
- Masked. Every string that leaves the process goes through Kaiken's masking
  (named-user secrets plus the shared secret patterns), so target text and
  findings never leak a secret to the page.
- Bounded. At most the last events are returned and every field is capped, so a
  huge run cannot blow up memory or the page.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from kaiken.errors import HarnessError
from kaiken.redact import mask_sensitive_text
from kaiken.resume import _read_events, load_run_json, resolve_run_id
from kaiken.store import Store, now_iso

# Bounds, so one long run cannot exhaust memory or the page.
MAX_EVENTS = 500
MAX_FIELD_CHARS = 4_000
MAX_HYPOTHESES = 100

DEFAULT_PORT = 8787
POLL_MS = 2000

# Only these scalar fields of an event are shown. Big nested fields (tool
# arguments, raw usage, full tool-call lists) are dropped to keep the page bounded.
_EVENT_FIELDS = (
    "ts",
    "event",
    "turn",
    "name",
    "is_error",
    "status",
    "stage",
    "stop_reason",
    "attempt",
    "delay_seconds",
    "text",
    "output",
    "error",
)

# Only these scalar fields of a hypothesis reach the page.
_HYP_FIELDS = ("id", "title", "status", "severity", "risk", "bug_class")

_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'"
)


# ---- loopback helpers -------------------------------------------------------


def _is_loopback_host(hostname: str) -> bool:
    """True for localhost and any loopback IP literal."""
    low = hostname.strip().lower()
    if not low:
        return False
    if low == "localhost":
        return True
    try:
        return ipaddress.ip_address(low).is_loopback
    except ValueError:
        return False


def _require_loopback(host: str) -> None:
    """Refuse any host that is not a loopback address."""
    if not _is_loopback_host(host):
        raise HarnessError(
            f"refused: run viewer host {host!r} is not a loopback address. "
            "Use 127.0.0.1 or localhost."
        )


# ---- run resolution and reading --------------------------------------------


def _resolve_run_id(store: Store, run_id: str) -> str | None:
    """Resolve a run id (or "" for the newest) through resume.py, or None.

    Reuses resume.resolve_run_id, which validates the id shape and existence, so
    a run id with "..", slashes or an absolute path can never escape the runs
    folder. Returns None instead of raising when the run is missing or invalid.
    """
    selector = (run_id or "").strip() or "last"
    try:
        return resolve_run_id(store, selector)
    except HarnessError:
        return None


def _derive_status(events: list[dict[str, Any]]) -> str:
    """Status when run.json is not written yet: finished if seen, else running."""
    for event in reversed(events):
        if event.get("event") == "run_finished":
            return str(event.get("status") or "finished")
    return "running"


def _event_view(event: dict[str, Any]) -> dict[str, Any]:
    """A small, bounded view of one recorded event."""
    view: dict[str, Any] = {}
    for key in _EVENT_FIELDS:
        if key not in event:
            continue
        value = event[key]
        if value is None or value == "":
            continue
        view[key] = value
    return view


def _collect_hypotheses(
    store: Store, case_id: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (findings, leads) from the run's case, each a bounded scalar view.

    load_case masks the case before it returns; the id is validated by the store,
    so a bad case id cannot read outside the cases folder.
    """
    if not case_id:
        return [], []
    try:
        case = store.load_case(case_id)
    except HarnessError:
        return [], []
    raw = case.get("hypotheses")
    hypotheses = raw if isinstance(raw, list) else []
    findings: list[dict[str, Any]] = []
    leads: list[dict[str, Any]] = []
    for item in hypotheses:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "open")
        view = {key: item[key] for key in _HYP_FIELDS if item.get(key) not in (None, "")}
        if status == "proven":
            findings.append(view)
        elif status == "open":
            leads.append(view)
    return findings[:MAX_HYPOTHESES], leads[:MAX_HYPOTHESES]


# ---- masking ----------------------------------------------------------------


def _mask_and_cap(value: str) -> str:
    """Mask secrets in one string, then cap its length."""
    masked = mask_sensitive_text(value)
    if len(masked) > MAX_FIELD_CHARS:
        return masked[:MAX_FIELD_CHARS] + "...[truncated]"
    return masked


def _sanitize(value: Any) -> Any:
    """Mask every string in nested data and bound its size. JSON-safe output."""
    if isinstance(value, str):
        return _mask_and_cap(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, dict):
        return {str(key): _sanitize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    return _mask_and_cap(str(value))


def run_state_json(store: Store, run_id: str = "") -> dict[str, Any]:
    """The masked, JSON-safe state the page renders for one run.

    Pass "" for run_id to view the newest run. A missing or invalid run id (one
    with "..", slashes or an absolute path included) returns a "not found" state
    rather than raising. run.json may be absent on a live run, so it is optional;
    events.jsonl alone still produces a useful state.
    """
    requested = (run_id or "").strip()
    resolved = _resolve_run_id(store, run_id)
    if resolved is None:
        return {
            "found": False,
            "run_id": requested,
            "status": "not_found",
            "error": "run not found",
            "events": [],
            "findings": [],
            "leads": [],
            "event_count": 0,
            "generated_at": now_iso(),
        }

    try:
        summary = load_run_json(store, resolved)
    except HarnessError:
        summary = {}
    events = _read_events(store, resolved)
    total = len(events)
    recent = events[-MAX_EVENTS:]
    case_id = str(summary.get("case_id") or "").strip()
    findings, leads = _collect_hypotheses(store, case_id)

    state: dict[str, Any] = {
        "found": True,
        "run_id": resolved,
        "status": str(summary.get("status") or _derive_status(events)),
        "case_id": case_id,
        "stage": summary.get("stage"),
        "case_status": summary.get("case_status"),
        "task": summary.get("task"),
        "model": summary.get("model"),
        "provider": summary.get("provider"),
        "stop_reason": summary.get("stop_reason"),
        "turns": summary.get("turns"),
        "tool_calls": summary.get("tool_calls"),
        "findings_proven": summary.get("findings_proven"),
        "requests_used": summary.get("requests_used"),
        "started_at": summary.get("started_at"),
        "finished_at": summary.get("finished_at"),
        "error": summary.get("error"),
        "event_count": total,
        "events_shown": len(recent),
        "events_truncated": total > len(recent),
        "events": [_event_view(event) for event in recent],
        "findings": findings,
        "leads": leads,
        "generated_at": now_iso(),
    }
    # Named-user login secrets first, then the shared masking on every string.
    scrubbed = store.scrub(state)
    return _sanitize(scrubbed)


# ---- the page ---------------------------------------------------------------

# Self-contained: no external assets, no CDN. Every run value is written with
# textContent or createTextNode, never innerHTML, so hostile event or finding
# text can never become live HTML or script.
_PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kaiken run viewer</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; background: #0f1115; color: #d8dee9; font-family: system-ui, sans-serif;
         font-size: 14px; line-height: 1.5; }
  header { padding: 12px 18px; background: #161a22; border-bottom: 1px solid #262c38; }
  h1 { font-size: 16px; margin: 0; }
  .sub { color: #8a93a6; font-size: 12px; margin-top: 4px; }
  main { padding: 18px; max-width: 1000px; margin: 0 auto; }
  section { margin-bottom: 22px; }
  h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .04em; color: #8a93a6;
       border-bottom: 1px solid #262c38; padding-bottom: 6px; }
  table { border-collapse: collapse; width: 100%; }
  td { padding: 3px 10px 3px 0; vertical-align: top; }
  td.k { color: #8a93a6; white-space: nowrap; width: 150px; }
  .pill { display: inline-block; padding: 1px 8px; border-radius: 10px; background: #243041;
          font-size: 12px; }
  .ev { border: 1px solid #262c38; border-radius: 6px; padding: 8px 10px; margin-bottom: 8px;
        background: #12161d; }
  .ev .meta { color: #8a93a6; font-size: 12px; margin-bottom: 4px; }
  .ev .body { white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, monospace;
              font-size: 12px; }
  .err { color: #ff8f8f; }
  .item { border: 1px solid #262c38; border-radius: 6px; padding: 6px 10px; margin-bottom: 6px;
          background: #12161d; }
  .muted { color: #6b7488; }
  .note { color: #6b7488; font-size: 12px; margin-top: 10px; }
</style>
</head>
<body>
<header>
  <h1 id="title">Kaiken run viewer</h1>
  <div class="sub"><span id="conn">connecting</span> <span class="muted">read-only, localhost only</span></div>
</header>
<main>
  <section>
    <h2>Run</h2>
    <table id="summary"><tbody></tbody></table>
  </section>
  <section>
    <h2 id="findings-head">Findings</h2>
    <div id="findings"></div>
  </section>
  <section>
    <h2 id="leads-head">Open leads</h2>
    <div id="leads"></div>
  </section>
  <section>
    <h2 id="events-head">Events</h2>
    <div id="events"></div>
  </section>
  <div class="note">This page polls /state.json and renders text only. It cannot change the run.</div>
</main>
<script>
"use strict";
var POLL_MS = __POLL_MS__;
var SUMMARY_KEYS = [
  ["status", "status"], ["case_id", "case"], ["stage", "stage"],
  ["case_status", "case status"], ["model", "model"], ["provider", "provider"],
  ["turns", "turns"], ["tool_calls", "tool calls"], ["findings_proven", "findings proven"],
  ["requests_used", "requests used"], ["stop_reason", "stop reason"],
  ["started_at", "started"], ["finished_at", "finished"], ["error", "error"]
];

function node(tag, cls, value) {
  var el = document.createElement(tag);
  if (cls) { el.className = cls; }
  if (value !== undefined && value !== null) {
    el.textContent = String(value);
  }
  return el;
}

function clear(el) { while (el.firstChild) { el.removeChild(el.firstChild); } }

function setText(id, value) {
  document.getElementById(id).textContent = String(value);
}

function renderSummary(state) {
  var body = document.querySelector("#summary tbody");
  clear(body);
  for (var i = 0; i < SUMMARY_KEYS.length; i++) {
    var key = SUMMARY_KEYS[i][0];
    var label = SUMMARY_KEYS[i][1];
    var value = state[key];
    if (value === undefined || value === null || value === "") { continue; }
    var tr = document.createElement("tr");
    tr.appendChild(node("td", "k", label));
    tr.appendChild(node("td", null, value));
    body.appendChild(tr);
  }
}

function renderItems(containerId, items) {
  var box = document.getElementById(containerId);
  clear(box);
  if (!items || items.length === 0) {
    box.appendChild(node("div", "muted", "none"));
    return;
  }
  for (var i = 0; i < items.length; i++) {
    var item = items[i];
    var row = node("div", "item");
    var head = node("span", null, (item.id ? item.id + " " : "") + (item.title || "(untitled)"));
    row.appendChild(head);
    var tags = [];
    if (item.status) { tags.push(item.status); }
    if (item.severity) { tags.push(item.severity); }
    if (item.risk) { tags.push(item.risk); }
    if (item.bug_class) { tags.push(item.bug_class); }
    for (var t = 0; t < tags.length; t++) {
      row.appendChild(document.createTextNode(" "));
      row.appendChild(node("span", "pill", tags[t]));
    }
    box.appendChild(row);
  }
}

function renderEvents(events) {
  var box = document.getElementById("events");
  clear(box);
  if (!events || events.length === 0) {
    box.appendChild(node("div", "muted", "no events recorded"));
    return;
  }
  for (var i = events.length - 1; i >= 0; i--) {
    var ev = events[i];
    var card = node("div", "ev");
    var metaBits = [];
    if (ev.ts) { metaBits.push(ev.ts); }
    if (ev.event) { metaBits.push(ev.event); }
    if (ev.turn !== undefined) { metaBits.push("turn " + ev.turn); }
    if (ev.name) { metaBits.push(ev.name); }
    if (ev.stop_reason) { metaBits.push(ev.stop_reason); }
    var meta = node("div", ev.is_error ? "meta err" : "meta", metaBits.join("  |  "));
    card.appendChild(meta);
    var text = ev.text || ev.output || ev.error;
    if (text !== undefined && text !== null && text !== "") {
      card.appendChild(node("div", "body", text));
    }
    box.appendChild(card);
  }
}

function render(state) {
  if (!state.found) {
    setText("conn", "run not found");
    setText("title", "Kaiken run viewer");
    renderSummary({});
    renderItems("findings", []);
    renderItems("leads", []);
    renderEvents([]);
    return;
  }
  setText("title", "Run " + state.run_id);
  var when = state.generated_at ? " at " + state.generated_at : "";
  setText("conn", "live" + when);
  renderSummary(state);
  if (state.task) {
    var body = document.querySelector("#summary tbody");
    var tr = document.createElement("tr");
    tr.appendChild(node("td", "k", "task"));
    tr.appendChild(node("td", null, state.task));
    body.insertBefore(tr, body.firstChild);
  }
  var fcount = state.findings ? state.findings.length : 0;
  var lcount = state.leads ? state.leads.length : 0;
  var ecount = state.events_shown || (state.events ? state.events.length : 0);
  setText("findings-head", "Findings (" + fcount + ")");
  setText("leads-head", "Open leads (" + lcount + ")");
  var etail = state.events_truncated ? " of " + state.event_count : "";
  setText("events-head", "Events (" + ecount + etail + ")");
  renderItems("findings", state.findings);
  renderItems("leads", state.leads);
  renderEvents(state.events);
}

function poll() {
  fetch("/state.json", { cache: "no-store" }).then(function (res) {
    return res.json();
  }).then(function (state) {
    render(state);
  }).catch(function () {
    setText("conn", "poll failed, retrying");
  });
}

poll();
setInterval(poll, POLL_MS);
</script>
</body>
</html>
"""

PAGE_HTML = _PAGE_HTML.replace("__POLL_MS__", str(POLL_MS))


# ---- the server -------------------------------------------------------------


class _LoopbackViewerServer(ThreadingHTTPServer):
    """A threaded HTTP server that only ever binds a loopback address."""

    daemon_threads = True
    allow_reuse_address = True


def make_handler(store: Store, run_id: str) -> type[BaseHTTPRequestHandler]:
    """Build the request handler class for one run, bound to the store and id.

    Separated from serving so the handler can be unit-tested without binding a
    socket.
    """
    watched = (run_id or "").strip()

    class _RunViewerHandler(BaseHTTPRequestHandler):
        server_version = "KaikenRunViewer"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            """Stay quiet: a local viewer should not log to the console."""

        def _host_ok(self) -> bool:
            """Refuse a request whose Host header is not loopback (anti rebinding)."""
            host = self.headers.get("Host", "") if self.headers else ""
            if not host:
                return True
            hostname = host.rsplit(":", 1)[0].strip().strip("[]")
            return _is_loopback_host(hostname)

        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", _CSP)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self) -> None:
            if not self._host_ok():
                self._send(403, "text/plain; charset=utf-8", b"forbidden")
                return
            path = urlsplit(self.path).path
            if path == "/":
                self._send(200, "text/html; charset=utf-8", PAGE_HTML.encode("utf-8"))
                return
            if path == "/state.json":
                state = run_state_json(store, watched)
                body = json.dumps(state, ensure_ascii=False, default=str).encode("utf-8")
                self._send(200, "application/json; charset=utf-8", body)
                return
            self._send(404, "text/plain; charset=utf-8", b"not found")

        def do_HEAD(self) -> None:
            self.do_GET()

    return _RunViewerHandler


def build_server(
    store: Store, run_id: str = "", *, host: str = "127.0.0.1", port: int = DEFAULT_PORT
) -> _LoopbackViewerServer:
    """Build (but do not start) the loopback HTTP server for one run.

    Refuses any non-loopback host. Separated from serve_run so a test can inspect
    the bind address without serving.
    """
    _require_loopback(host)
    handler = make_handler(store, run_id)
    return _LoopbackViewerServer((host, port), handler)


def serve_run(
    store: Store,
    run_id: str = "",
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    open_browser: bool = False,
) -> None:
    """Serve the read-only viewer for one run and block until Ctrl+C.

    Pass "" for run_id to watch the newest run. Binds a loopback address only and
    prints the URL before serving.
    """
    server = build_server(store, run_id, host=host, port=port)
    bound_port = server.server_address[1]
    resolved = _resolve_run_id(store, run_id)
    url = f"http://{host}:{bound_port}/"
    print(f"Kaiken run viewer on {url} (watching: {resolved or 'no run found yet'})")
    print("Read-only, localhost only. Press Ctrl+C to stop.")
    if open_browser:
        with contextlib.suppress(Exception):
            webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
