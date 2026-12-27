"""The read-only run viewer: masking, bounds, run resolution, routes and binding.

These tests never bind a listening socket for the route checks: the handler is
driven directly with a fake request. One test builds the server only to inspect
its bind address, then closes it without serving.
"""

from __future__ import annotations

import io
import json
from typing import Any

import pytest

from kaiken.errors import HarnessError
from kaiken.runviewer import (
    MAX_EVENTS,
    PAGE_HTML,
    build_server,
    make_handler,
    run_state_json,
    serve_run,
)
from kaiken.service import Harness

_SECRET = "sk-ant-api03ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _harness_with_run(tmp_path) -> tuple[Harness, str]:
    """An initialized project with one recorded run folder."""
    h = Harness(tmp_path)
    h.init(name="Shop", track="engineer", mode="guided")
    store = h.store
    case_id = store.active_case_id()
    run_id = "run-20261227-aaaa"
    store.save_run_summary(
        run_id,
        {
            "id": run_id,
            "case_id": case_id,
            "task": "Find the IDOR on /account",
            "model": "scripted-test",
            "status": "running",
            "stage": "map",
            "case_status": "open",
            "started_at": "2026-12-27T00:00:00+00:00",
            "turns": 1,
            "tool_calls": 1,
        },
    )
    return h, run_id


def _drive(
    handler_cls: type, path: str, headers: dict[str, str] | None = None
) -> tuple[int, dict[str, str], bytes]:
    """Run one GET through the handler without binding a socket."""
    inst = object.__new__(handler_cls)
    inst.path = path
    inst.command = "GET"
    inst.headers = headers or {}
    inst.wfile = io.BytesIO()
    captured: dict[str, Any] = {"status": None, "headers": {}}

    def send_response(code: int, message: str | None = None) -> None:
        captured["status"] = code

    def send_header(key: str, value: str) -> None:
        captured["headers"][key] = value

    def end_headers() -> None:
        return None

    inst.send_response = send_response
    inst.send_header = send_header
    inst.end_headers = end_headers
    inst.do_GET()
    return captured["status"], captured["headers"], inst.wfile.getvalue()


# ---- masking ----------------------------------------------------------------


def test_run_state_masks_planted_secret(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    h.store.append_run_event(
        run_id,
        {
            "ts": "2026-12-27T00:00:01+00:00",
            "event": "tool_result",
            "turn": 1,
            "name": "http_request",
            "output": f"the server leaked {_SECRET} in its response",
        },
    )
    state = run_state_json(h.store, run_id)
    blob = json.dumps(state)
    assert _SECRET not in blob
    assert "[redacted:anthropic_key]" in blob


def test_run_state_masks_secret_in_free_text_field(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    h.store.append_run_event(
        run_id,
        {
            "ts": "2026-12-27T00:00:02+00:00",
            "event": "model_turn",
            "turn": 2,
            "text": f"I will try the key {_SECRET} next.",
        },
    )
    state = run_state_json(h.store, run_id)
    assert _SECRET not in json.dumps(state)


# ---- bounds -----------------------------------------------------------------


def test_run_state_caps_events(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    run_dir = h.store.run_path(run_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    total = MAX_EVENTS + 20
    with (run_dir / "events.jsonl").open("w", encoding="utf-8") as handle:
        for index in range(total):
            handle.write(
                json.dumps(
                    {
                        "ts": "2026-12-27T00:00:00+00:00",
                        "event": "tool_result",
                        "turn": index,
                        "name": "probe",
                        "output": f"result {index}",
                    }
                )
                + "\n"
            )
    state = run_state_json(h.store, run_id)
    assert state["event_count"] == total
    assert len(state["events"]) == MAX_EVENTS
    assert state["events_truncated"] is True


def test_run_state_caps_field_length(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    h.store.append_run_event(
        run_id,
        {
            "ts": "2026-12-27T00:00:03+00:00",
            "event": "tool_result",
            "turn": 1,
            "name": "big",
            "output": "A" * 50_000,
        },
    )
    state = run_state_json(h.store, run_id)
    outputs = [event.get("output", "") for event in state["events"]]
    assert any(text.endswith("...[truncated]") for text in outputs)
    assert all(len(text) < 50_000 for text in outputs)


# ---- run resolution ---------------------------------------------------------


def test_missing_run_id_is_not_found(tmp_path):
    h, _ = _harness_with_run(tmp_path)
    state = run_state_json(h.store, "run-20261227-zzzz")
    assert state["found"] is False
    assert state["status"] == "not_found"


def test_traversal_run_id_is_not_found(tmp_path):
    h, _ = _harness_with_run(tmp_path)
    for bad in ("../etc/passwd", "..", "a/../b", "/abs/path"):
        state = run_state_json(h.store, bad)
        assert state["found"] is False, bad


def test_empty_run_id_with_no_runs_is_not_found(tmp_path):
    h = Harness(tmp_path)
    h.init(name="Empty", track="engineer", mode="guided")
    state = run_state_json(h.store, "")
    assert state["found"] is False


def test_empty_run_id_picks_the_run(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    state = run_state_json(h.store, "")
    assert state["found"] is True
    assert state["run_id"] == run_id


# ---- findings and leads -----------------------------------------------------


def test_findings_and_leads_surface_from_case(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    case = h.store.load_case()
    case["hypotheses"] = [
        {"id": "H-1", "title": "open IDOR lead", "status": "open", "risk": "read_only"},
        {"id": "H-2", "title": "proven IDOR", "status": "proven", "severity": "high"},
    ]
    h.store.save_case(case)
    state = run_state_json(h.store, run_id)
    assert [item["id"] for item in state["leads"]] == ["H-1"]
    assert [item["id"] for item in state["findings"]] == ["H-2"]


# ---- routes (no real socket) ------------------------------------------------


def test_root_route_serves_html(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    handler = make_handler(h.store, run_id)
    status, headers, body = _drive(handler, "/")
    assert status == 200
    assert headers["Content-Type"].startswith("text/html")
    assert b"Kaiken run viewer" in body


def test_state_route_serves_json(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    handler = make_handler(h.store, run_id)
    status, headers, body = _drive(handler, "/state.json?nocache=1")
    assert status == 200
    assert headers["Content-Type"].startswith("application/json")
    data = json.loads(body)
    assert data["run_id"] == run_id
    assert data["found"] is True


def test_unknown_route_is_404(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    handler = make_handler(h.store, run_id)
    for path in ("/secrets", "/../etc/passwd", "/state.json/extra", "/index.html"):
        status, _, _ = _drive(handler, path)
        assert status == 404, path


def test_non_loopback_host_header_is_forbidden(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    handler = make_handler(h.store, run_id)
    status, _, _ = _drive(handler, "/", headers={"Host": "evil.example.com"})
    assert status == 403


def test_loopback_host_header_is_allowed(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    handler = make_handler(h.store, run_id)
    status, _, _ = _drive(handler, "/", headers={"Host": "127.0.0.1:8787"})
    assert status == 200


def test_response_sets_security_headers(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    handler = make_handler(h.store, run_id)
    _, headers, _ = _drive(handler, "/")
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'none'" in headers["Content-Security-Policy"]


# ---- binding (loopback only) ------------------------------------------------


def test_build_server_binds_loopback(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    server = build_server(h.store, run_id, host="127.0.0.1", port=0)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()


def test_build_server_refuses_non_loopback_host(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    for host in ("0.0.0.0", "192.168.1.5", "example.com"):
        with pytest.raises(HarnessError):
            build_server(h.store, run_id, host=host, port=0)


def test_serve_run_refuses_non_loopback_host(tmp_path):
    h, run_id = _harness_with_run(tmp_path)
    with pytest.raises(HarnessError):
        serve_run(h.store, run_id, host="0.0.0.0", port=0)


# ---- the page never turns run data into live HTML ---------------------------


def test_page_uses_textcontent_not_innerhtml():
    assert "innerHTML" not in PAGE_HTML
    assert "insertAdjacentHTML" not in PAGE_HTML
    assert "document.write" not in PAGE_HTML
    assert "eval(" not in PAGE_HTML
    assert "textContent" in PAGE_HTML
    assert "createTextNode" in PAGE_HTML


def test_page_is_self_contained():
    lowered = PAGE_HTML.lower()
    assert "http://" not in lowered
    assert "https://" not in lowered
    assert "cdn" not in lowered
