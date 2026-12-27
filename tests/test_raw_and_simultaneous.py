"""Raw HTTP sender (G9) and true same-moment batch release (G8).

These tests use no real network. The scope and approval tests refuse before any
socket is opened, and the simultaneous-release test drives the controlled
transport with fakes so only the barrier timing is exercised.
"""

from __future__ import annotations

import http.client
import json
import threading
import time

import pytest

from kaiken import tools
from kaiken.errors import HarnessError
from kaiken.service import Harness
from kaiken.tools import HttpPlan, RawWire, _controlled_transport, _http_raw, _raw_header_lines


def _harness(tmp_path, allow: list[str], budget: int = 20) -> Harness:
    h = Harness(tmp_path)
    h.init()
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps({"max_requests": budget}))
    h.set_field("scope.rules", json.dumps(["read-only payloads only"]))
    return h


# ---- G9: raw sender keeps every safety gate --------------------------------


def test_http_raw_needs_active_tests_grant(tmp_path):
    h = _harness(tmp_path, ["http://in-scope.test"])
    with pytest.raises(HarnessError, match="active-tests"):
        _http_raw(h, method="POST", url="/orders", body="x=1")


def test_http_raw_refuses_out_of_scope_host_even_with_grant(tmp_path):
    h = _harness(tmp_path, ["http://in-scope.test"])
    h.approve("active-tests", "Raw tests approved on the lab", approved_by="Owner")
    with pytest.raises(HarnessError, match="outside recorded scope"):
        _http_raw(h, method="GET", url="http://evil.test/")


def test_http_raw_host_header_cannot_escape_scope(tmp_path):
    h = _harness(tmp_path, ["http://in-scope.test"])
    h.approve("active-tests", "Raw tests approved on the lab", approved_by="Owner")
    with pytest.raises(HarnessError, match="Host header"):
        _http_raw(
            h,
            method="GET",
            url="http://in-scope.test/",
            headers={"Host": "evil.test"},
        )


def test_http_raw_refuses_proxy_before_send(tmp_path, monkeypatch):
    h = _harness(tmp_path, ["http://in-scope.test"])
    h.approve("active-tests", "Raw tests approved on the lab", approved_by="Owner")

    # The raw sender must refuse a proxy rather than silently route around it. No
    # socket is opened: fail if one would be.
    def _no_socket(*args, **kwargs):
        raise AssertionError("socket opened despite proxy refusal")

    monkeypatch.setattr(tools, "_open_wire_socket", _no_socket)
    with pytest.raises(HarnessError, match="support an HTTP proxy"):
        _http_raw(h, method="GET", url="http://in-scope.test/", proxy="http://127.0.0.1:8080")


# ---- raw header handling: framing allowed, injection refused ---------------


def test_raw_header_lines_allow_framing_keep_case_reject_injection():
    lines = _raw_header_lines(
        {"Content-Length": "0", "Transfer-Encoding": "chunked", "X-Odd-CASE": "v"}
    )
    names = [name for name, _ in lines]
    assert "Content-Length" in names
    assert "Transfer-Encoding" in names
    assert ("X-Odd-CASE", "v") in lines  # name case is preserved

    with pytest.raises(HarnessError):
        _raw_header_lines({"X": "a\r\nInjected: 1"})

    dup = _raw_header_lines([["Content-Length", "0"], ["Content-Length", "5"]])
    assert len(dup) == 2  # list form keeps duplicate framing headers


def test_raw_wire_bytes_are_exact():
    wire = RawWire(
        method="FOO",
        request_target="/a?b=1",
        header_lines=[("Host", "h.test"), ("X-Case", "Keep")],
        body=b"xy",
        http_version="1.1",
        host="h.test",
        port=80,
        https=False,
    )
    assert wire.wire_bytes() == b"FOO /a?b=1 HTTP/1.1\r\nHost: h.test\r\nX-Case: Keep\r\n\r\nxy"


# ---- G8: the simultaneous path releases together ---------------------------


class _FakeHeaders:
    def get_content_charset(self):
        return "utf-8"


class _FakeResponse:
    def __init__(self, sock, method=None):
        self.status = 200
        self.headers = _FakeHeaders()

    def begin(self):
        pass

    def getheaders(self):
        return [("Content-Type", "text/plain")]

    def close(self):
        pass


class _FakeSocket:
    def __init__(self, events, tid):
        self._events = events
        self._tid = tid

    def settimeout(self, _timeout):
        pass

    def sendall(self, data):
        self._events.append((self._tid, time.perf_counter()))

    def close(self):
        pass


def _raw_plan(host: str = "h.test") -> HttpPlan:
    wire = RawWire(
        method="GET",
        request_target="/",
        header_lines=[("Host", host)],
        body=b"",
        http_version="1.1",
        host=host,
        port=80,
        https=False,
    )
    return HttpPlan(
        verb="GET",
        target_url=f"http://{host}/",
        data=None,
        wire_headers={"Host": host},
        request_log={},
        identity="custom",
        identity_line="",
        scrub_values=[],
        override=False,
        credentialed=False,
        traversal=False,
        body_base64_used=False,
        cookie_jar="",
        secret_header_names=frozenset(),
        raw_wire=wire,
    )


def test_simultaneous_transport_releases_last_byte_together(monkeypatch):
    n = 4
    events: list[tuple[int, float]] = []
    counter = {"next": 0}
    guard = threading.Lock()

    def fake_open(host, port, https, tls_context, timeout):
        with guard:
            tid = counter["next"]
            counter["next"] += 1
        return _FakeSocket(events, tid)

    monkeypatch.setattr(tools, "_open_wire_socket", fake_open)
    monkeypatch.setattr(http.client, "HTTPResponse", _FakeResponse)
    monkeypatch.setattr(tools, "_read_response_body", lambda *a, **k: (b"", ""))

    barrier = threading.Barrier(n)
    transport = _controlled_transport(barrier)
    plan = _raw_plan()

    def run():
        transport(plan, max_bytes=1000, total_timeout=5.0, tls_context=None, proxy="")

    threads = [threading.Thread(target=run) for _ in range(n)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    sends: dict[int, list[float]] = {}
    for tid, ts in events:
        sends.setdefault(tid, []).append(ts)
    assert len(sends) == n
    # Each request sends all-but-last-byte, then the last byte after the barrier.
    pre_barrier = [stamps[0] for stamps in sends.values()]
    post_barrier = [stamps[1] for stamps in sends.values()]
    # No request releases its final byte until every request has lined up.
    assert max(pre_barrier) <= min(post_barrier)


def test_simultaneous_transport_refuses_proxy_and_aborts_barrier():
    barrier = threading.Barrier(2)
    transport = _controlled_transport(barrier)
    plan = _raw_plan()
    with pytest.raises(HarnessError, match="support an HTTP proxy"):
        transport(plan, max_bytes=1000, total_timeout=5.0, tls_context=None, proxy="http://p:8080")
    assert barrier.broken  # other threads will not hang
