"""Authenticated CORS browser proof: validation, verdicts, budget and fake browser."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from kaiken import auth, corsproof, traffic
from kaiken import browser as browser_module
from kaiken.browser import BrowserManager, BrowserSession
from kaiken.errors import HarnessError
from kaiken.scope import ScopePolicy
from kaiken.service import Harness
from kaiken.tools import _store_response_cookies

API = "https://api.test/profile"
COOKIE = "SECRETCOOKIEVALUE123"


def _harness(tmp_path: Path, *, budget: int = 20) -> Harness:
    harness = Harness(tmp_path)
    harness.init(name="CORS proof test")
    harness.set_field("scope.authorization", "Self-owned CORS test range")
    harness.set_field("scope.allow", ["https://api.test"])
    harness.set_field("scope.budget", {"max_requests": budget})
    harness.set_field("scope.rules", ["Read-only unless approved; local test range only."])
    return harness


def _jar(harness: Harness, jar: str = "probe") -> None:
    case = harness.case()
    _store_response_cookies(
        harness,
        str(case["id"]),
        jar,
        [f"sid={COOKIE}; Path=/; SameSite=Lax; HttpOnly"],
        API,
    )


def _check(readable: bool, fields: dict[str, str] | None = None, status: int = 0) -> dict:
    return {
        "readable": readable,
        "status": status if readable else 0,
        "content_type": "application/json" if readable else "",
        "bytes": 28 if readable else 0,
        "fields": fields if readable else {},
    }


class FakeManager:
    def __init__(self, checks: dict, sent: dict | None = None) -> None:
        self.checks = checks
        self.sent = sent or {}
        self.calls: list[dict] = []

    def cors_proof(self, **kwargs):
        self.calls.append(kwargs)
        return {"checks": self.checks, "sent": self.sent}


def _available(monkeypatch, available: bool = True, hint: str = "install-hint") -> None:
    monkeypatch.setattr(
        browser_module,
        "browser_extra_status",
        lambda: {"available": available, "extra": "browser", "install": "" if available else hint},
    )


def test_browser_extra_status_missing_playwright_has_install_guidance(monkeypatch):
    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)
    status = browser_module.browser_extra_status()
    assert status["available"] is False
    assert status["extra"] == "browser"
    assert "browser extra" in status["install"]
    assert "playwright install chromium" in status["install"]
    assert "kaiken doctor" in status["install"]


def test_prepare_validates_scope_origin_identity_and_cookies(tmp_path):
    harness = _harness(tmp_path)
    _jar(harness)
    with pytest.raises(HarnessError, match="outside recorded scope"):
        corsproof.prepare(harness, url="https://evil.test/profile", cookie_jar="probe")
    with pytest.raises(HarnessError, match="different from the API origin"):
        corsproof.prepare(harness, url=API, origin="https://api.test", cookie_jar="probe")
    with pytest.raises(HarnessError, match="authenticated identity"):
        corsproof.prepare(harness, url=API, identity="none")
    with pytest.raises(HarnessError, match="no cookies"):
        corsproof.prepare(harness, url=API, cookie_jar="missing")
    with pytest.raises(HarnessError, match="approved_origin"):
        corsproof.prepare(
            harness,
            url=API,
            origin="https://attacker.test",
            approved_origin="https://evil.test",
            cookie_jar="probe",
        )
    plan = corsproof.prepare(
        harness, url=API, origin="https://attacker.test/", cookie_jar="probe"
    )
    assert plan.api_url == API
    assert plan.controlled_origin == "https://attacker.test"
    assert plan.approved_origin == "https://api.test"
    assert plan.cookie_jar == "probe"
    assert plan.cookies[0]["sameSite"] == "Lax"
    assert plan.cookies[0]["value"] == COOKIE
    assert plan.cookie_values == [COOKIE]
    # Validation never spends a request.
    assert harness.case()["usage"]["http_requests"] == 0


def test_prepare_uses_named_identity_saved_cookie_jar(tmp_path):
    harness = _harness(tmp_path)
    harness.set_field(
        "scope.identities",
        [
            {
                "name": "alice",
                "role": "test customer",
                "login_url": "https://api.test/login",
                "fields": [
                    {"name": "username", "value": "alice"},
                    {"name": "password", "env": "ALICE_TEST_PASSWORD"},
                ],
                "success": {"status": 200},
            }
        ],
    )
    with pytest.raises(HarnessError, match="no saved session"):
        corsproof.prepare(harness, url=API, identity="alice")
    case_id = str(harness.case()["id"])
    _store_response_cookies(
        harness,
        case_id,
        "user-alice",
        [f"sid={COOKIE}; Path=/; SameSite=Lax; HttpOnly"],
        API,
    )
    auth._record_session(harness, case_id, "alice", {"login_request": "REQ-1"})
    plan = corsproof.prepare(harness, url=API, identity="alice")
    assert plan.identity == "alice"
    assert plan.cookie_jar == "user-alice"
    assert plan.cookies[0]["name"] == "sid"
    with pytest.raises(HarnessError, match="uses only its own saved session"):
        corsproof.prepare(
            harness, url=API, identity="alice", cookie_jar="probe"
        )


def test_run_reports_authenticated_readable_fields_without_secrets(tmp_path, monkeypatch):
    harness = _harness(tmp_path)
    _jar(harness)
    _available(monkeypatch)
    checks = {
        "controlled_origin_authenticated": _check(True, {"displayName": "string"}, 200),
        "controlled_origin_unauthenticated": _check(False),
        "approved_origin_authenticated": _check(True, {"displayName": "string"}, 200),
    }
    sent = {
        name: [{"method": "GET", "url": API, "resource_type": "fetch"}]
        for name in checks
    }
    manager = FakeManager(checks, sent)
    text = corsproof.run(
        harness,
        manager,
        url=API,
        origin="https://attacker.test",
        identity="operator",
        cookie_jar="probe",
    )
    result = json.loads(text)
    assert result["verdict"] == "authenticated_cross_origin_readable"
    assert result["credential_dependent"] is True
    assert result["approved_origin_control_readable"] is True
    assert result["checks"]["controlled_origin_authenticated"]["fields"] == {
        "displayName": "string"
    }
    assert result["requests_budgeted"] == 3
    assert result["requests_logged"] == 3
    assert result["browser_extra"] == "available"
    assert "wildcard" in result["preflight_note"].lower()
    assert COOKIE not in text
    assert "Demo" not in text
    assert manager.calls[0]["cookies"][0]["value"] == COOKIE
    assert harness.case()["usage"]["http_requests"] == 3
    entries = traffic.case_entries(harness)
    assert len(entries) == 3
    assert {entry["via"] for entry in entries} == {"browser"}
    evidence = harness.store.evidence_path().read_text(encoding="utf-8")
    assert COOKIE not in evidence


def test_run_wildcard_preflight_header_is_not_proof(tmp_path, monkeypatch):
    harness = _harness(tmp_path)
    _jar(harness)
    _available(monkeypatch)
    checks = {
        "controlled_origin_authenticated": _check(False),
        "controlled_origin_unauthenticated": _check(False),
        "approved_origin_authenticated": _check(True, {"displayName": "string"}, 200),
    }
    manager = FakeManager(checks)
    result = json.loads(
        corsproof.run(
            harness, manager, url=API, origin="https://attacker.test", cookie_jar="probe"
        )
    )
    assert result["verdict"] == "blocked_by_browser"
    assert result["credential_dependent"] is False
    assert result["approved_origin_control_readable"] is True
    assert result["checks"]["controlled_origin_authenticated"]["readable"] is False


def test_run_public_and_control_unclear_verdicts(tmp_path, monkeypatch):
    harness = _harness(tmp_path)
    _jar(harness)
    _available(monkeypatch)
    same = _check(True, {"name": "string"}, 200)
    public = FakeManager(
        {
            "controlled_origin_authenticated": same,
            "controlled_origin_unauthenticated": same,
            "approved_origin_authenticated": same,
        }
    )
    result = json.loads(
        corsproof.run(harness, public, url=API, origin="https://attacker.test", cookie_jar="probe")
    )
    assert result["verdict"] == "cross_origin_readable_not_credential_dependent"
    assert result["credential_dependent"] is False

    # Fresh budget for a second proof.
    harness2 = _harness(tmp_path / "second")
    _jar(harness2)
    unclear = FakeManager(
        {
            "controlled_origin_authenticated": _check(True, {"x": "string"}, 200),
            "controlled_origin_unauthenticated": _check(False),
            "approved_origin_authenticated": _check(False),
        }
    )
    result = json.loads(
        corsproof.run(harness2, unclear, url=API, origin="https://attacker.test", cookie_jar="probe")
    )
    assert result["verdict"] == "cross_origin_readable_control_unclear"
    assert result["approved_origin_control_readable"] is False


def test_run_budget_and_missing_browser_do_not_spend(tmp_path, monkeypatch):
    harness = _harness(tmp_path, budget=2)
    _jar(harness)
    _available(monkeypatch)
    manager = FakeManager({})
    with pytest.raises(HarnessError, match="needs 3 request"):
        corsproof.run(harness, manager, url=API, origin="https://attacker.test", cookie_jar="probe")
    assert manager.calls == []
    assert harness.case()["usage"]["http_requests"] == 0

    harness2 = _harness(tmp_path / "missing", budget=20)
    _jar(harness2)
    _available(monkeypatch, False, hint="pinned browser install hint")
    with pytest.raises(HarnessError, match="pinned browser install hint"):
        corsproof.run(harness2, FakeManager({}), url=API, origin="https://attacker.test", cookie_jar="probe")
    assert harness2.case()["usage"]["http_requests"] == 0


def test_run_refuses_closed_case_and_disabled_browser(tmp_path, monkeypatch):
    harness = _harness(tmp_path)
    _jar(harness)
    _available(monkeypatch)
    harness.close("done")
    with pytest.raises(HarnessError, match="closed"):
        corsproof.run(harness, FakeManager({}), url=API, origin="https://attacker.test", cookie_jar="probe")
    harness2 = _harness(tmp_path / "disabled")
    _jar(harness2)
    with pytest.raises(HarnessError, match="browser tool is disabled"):
        corsproof.run(harness2, None, url=API, origin="https://attacker.test", cookie_jar="probe")
    assert harness2.case()["usage"]["http_requests"] == 0
    disabled = FakeManager({})
    disabled.enabled = False
    with pytest.raises(HarnessError, match="browser tool is disabled"):
        corsproof.run(
            harness2, disabled, url=API, origin="https://attacker.test", cookie_jar="probe"
        )
    assert disabled.calls == []
    assert harness2.case()["usage"]["http_requests"] == 0


class _FakeDevTools:
    def __init__(self, page):
        self.page = page
        self.handlers = {}
        self.sent = []

    def on(self, event, handler):
        self.handlers[event] = handler

    def send(self, method, params=None):
        self.sent.append((method, params))


class _FakeRoute:
    def __init__(self, url, *, navigation=False, method="GET", resource_type="document"):
        self.request = SimpleNamespace(
            url=url,
            method=method,
            headers={},
            resource_type=resource_type,
            is_navigation_request=lambda: navigation,
        )
        self.result = None
        self.fulfilled = None

    def fulfill(self, **kwargs):
        self.result = "fulfill"
        self.fulfilled = kwargs

    def continue_(self):
        self.result = "continue"

    def abort(self, reason=None):
        self.result = ("abort", reason)


class _FakePage:
    def __init__(self, context, state):
        self.context = context
        self.state = state
        self.url = "about:blank"
        self.calls = []
        self.results = []

    def set_default_timeout(self, timeout):
        self.timeout = timeout

    def on(self, event, handler):
        self.calls.append(("on", event))

    def goto(self, url, timeout=None, wait_until=None):
        route = _FakeRoute(url, navigation=True, resource_type="document")
        self.context.route_handler(route)
        assert route.result == "fulfill", route.result
        assert "text/html" in route.fulfilled["content_type"]
        self.url = url
        self.calls.append(("goto", url, timeout, wait_until))

    def evaluate(self, script, arg=None):
        assert arg == self.state["api"]
        # Simulate the browser making the API fetch through the route handler.
        route = _FakeRoute(arg, navigation=False, resource_type="fetch")
        self.context.route_handler(route)
        assert route.result == "continue", route.result
        self.results.append(self.context.cookies)
        return self.state["evaluate"](self.url, list(self.context.cookies))


class _FakeContext:
    def __init__(self, browser, state):
        self.browser = browser
        self.state = state
        self.route_handler = None
        self.socket_handler = None
        self.cookies: list[dict] = []
        self.pages: list[_FakePage] = []
        self.devtools = []
        self.closed = False
        self.kwargs = {}

    def route(self, pattern, handler):
        assert pattern == "**/*"
        self.route_handler = handler

    def route_web_socket(self, pattern, handler):
        self.socket_handler = handler

    def add_cookies(self, cookies):
        self.cookies.extend(cookies)

    def new_cdp_session(self, page):
        devtools = _FakeDevTools(page)
        self.devtools.append(devtools)
        return devtools

    def new_page(self):
        page = _FakePage(self, self.state)
        self.pages.append(page)
        return page

    def close(self):
        self.closed = True


class _FakeBrowser:
    def __init__(self, state):
        self.state = state
        self.contexts: list[_FakeContext] = []
        self.closed = False

    def new_context(self, **kwargs):
        context = _FakeContext(self, self.state)
        context.kwargs = kwargs
        self.contexts.append(context)
        self.state["contexts"] = self.contexts
        return context

    def close(self):
        self.closed = True


class _FakeChromium:
    def __init__(self, state):
        self.state = state
        self.browser = None

    def launch(self, **kwargs):
        self.browser = _FakeBrowser(self.state)
        self.state["browser"] = self.browser
        self.state["launch_args"] = kwargs
        return self.browser


class _FakePlaywright:
    def __init__(self, state):
        self.state = state
        self.chromium = _FakeChromium(state)
        self.stopped = False

    def stop(self):
        self.stopped = True


class _FakeStarter:
    def __init__(self, state):
        self.state = state

    def start(self):
        playwright = _FakePlaywright(self.state)
        self.state["playwright"] = playwright
        return playwright


def _install_fake_playwright(monkeypatch, state):
    mod = ModuleType("playwright.sync_api")
    mod.sync_playwright = lambda: _FakeStarter(state)  # type: ignore[attr-defined]
    parent = ModuleType("playwright")
    parent.sync_api = mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", parent)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", mod)


def test_browser_session_cors_proof_uses_isolated_contexts_and_routes(tmp_path, monkeypatch):
    harness = _harness(tmp_path)
    _jar(harness)
    plan = corsproof.prepare(
        harness, url=API, origin="https://attacker.test", cookie_jar="probe"
    )
    state = {
        "api": API,
        "evaluate": lambda page_url, cookies: {
            "readable": bool(cookies),
            "status": 200 if cookies else 0,
            "content_type": "application/json" if cookies else "",
            "bytes": 20 if cookies else 0,
            "fields": {"displayName": "string"} if cookies else {},
            "error": "" if cookies else "Failed to fetch",
        },
    }
    _install_fake_playwright(monkeypatch, state)
    policy = ScopePolicy(harness)
    session = BrowserSession(tmp_path / "shots", policy)
    result = session.cors_proof(
        url=plan.api_url,
        origin=plan.controlled_origin,
        approved_origin=plan.approved_origin,
        cookies=plan.cookies,
    )
    contexts = state["contexts"][1:]
    assert len(contexts) == 3
    assert all(context.closed for context in contexts)
    # The controlled-origin checks have no cookies; the two authenticated checks do.
    assert contexts[0].cookies and contexts[1].cookies == [] and contexts[2].cookies
    assert all(context.kwargs["service_workers"] == "block" for context in contexts)
    # Isolated proof contexts rely on the route handler plus the scope proxy; a CDP
    # Fetch guard would conflict with locally fulfilled synthetic pages.
    assert all(context.devtools == [] for context in contexts)
    checks = result["checks"]
    assert checks["controlled_origin_authenticated"]["readable"] is True
    assert checks["controlled_origin_unauthenticated"]["readable"] is False
    assert checks["approved_origin_authenticated"]["readable"] is True
    assert result["sent"]["controlled_origin_authenticated"][0]["url"] == API
    # Synthetic page navigation was fulfilled locally, not sent to the network.
    for context in contexts:
        page = context.pages[0]
        assert any(call[0] == "goto" for call in page.calls)
        assert context.route_handler is not None
    # The browser was launched through the scope proxy.
    assert state["launch_args"]["proxy"]["server"].startswith("http://127.0.0.1:")
    session.close()


def test_browser_manager_cors_proof_passes_guard_and_delegates(tmp_path, monkeypatch):
    created: list[object] = []

    class FakeSession:
        def __init__(self, artifacts_dir, policy):
            self.artifacts_dir = artifacts_dir
            self.policy = policy
            self.calls = []
            self.closed = False
            self.blocked = []
            created.append(self)

        def cors_proof(self, **kwargs):
            self.calls.append(kwargs)
            return {"checks": {}, "sent": {}}

        def close(self):
            self.closed = True

    monkeypatch.setattr("kaiken.browser.BrowserSession", FakeSession)
    guard_calls = []
    manager = BrowserManager(
        tmp_path / "shots",
        ScopePolicy(_harness(tmp_path / "case")),
        guard=lambda: guard_calls.append(1),
    )
    manager.cors_proof(
        url=API,
        origin="https://attacker.test",
        approved_origin="https://api.test",
        cookies=[{"name": "sid", "value": "x"}],
    )
    assert len(created) == 1
    assert guard_calls == [1]
    assert created[0].calls[0]["url"] == API
    manager.close()
    assert created[0].closed is True
