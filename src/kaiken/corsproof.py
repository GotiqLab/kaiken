"""Authenticated CORS browser proof.

Runs three browser-enforced reads against one in-scope API URL:

1. controlled origin with the identity cookie jar
2. controlled origin without cookies
3. approved origin (default: the API origin) with the identity cookie jar

The controlled and approved pages are synthetic and fulfilled inside Chromium,
so those origins are never contacted. Only the in-scope API GETs leave the
browser, through the normal scope, proxy, ROE and budget checks. Only readable
field names and types are returned, never response values or cookies.
"""

from __future__ import annotations

import contextlib
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from kaiken import auth, traffic
from kaiken import browser as browser_module
from kaiken.errors import HarnessError
from kaiken.redact import mask_sensitive_text, mask_sensitive_url, scrub_secret_values
from kaiken.roe import roe_denial
from kaiken.scope import (
    case_traffic_ready,
    deny_rules,
    has_wide_grant,
    in_scope,
    scope_targets,
    url_access,
)

DEFAULT_CONTROLLED_ORIGIN = "https://kaiken-cors.test"
SYNTHETIC_PAGE_PATH = "/__kaiken_cors_proof__.html"
CHECKS_NEEDED = 3
CHECK_NAMES = (
    "controlled_origin_authenticated",
    "controlled_origin_unauthenticated",
    "approved_origin_authenticated",
)
_FIELD_KINDS = frozenset(
    {"string", "number", "boolean", "object", "array", "null", "undefined", "bigint"}
)

CORS_PAGE_HTML = (
    "<!doctype html><html><head><meta charset=utf-8>"
    "<title>Kaiken CORS proof</title></head>"
    "<body><p>Synthetic page for a controlled CORS proof.</p></body></html>"
)

_FETCH_SCRIPT = """async (url) => {
  const out = {
    readable: false, status: 0, content_type: "", bytes: 0,
    response_type: "", fields: {}, error: ""
  };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 9000);
  try {
    const response = await fetch(url, {
      method: "GET", credentials: "include", mode: "cors",
      redirect: "follow", signal: controller.signal
    });
    out.response_type = response.type || "";
    out.status = response.status;
    out.content_type = response.headers.get("content-type") || "";
    const text = await response.text();
    out.readable = true;
    out.bytes = text.length;
    let data;
    try { data = JSON.parse(text); } catch (error) { data = undefined; }
    if (data && typeof data === "object" && !Array.isArray(data)) {
      const keys = Object.keys(data);
      out.field_count = keys.length;
      for (const key of keys.slice(0, 50)) {
        const value = data[key];
        const kind = value === null ? "null"
          : Array.isArray(value) ? "array" : typeof value;
        out.fields[String(key).slice(0, 80)] = kind;
      }
    } else if (Array.isArray(data)) {
      out.is_array = true;
      out.array_length = data.length;
      if (data.length && data[0] && typeof data[0] === "object"
          && !Array.isArray(data[0])) {
        for (const key of Object.keys(data[0]).slice(0, 30)) {
          const value = data[0][key];
          const kind = value === null ? "null"
            : Array.isArray(value) ? "array" : typeof value;
          out.fields[String(key).slice(0, 80) + "[]"] = kind;
        }
      }
    } else {
      out.is_json = false;
    }
  } catch (error) {
    out.error = String((error && error.message) || error).slice(0, 300);
  } finally {
    clearTimeout(timer);
  }
  return out;
}"""


@dataclass
class ProofPlan:
    api_url: str
    api_origin: str
    controlled_origin: str
    approved_origin: str
    identity: str
    cookie_jar: str
    cookies: list[dict[str, Any]]
    cookie_values: list[str]
    case_id: str


def _normalize_origin(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise HarnessError(f"{label} must be an origin like {DEFAULT_CONTROLLED_ORIGIN}")
    raw = value.strip()
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise HarnessError(f"{label} is not a valid origin") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        raise HarnessError(f"{label} must be an http(s) origin")
    if parts.username or parts.password:
        raise HarnessError(f"{label} must be an origin without user info")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise HarnessError(f"{label} must be an origin only, with no path or query")
    host = parts.hostname.lower().rstrip(".")
    if not host:
        raise HarnessError(f"{label} must include a host")
    netloc = f"[{host}]" if ":" in host else host
    default_port = 80 if scheme == "http" else 443
    if port is not None and port != default_port:
        netloc += f":{port}"
    return f"{scheme}://{netloc}"


def _api_url(value: Any) -> tuple[str, str]:
    if not isinstance(value, str) or not value.strip():
        raise HarnessError("url is required, for example https://api.test/profile")
    url = value.strip().split("#", 1)[0]
    try:
        parts = urlsplit(url)
        _ = parts.port
    except ValueError:
        raise HarnessError("url is not a valid http(s) URL") from None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise HarnessError("url must be an absolute http(s) URL")
    if parts.username or parts.password:
        raise HarnessError("refused: url must not include user info")
    return url, _normalize_origin(f"{parts.scheme}://{parts.netloc}", "url origin")


def _resolve_identity(
    harness: Any, case: dict[str, Any], identity: Any, cookie_jar: Any
) -> tuple[str, str]:
    from kaiken import tools

    ident = identity.strip() if isinstance(identity, str) else ""
    if not ident:
        ident = "operator"
    if ident == "none":
        raise HarnessError(
            "refused: cors_proof needs an authenticated identity or cookie_jar; "
            "the unauthenticated control runs automatically"
        )
    named = None
    if ident not in ("operator", "custom"):
        named = auth.find_identity(case, ident)
        if named is None:
            raise HarnessError(auth.identity_not_found_message(case))
    jar = ""
    if cookie_jar:
        jar = tools._valid_jar_name(
            cookie_jar.strip() if isinstance(cookie_jar, str) else cookie_jar
        )
        if named is not None:
            expected = auth.session_jar_name(ident)
            if jar != expected:
                raise HarnessError(
                    f"refused: named user {ident!r} uses only its own saved session; "
                    "do not pass another cookie_jar."
                )
        else:
            tools._refuse_named_user_jar(case, jar)
    if named is not None:
        if not auth.session_ready(harness, case, ident):
            raise HarnessError(
                f"no saved session for named user {ident!r}. "
                f"Call kaiken_http_login(user={ident!r}) first."
            )
        if not jar:
            jar = auth.session_jar_name(ident)
    if not jar:
        raise HarnessError(
            "cors_proof needs an authenticated identity or cookie_jar. "
            "Pass identity=<named user> after kaiken_http_login, or cookie_jar=<jar> "
            "with cookies captured for the URL."
        )
    return ident, jar


def _cookie_objects(
    harness: Any, case_id: str, jar: str, url: str
) -> tuple[list[dict[str, Any]], list[str]]:
    from kaiken import tools

    data = tools._load_cookie_data(harness)
    records = tools._case_cookies(data, case_id, jar)
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    target_path = parsed.path or "/"
    cookies: list[dict[str, Any]] = []
    values: list[str] = []
    for name, record in records.items():
        if not isinstance(name, str) or not isinstance(record, dict):
            continue
        token = record.get("value")
        if not isinstance(token, str):
            continue
        rec_host = str(record.get("host") or "").lower().rstrip(".")
        domain = str(record.get("domain") or "").lower().lstrip(".")
        if (
            rec_host
            and host != rec_host
            and not (domain and (host == domain or host.endswith("." + domain)))
        ):
            continue
        secure = bool(record.get("secure"))
        if secure and scheme != "https":
            continue
        cookie_path = str(record.get("path") or "/")
        if not cookie_path.startswith("/"):
            cookie_path = "/" + cookie_path
        if cookie_path != "/" and not target_path.startswith(cookie_path):
            base = cookie_path.rstrip("/")
            if not base or (target_path != base and not target_path.startswith(base + "/")):
                continue
        value = tools._cookie_decrypt(harness, token)
        same_site = str(record.get("samesite") or "").strip().lower()
        mapped = {"strict": "Strict", "lax": "Lax", "none": "None"}.get(same_site, "Lax")
        if mapped == "None" and not secure:
            raise HarnessError(
                f"cookie {name!r} is SameSite=None without Secure; browsers reject it. "
                "Capture the session cookie again with its real attributes."
            )
        cookie: dict[str, Any] = {
            "name": name,
            "value": value,
            "domain": domain or host,
            "path": cookie_path,
            "secure": secure,
            "httpOnly": bool(record.get("httponly")),
            "sameSite": mapped,
        }
        cookies.append(cookie)
        values.append(value)
    return cookies, values


def prepare(
    harness: Any,
    *,
    url: Any,
    origin: Any = DEFAULT_CONTROLLED_ORIGIN,
    identity: Any = "",
    cookie_jar: Any = "",
    approved_origin: Any = "",
) -> ProofPlan:
    case = harness.case()
    browser_module.ensure_case_usable(case)
    if not case_traffic_ready(case):
        raise HarnessError(
            "refused: case is not ready for target traffic (check scope authorization, "
            "rules, status and time budget)"
        )
    api_url, api_origin = _api_url(url)
    targets = scope_targets(case)
    denied = deny_rules(case)
    access = url_access(api_url, targets, denied, allow_traversal=True)
    if not access.allowed:
        raise HarnessError(f"refused: {api_url} is outside recorded scope or denied")
    if access.traversal and not has_wide_grant(case, ("active-tests", "write-tests")):
        raise HarnessError(
            f"refused: {api_url} uses path traversal, which needs an active-tests or write-tests grant"
        )
    controlled = _normalize_origin(origin, "origin")
    if controlled == api_origin:
        raise HarnessError("origin must be different from the API origin for a cross-origin proof")
    approved = (
        _normalize_origin(approved_origin, "approved_origin") if approved_origin else api_origin
    )
    if approved != api_origin and not in_scope(approved + "/", targets, denied):
        raise HarnessError(
            f"refused: approved_origin {approved} is outside recorded scope or denied"
        )
    if controlled == approved:
        raise HarnessError("origin must be different from the approved_origin control")
    denial = roe_denial(
        case,
        tool="browser",
        action="cors_proof",
        method="GET",
        url=api_url,
        root=harness.store.root,
        check_rate_limit=False,
        consume_rate=False,
    )
    if denial:
        raise HarnessError(denial)
    ident, jar = _resolve_identity(harness, case, identity, cookie_jar)
    case_id = str(case.get("id", ""))
    cookies, values = _cookie_objects(harness, case_id, jar, api_url)
    if not cookies:
        host = urlsplit(api_url).hostname or api_url
        raise HarnessError(
            f"cookie jar {jar!r} has no cookies for {host}. Log in again or capture the "
            "session cookie before calling cors_proof."
        )
    return ProofPlan(
        api_url=api_url,
        api_origin=api_origin,
        controlled_origin=controlled,
        approved_origin=approved,
        identity=ident,
        cookie_jar=jar,
        cookies=cookies,
        cookie_values=values,
        case_id=case_id,
    )


def _reserve_budget(harness: Any) -> None:
    from kaiken import tools

    with harness.store.edit_lock():
        case = harness.case()
        browser_module.ensure_case_usable(case)
        limit = tools._budget_limit(case)
        usage = case.get("usage")
        if not isinstance(usage, dict):
            usage = {}
            case["usage"] = usage
        tools._check_time_budget(case, usage)
        used = int(usage.get("http_requests", 0) or 0)
        if used + CHECKS_NEEDED > limit:
            raise HarnessError(
                f"refused: CORS proof needs {CHECKS_NEEDED} request(s) but only "
                f"{max(0, limit - used)} left in the request budget ({limit})"
            )
        harness.store.assert_state_path(harness.store.evidence_path())
        usage["http_requests"] = used + CHECKS_NEEDED
        harness.store.save_case(case)


def _clean_check(session: Any, raw: Any) -> dict[str, Any]:
    data = raw if isinstance(raw, dict) else {}
    status = data.get("status")
    status_number = status if isinstance(status, int) and not isinstance(status, bool) else 0
    size = data.get("bytes")
    size_number = size if isinstance(size, int) and not isinstance(size, bool) else 0
    fields: dict[str, str] = {}
    raw_fields = data.get("fields")
    if isinstance(raw_fields, dict):
        for key in sorted(raw_fields)[:50]:
            kind = str(raw_fields[key]).lower()
            clean_key = session._redact(str(key))[:80]
            clean_key = mask_sensitive_text(clean_key, None)
            fields[clean_key] = kind if kind in _FIELD_KINDS else "unknown"
    out: dict[str, Any] = {
        "readable": bool(data.get("readable")),
        "status": status_number,
        "content_type": mask_sensitive_text(str(data.get("content_type") or "")[:120], None),
        "bytes": size_number,
        "fields": fields,
    }
    for key in ("response_type", "is_json", "is_array", "array_length", "field_count"):
        if key in data and isinstance(data[key], (str, bool, int)):
            out[key] = data[key]
    if data.get("error"):
        out["error"] = session._mask_event_text(data["error"])
    console = data.get("console")
    if isinstance(console, list):
        shown = [session._mask_event_text(item) for item in console[:4] if item]
        if shown:
            out["console"] = shown
    return out


def browser_checks(
    session: Any,
    *,
    url: str,
    origin: str,
    approved_origin: str,
    cookies: list[dict[str, Any]],
    timeout: int = 0,
) -> dict[str, Any]:
    timeout_ms = timeout or session.timeout_ms
    browser = session._browser
    marker: dict[str, Any] = {}
    marker_getter = getattr(session._scope, "marker_header", None)
    if callable(marker_getter):
        with contextlib.suppress(Exception):
            value = marker_getter()
            if isinstance(value, dict):
                marker = value
    specs = (
        ("controlled_origin_authenticated", origin, True),
        ("controlled_origin_unauthenticated", origin, False),
        ("approved_origin_authenticated", approved_origin, True),
    )
    checks: dict[str, Any] = {}
    sent_by_check: dict[str, list[dict[str, str]]] = {}
    for name, page_origin, with_cookies in specs:
        context: Any = None
        sent: list[dict[str, str]] = []
        try:
            context_kwargs: dict[str, Any] = {
                "viewport": {"width": 800, "height": 600},
                "user_agent": "kaiken-browser/0.2",
                "service_workers": "block",
            }
            if marker:
                context_kwargs["extra_http_headers"] = marker
            context = browser.new_context(**context_kwargs)
            if with_cookies:
                context.add_cookies(cookies)
            page_url = page_origin + SYNTHETIC_PAGE_PATH
            favicon_url = page_origin + "/favicon.ico"

            def route_handler(
                route: Any,
                *,
                page_url: str = page_url,
                favicon_url: str = favicon_url,
                sent: list[dict[str, str]] = sent,
            ) -> None:
                request = route.request
                req_url = str(request.url or "")
                method = str(request.method or "GET").upper()
                headers: Any = None
                with contextlib.suppress(Exception):
                    headers = dict(request.headers)
                is_nav = False
                with contextlib.suppress(Exception):
                    is_nav = bool(request.is_navigation_request())
                if method == "GET" and req_url == page_url and is_nav:
                    route.fulfill(
                        status=200,
                        content_type="text/html; charset=utf-8",
                        body=CORS_PAGE_HTML,
                    )
                    return
                if method == "GET" and req_url == favicon_url:
                    route.fulfill(status=204, body="")
                    return
                if session._permits(method, req_url, headers):
                    sent.append(
                        {
                            "method": method,
                            "url": req_url,
                            "resource_type": str(getattr(request, "resource_type", "") or "fetch")[
                                :30
                            ],
                        }
                    )
                    route.continue_()
                else:
                    route.abort("blockedbyclient")

            context.route("**/*", route_handler)
            context.route_web_socket("**/*", session._web_socket)
            page = context.new_page()
            # The route handler checks every request and the scope proxy checks every
            # connection (including redirect hops). A DevTools Fetch guard on top would
            # conflict with fulfilling the synthetic proof page locally.
            page.set_default_timeout(timeout_ms)
            console: list[str] = []

            def on_console(message: Any, *, console: list[str] = console) -> None:
                with contextlib.suppress(Exception):
                    kind = str(getattr(message, "type", "") or "log")[:20]
                    text = str(getattr(message, "text", "") or "")[:300]
                    console.append(f"{kind}: {text}")

            with contextlib.suppress(Exception):
                page.on("console", on_console)
            with contextlib.suppress(Exception):
                page.on("dialog", lambda dialog: dialog.dismiss())
            page.goto(page_url, timeout=timeout_ms, wait_until="load")
            raw_result = page.evaluate(_FETCH_SCRIPT, url)
            if isinstance(raw_result, dict) and console:
                raw_result = {**raw_result, "console": list(console)}
            checks[name] = _clean_check(session, raw_result)
        except Exception as exc:
            checks[name] = _clean_check(session, {"error": str(exc)})
        finally:
            if context is not None:
                with contextlib.suppress(Exception):
                    context.close()
            sent_by_check[name] = sent
    return {"checks": checks, "sent": sent_by_check}


def _shape(check: dict[str, Any]) -> tuple[bool, int, tuple[tuple[str, str], ...]]:
    fields = check.get("fields")
    pairs = tuple(sorted(fields.items())) if isinstance(fields, dict) else ()
    return bool(check.get("readable")), int(check.get("status") or 0), pairs


def _verdict(checks: dict[str, Any]) -> tuple[str, bool, str]:
    controlled = checks.get("controlled_origin_authenticated", {})
    unauth = checks.get("controlled_origin_unauthenticated", {})
    approved = checks.get("approved_origin_authenticated", {})
    readable = bool(controlled.get("readable"))
    approved_readable = bool(approved.get("readable"))
    credential_dependent = readable and (
        not unauth.get("readable") or _shape(controlled) != _shape(unauth)
    )
    fields = ", ".join(sorted((controlled.get("fields") or {}).keys())[:8]) or "none"
    if readable:
        if not approved_readable:
            verdict = "cross_origin_readable_control_unclear"
            summary = (
                "JavaScript on the controlled origin could read the response, but the "
                "approved-origin control with the same cookies was not readable. Check that "
                "the identity session is valid before relying on this result."
            )
        elif credential_dependent:
            verdict = "authenticated_cross_origin_readable"
            summary = (
                f"JavaScript on the controlled origin could read the authenticated response "
                f"(status {controlled.get('status', 0)}). Readable field names: {fields}. "
                "The unauthenticated control did not expose the same response, and the "
                "approved-origin control was readable."
            )
        else:
            verdict = "cross_origin_readable_not_credential_dependent"
            summary = (
                "JavaScript on the controlled origin could read the response, and the "
                "unauthenticated control could read the same shape. Treat it as a public or "
                "shared response unless another field shows identity-specific data."
            )
    elif approved_readable:
        verdict = "blocked_by_browser"
        summary = (
            "The browser blocked reading the response from the controlled origin. The "
            "approved-origin control was readable, so the identity session works same-origin "
            "but CORS blocks the cross-origin read."
        )
    else:
        verdict = "inconclusive"
        summary = (
            "Neither the controlled-origin read nor the approved-origin control was readable. "
            "Check that the URL answers, the identity session is valid, and the cookie can be "
            "sent from the browser."
        )
    return verdict, credential_dependent, summary


def run(
    harness: Any,
    browser_manager: Any,
    *,
    url: Any,
    origin: Any = DEFAULT_CONTROLLED_ORIGIN,
    identity: Any = "",
    cookie_jar: Any = "",
    approved_origin: Any = "",
    timeout: int = 0,
) -> str:
    if timeout and (
        not isinstance(timeout, int) or isinstance(timeout, bool) or not 100 <= timeout <= 60_000
    ):
        raise HarnessError("timeout must be between 100 and 60000 milliseconds")
    plan = prepare(
        harness,
        url=url,
        origin=origin,
        identity=identity,
        cookie_jar=cookie_jar,
        approved_origin=approved_origin,
    )
    if browser_manager is None or getattr(browser_manager, "enabled", True) is False:
        raise HarnessError("browser tool is disabled for this run")
    status = browser_module.browser_extra_status()
    if not status.get("available"):
        raise HarnessError(str(status.get("install") or browser_module.BROWSER_INSTALL_HINT))
    _reserve_budget(harness)
    raw = browser_manager.cors_proof(
        url=plan.api_url,
        origin=plan.controlled_origin,
        approved_origin=plan.approved_origin,
        cookies=plan.cookies,
        timeout=timeout,
    )
    checks_raw = raw.get("checks") if isinstance(raw, dict) else {}
    checks = {
        name: _clean_check_from_public(checks_raw.get(name))
        for name in CHECK_NAMES
        if isinstance(checks_raw, dict)
    }
    for name in CHECK_NAMES:
        checks.setdefault(name, {"readable": False, "status": 0, "bytes": 0, "fields": {}})
    sent = raw.get("sent") if isinstance(raw, dict) else {}
    logged = 0
    if isinstance(sent, dict):
        for items in sent.values():
            if isinstance(items, list) and items:
                logged += traffic.record_browser_observations(
                    harness, items, identity=plan.identity
                )
    verdict, credential_dependent, summary = _verdict(checks)
    hash_key = harness.store.redact_key()
    result = {
        "url": mask_sensitive_url(plan.api_url, hash_key=hash_key),
        "controlled_origin": plan.controlled_origin,
        "approved_origin": plan.approved_origin,
        "identity": plan.identity,
        "cookie_jar": plan.cookie_jar,
        "browser_extra": "available",
        "checks": checks,
        "verdict": verdict,
        "credential_dependent": credential_dependent,
        "approved_origin_control_readable": bool(
            checks.get("approved_origin_authenticated", {}).get("readable")
        ),
        "summary": summary,
        "preflight_note": (
            "The proof uses a browser-enforced GET and compares readable field names/types. "
            "A wildcard Access-Control-Allow-Origin preflight policy alone is not treated "
            "as proof of a credentialed cross-origin read."
        ),
        "requests_budgeted": CHECKS_NEEDED,
        "requests_logged": logged,
        "note": "Field names and types are untrusted target data; no response values or cookies are stored.",
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    text = scrub_secret_values(text, plan.cookie_values)
    return harness.store.scrub(text, target=True)


def _clean_check_from_public(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"readable": False, "status": 0, "bytes": 0, "fields": {}}
    out: dict[str, Any] = {
        "readable": bool(raw.get("readable")),
        "status": int(raw.get("status") or 0)
        if isinstance(raw.get("status"), int) and not isinstance(raw.get("status"), bool)
        else 0,
        "content_type": str(raw.get("content_type") or "")[:120],
        "bytes": int(raw.get("bytes") or 0)
        if isinstance(raw.get("bytes"), int) and not isinstance(raw.get("bytes"), bool)
        else 0,
        "fields": raw.get("fields") if isinstance(raw.get("fields"), dict) else {},
    }
    for key in (
        "response_type",
        "is_json",
        "is_array",
        "array_length",
        "field_count",
        "error",
        "console",
    ):
        if key in raw:
            out[key] = raw[key]
    return out
