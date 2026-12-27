"""`kaiken scan` login: identity-file parsing, the write-approval gate and no stored secrets.

These tests reuse the scope.identities shape and login path that `kaiken run` and
the MCP server already use. No network, model or Docker is touched: the login recipe
is never run here, only parsed and stored.
"""

from __future__ import annotations

import json

import pytest

from kaiken.errors import HarnessError
from kaiken.gates import is_approved
from kaiken.scan import build_scan_plan, create_scan_case, load_identities, plan_task
from kaiken.service import Harness

TARGET = "http://127.0.0.1:9"
ALICE_SECRET = "alice-password-SECRET-should-never-be-stored"


def _alice(login_url: str = "/login") -> dict:
    """A named user whose password comes from an env var, never from the file."""
    return {
        "name": "alice",
        "role": "owner",
        "login_url": login_url,
        "fields": [
            {"name": "username", "value": "alice"},
            {"name": "password", "env": "ALICE_PASSWORD"},
        ],
        "success": {"status": 302, "location_contains": "/dashboard"},
    }


def _write_json(tmp_path, data) -> str:
    path = tmp_path / "identities.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


# ---- load_identities: parsing into the scope.identities shape ----------------


def test_load_identities_parses_list(tmp_path):
    path = _write_json(tmp_path, [_alice()])
    identities = load_identities(path)
    assert len(identities) == 1
    ident = identities[0]
    assert ident["name"] == "alice"
    assert ident["login_url"] == "/login"
    # The password field keeps only the env var name, never a value.
    password_field = next(f for f in ident["fields"] if f["name"] == "password")
    assert password_field == {"name": "password", "env": "ALICE_PASSWORD"}


def test_load_identities_accepts_single_object_and_wrapper(tmp_path):
    single = load_identities(_write_json(tmp_path, _alice()))
    assert [i["name"] for i in single] == ["alice"]
    wrapped = load_identities(_write_json(tmp_path, {"identities": [_alice()]}))
    assert [i["name"] for i in wrapped] == ["alice"]


def test_load_identities_empty_path_returns_empty():
    assert load_identities("") == []
    assert load_identities(None) == []


def test_load_identities_rejects_plaintext_secret(tmp_path):
    bad = _alice()
    bad["fields"] = [
        {"name": "username", "value": "alice"},
        {"name": "password", "value": "hunter2"},  # a literal secret, not an env var name
    ]
    with pytest.raises(HarnessError):
        load_identities(_write_json(tmp_path, bad))


def test_load_identities_rejects_secret_top_level_key(tmp_path):
    bad = _alice()
    bad["password"] = "hunter2"
    with pytest.raises(HarnessError):
        load_identities(_write_json(tmp_path, bad))


def test_load_identities_bad_json(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(HarnessError):
        load_identities(str(path))


def test_load_identities_missing_file(tmp_path):
    with pytest.raises(HarnessError):
        load_identities(str(tmp_path / "nope.json"))


# ---- the write-approval gate stays intact ------------------------------------


def test_scan_plan_refuses_login_without_allow_write():
    with pytest.raises(HarnessError) as exc:
        build_scan_plan(
            targets=[TARGET],
            authorized_by="Owner",
            identities=[_alice()],
            allow_write=False,
        )
    assert "--allow-write" in str(exc.value)


def test_scan_plan_refuses_login_with_only_allow_active():
    # --allow-active records active-tests, not http-write, so a login still cannot run.
    with pytest.raises(HarnessError):
        build_scan_plan(
            targets=[TARGET],
            authorized_by="Owner",
            identities=[_alice()],
            allow_active=True,
            allow_write=False,
        )


def test_scan_plan_allows_login_with_allow_write():
    plan = build_scan_plan(
        targets=[TARGET],
        authorized_by="Owner",
        identities=[_alice()],
        allow_write=True,
    )
    assert [i["name"] for i in plan.identities] == ["alice"]
    assert plan.allow_write is True


def test_scan_plan_without_identities_needs_no_write():
    plan = build_scan_plan(targets=[TARGET], authorized_by="Owner")
    assert plan.identities == []


# ---- create_scan_case: identities stored, approval recorded, secrets not kept -


def test_create_scan_case_stores_identities_and_http_write(tmp_path, monkeypatch):
    monkeypatch.setenv("ALICE_PASSWORD", ALICE_SECRET)
    plan = build_scan_plan(
        targets=[TARGET],
        authorized_by="Owner",
        identities=[_alice()],
        allow_write=True,
    )
    scoped, case = create_scan_case(Harness(tmp_path), plan)
    stored = case["scope"]["identities"]
    assert [i["name"] for i in stored] == ["alice"]
    # The login path reuses the existing http-write gate; --allow-write records it.
    assert is_approved(case, "http-write")
    # Re-reading the case from the scoped harness shows the same identity.
    assert [i["name"] for i in scoped.case()["scope"]["identities"]] == ["alice"]


def test_create_scan_case_never_persists_the_secret_value(tmp_path, monkeypatch):
    monkeypatch.setenv("ALICE_PASSWORD", ALICE_SECRET)
    plan = build_scan_plan(
        targets=[TARGET],
        authorized_by="Owner",
        identities=[_alice()],
        allow_write=True,
    )
    _scoped, case = create_scan_case(Harness(tmp_path), plan)
    # The secret value is read from the environment only at login time, never stored.
    assert ALICE_SECRET not in json.dumps(case, default=str)
    stored_fields = case["scope"]["identities"][0]["fields"]
    password_field = next(f for f in stored_fields if f["name"] == "password")
    assert "value" not in password_field
    assert password_field["env"] == "ALICE_PASSWORD"


# ---- the agent is told to use the existing login tool ------------------------


def test_plan_task_mentions_login_tool_when_identities_present():
    plan = build_scan_plan(
        targets=[TARGET],
        authorized_by="Owner",
        identities=[_alice()],
        allow_write=True,
    )
    task = plan_task(plan)
    assert "http_login" in task
    assert "alice" in task


def test_plan_task_has_no_login_line_without_identities():
    plan = build_scan_plan(targets=[TARGET], authorized_by="Owner")
    assert "http_login" not in plan_task(plan)
