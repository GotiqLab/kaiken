"""The identity-provisioning approval scope and its disposable-mailbox tools."""

from __future__ import annotations

from pathlib import Path

import pytest

from kaiken import identity
from kaiken.errors import HarnessError
from kaiken.service import WIDE_APPROVALS, Harness


def _case(tmp_path, allow=("http://target.test",), budget=20):
    Path(tmp_path).mkdir(parents=True, exist_ok=True)
    h = Harness(tmp_path)
    h.init(track="bounty", mode="pro")
    h.set_field("scope.authorization", "Self-owned local test range")
    h.set_field("scope.allow", list(allow))
    h.set_field("scope.budget", {"max_requests": budget})
    h.set_field("scope.rules", ["read only"])
    return h


def test_identity_provisioning_is_a_wide_approval_scope():
    assert "identity-provisioning" in WIDE_APPROVALS


def test_provision_mailbox_refused_before_approval(tmp_path):
    h = _case(tmp_path)
    with pytest.raises(HarnessError, match="identity-provisioning"):
        identity.provision_mailbox(h.case(), label="kreator")


def test_check_inbox_and_read_message_refused_before_approval(tmp_path):
    h = _case(tmp_path)
    case = h.case()
    mailbox = {"provider": "guerrillamail", "token": "fake"}
    with pytest.raises(HarnessError, match="identity-provisioning"):
        identity.check_inbox(case, mailbox)
    with pytest.raises(HarnessError, match="identity-provisioning"):
        identity.read_message(case, mailbox, "1")


def test_identity_provisioning_allowed_once_approved(tmp_path):
    h = _case(tmp_path)
    assert identity.identity_provisioning_allowed(h.case()) is False
    h.approve("identity-provisioning", "Need a test signup", "Owner")
    assert identity.identity_provisioning_allowed(h.case()) is True


def test_provision_mailbox_tries_every_provider_and_reports_failures(tmp_path, monkeypatch):
    h = _case(tmp_path)
    h.approve("identity-provisioning", "Need a test signup", "Owner")

    def boom(prefix: str) -> dict[str, str]:
        raise OSError("certificate hostname mismatch")

    broken = identity._Provider("broken-provider", boom, lambda m: [], lambda m, i: {})
    monkeypatch.setattr(identity, "_PROVIDERS", (broken,))

    with pytest.raises(HarnessError, match="broken-provider"):
        identity.provision_mailbox(h.case(), label="kreator")


def test_provision_mailbox_falls_back_to_a_working_provider(tmp_path, monkeypatch):
    h = _case(tmp_path)
    h.approve("identity-provisioning", "Need a test signup", "Owner")

    def boom(prefix: str) -> dict[str, str]:
        raise OSError("down for maintenance")

    def works(prefix: str) -> dict[str, str]:
        return {"address": f"{prefix}@example.test", "token": "tok-1"}

    broken = identity._Provider("broken-provider", boom, lambda m: [], lambda m, i: {})
    good = identity._Provider("good-provider", works, lambda m: [], lambda m, i: {})
    monkeypatch.setattr(identity, "_PROVIDERS", (broken, good))

    mailbox = identity.provision_mailbox(h.case(), label="kreator")
    assert mailbox["provider"] == "good-provider"
    assert mailbox["address"].endswith("@example.test")


def test_check_inbox_rejects_an_unknown_provider(tmp_path):
    h = _case(tmp_path)
    h.approve("identity-provisioning", "Need a test signup", "Owner")
    with pytest.raises(HarnessError, match="unknown mailbox provider"):
        identity.check_inbox(h.case(), {"provider": "not-a-real-one", "token": "x"})
