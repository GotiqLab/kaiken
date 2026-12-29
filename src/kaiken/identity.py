"""Disposable test-identity provisioning.

Authenticated testing often needs a real signup on the target, and nothing
should invent a mailbox on its own. This module gives Kaiken a human-approved
way to get a throwaway inbox instead: a person runs `kaiken approve
identity-provisioning` once, the same as `shell-network`, and after that the
agent can provision a mailbox and read it to finish a signup, a verification
link or an OTP, without stalling or making one up.

These calls are deliberately not checked against scope.allow/deny. The mail
provider is never the test target; it is an off-target utility host used only
to receive signup mail, so it is gated on one approval instead of the target
scope rules.
"""

from __future__ import annotations

import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

from kaiken.errors import HarnessError
from kaiken.gates import is_approved
from kaiken.scope import case_traffic_ready

_TIMEOUT = 10.0
_USER_AGENT = "kaiken-identity/1 (+https://gotiq.co)"
_NETWORK_ERRORS = (OSError, urllib.error.URLError, ValueError, KeyError, TimeoutError)


class _ProvisionFn(Protocol):
    def __call__(self, prefix: str) -> dict[str, str]: ...


class _CheckFn(Protocol):
    def __call__(self, mailbox: dict[str, Any]) -> list[dict[str, Any]]: ...


class _ReadFn(Protocol):
    def __call__(self, mailbox: dict[str, Any], message_id: str) -> dict[str, Any]: ...


@dataclass(frozen=True)
class _Provider:
    name: str
    provision: _ProvisionFn
    check: _CheckFn
    read: _ReadFn


def identity_provisioning_allowed(case: dict[str, Any]) -> bool:
    """Same shape as ShellNetworkPolicy._allowed, for the identity-provisioning scope."""
    return case_traffic_ready(case) and is_approved(case, "identity-provisioning")


def _refuse_unapproved() -> None:
    raise HarnessError(
        "identity-provisioning is not approved yet. Only a person can approve it: ask them to "
        'run `kaiken approve identity-provisioning --by "NAME" --reason "WHY"` in their own '
        "terminal, the same way shell-network is approved, then try again. Do not invent a "
        "mailbox or test account yourself."
    )


def _get_json(url: str) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
        return json.loads(response.read().decode("utf-8", "replace"))


def _safe_prefix(label: str) -> str:
    base = re.sub(r"[^a-z0-9-]+", "-", label.strip().lower()).strip("-") or "kaiken-test"
    return f"{base[:24]}-{secrets.token_hex(3)}"


def _guerrillamail_provision(prefix: str) -> dict[str, str]:
    data = _get_json(
        "https://api.guerrillamail.com/ajax.php?f=set_email_user"
        f"&email_user={urllib.parse.quote(prefix)}&lang=en"
    )
    return {"address": str(data["email_addr"]), "token": str(data["sid_token"])}


def _guerrillamail_check(mailbox: dict[str, Any]) -> list[dict[str, Any]]:
    data = _get_json(
        "https://api.guerrillamail.com/ajax.php?f=get_email_list&offset=0"
        f"&sid_token={urllib.parse.quote(str(mailbox['token']))}"
    )
    return [
        {
            "id": str(item.get("mail_id")),
            "from": str(item.get("mail_from", "")),
            "subject": str(item.get("mail_subject", "")),
            "excerpt": str(item.get("mail_excerpt", "")),
        }
        for item in data.get("list", [])
        if isinstance(item, dict)
    ]


def _guerrillamail_read(mailbox: dict[str, Any], message_id: str) -> dict[str, Any]:
    data = _get_json(
        "https://api.guerrillamail.com/ajax.php?f=fetch_email"
        f"&email_id={urllib.parse.quote(message_id)}"
        f"&sid_token={urllib.parse.quote(str(mailbox['token']))}"
    )
    return {
        "from": str(data.get("mail_from", "")),
        "subject": str(data.get("mail_subject", "")),
        "body": str(data.get("mail_body", "")),
    }


# Tried in order; a provider that is down or has a broken certificate this week
# is skipped rather than failing the whole call. Add more providers here, not
# a rewrite, when one goes away for good.
_PROVIDERS: tuple[_Provider, ...] = (
    _Provider("guerrillamail", _guerrillamail_provision, _guerrillamail_check, _guerrillamail_read),
)


def _provider_for(mailbox: dict[str, Any]) -> _Provider:
    name = mailbox.get("provider")
    for provider in _PROVIDERS:
        if provider.name == name:
            return provider
    raise HarnessError(f"unknown mailbox provider {name!r}")


def provision_mailbox(case: dict[str, Any], *, label: str = "") -> dict[str, Any]:
    """Create a disposable mailbox. Returns provider, address and token."""
    if not identity_provisioning_allowed(case):
        _refuse_unapproved()
    prefix = _safe_prefix(label)
    failures = []
    for provider in _PROVIDERS:
        try:
            mailbox = provider.provision(prefix)
        except _NETWORK_ERRORS as exc:
            failures.append(f"{provider.name}: {exc}")
            continue
        mailbox["provider"] = provider.name
        mailbox["label"] = label
        return mailbox
    raise HarnessError("every disposable mailbox provider failed: " + "; ".join(failures))


def check_inbox(case: dict[str, Any], mailbox: dict[str, Any]) -> list[dict[str, Any]]:
    """List messages waiting in a mailbox provision_mailbox created."""
    if not identity_provisioning_allowed(case):
        _refuse_unapproved()
    provider = _provider_for(mailbox)
    try:
        return provider.check(mailbox)
    except _NETWORK_ERRORS as exc:
        raise HarnessError(f"could not read the {provider.name} inbox: {exc}") from None


def read_message(case: dict[str, Any], mailbox: dict[str, Any], message_id: str) -> dict[str, Any]:
    """Read one message's sender, subject and body, for a verification link or OTP."""
    if not identity_provisioning_allowed(case):
        _refuse_unapproved()
    provider = _provider_for(mailbox)
    try:
        return provider.read(mailbox, message_id)
    except _NETWORK_ERRORS as exc:
        raise HarnessError(
            f"could not read message {message_id!r} from {provider.name}: {exc}"
        ) from None
