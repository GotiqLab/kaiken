"""Unit tests for email-based login (kaiken.maillogin). No network: IMAP is faked."""

from __future__ import annotations

import imaplib
from email.message import EmailMessage

import pytest

from kaiken.errors import HarnessError
from kaiken.maillogin import (
    MailLoginResult,
    MailLoginSettings,
    fetch_login_secret,
)

PASSWORD = "sup3r-secret-app-password"
ENV = {
    "IMAP_HOST": "imap.example.test",
    "IMAP_USER": "agent@example.test",
    "IMAP_PASS": PASSWORD,
}


def _raw_message(sender: str, subject: str, body: str) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["Subject"] = subject
    msg.set_content(body)
    return msg.as_bytes()


class FakeIMAP:
    """A minimal stand-in for imaplib.IMAP4_SSL. Records how it was used."""

    def __init__(self, messages: list[dict], *, fail_login: bool = False) -> None:
        # messages: list of {"num": int, "epoch": float, "raw": bytes}, any order.
        self.messages = messages
        self.fail_login = fail_login
        self.login_args: tuple[str, str] | None = None
        self.selected: tuple[str, bool] | None = None
        self.closed = False
        self.logged_out = False

    def login(self, user: str, password: str):
        self.login_args = (user, password)
        if self.fail_login:
            raise imaplib.IMAP4.error("authentication failed")
        return ("OK", [b"logged in"])

    def select(self, mailbox: str, readonly: bool = False):
        self.selected = (mailbox, readonly)
        return ("OK", [str(len(self.messages)).encode()])

    def search(self, charset, *criteria):
        ids = " ".join(str(m["num"]) for m in self.messages).encode()
        return ("OK", [ids])

    def fetch(self, num: str, parts: str):
        n = int(num)
        for m in self.messages:
            if m["num"] == n:
                internaldate = imaplib.Time2Internaldate(m["epoch"])  # quoted "..."
                raw = m["raw"]
                header = f"{n} (INTERNALDATE {internaldate} RFC822 {{{len(raw)}}}".encode()
                return ("OK", [(header, raw), b")"])
        return ("OK", [None])

    def close(self):
        self.closed = True
        return ("OK", [b""])

    def logout(self):
        self.logged_out = True
        return ("BYE", [b""])


def _settings(**overrides) -> MailLoginSettings:
    base = dict(
        host_env="IMAP_HOST",
        user_env="IMAP_USER",
        password_env="IMAP_PASS",
        extract_pattern=r"code is (\d{6})",
        sender_pattern=r"auth@service\.test",
        subject_pattern=r"login code",
        timeout_seconds=5.0,
        poll_interval_seconds=1.0,
    )
    base.update(overrides)
    return MailLoginSettings(**base)


def _factory_for(fake: FakeIMAP):
    calls: list[tuple] = []

    def factory(host, port, timeout):
        calls.append((host, port, timeout))
        return fake

    factory.calls = calls  # type: ignore[attr-defined]
    return factory


# ---- happy paths -----------------------------------------------------------


def test_extracts_otp_from_newest_matching_message():
    now = 1_700_000_000.0
    older = _raw_message("auth@service.test", "Your login code", "Your code is 111111 now.")
    newest = _raw_message("auth@service.test", "Your login code", "Your code is 654321 now.")
    fake = FakeIMAP(
        [
            {"num": 1, "epoch": now - 20, "raw": older},
            {"num": 2, "epoch": now - 10, "raw": newest},
        ]
    )
    result = fetch_login_secret(
        _settings(),
        allow_write=True,
        environ=ENV,
        imap_factory=_factory_for(fake),
        monotonic=lambda: 0.0,
        wall_clock=lambda: now,
        sleep=lambda _s: None,
    )
    assert result.found is True
    assert result.value == "654321"  # the newest message wins
    assert result.is_link is False
    # Mailbox was opened read-only, never written to.
    assert fake.selected == ("INBOX", True)
    assert fake.login_args == ("agent@example.test", PASSWORD)


def test_extracts_magic_link():
    now = 1_700_000_000.0
    link = "https://app.example.test/verify?token=abc123DEF"
    raw = _raw_message("auth@service.test", "Finish your login code", f"Click {link} to sign in.")
    fake = FakeIMAP([{"num": 7, "epoch": now - 5, "raw": raw}])
    result = fetch_login_secret(
        _settings(extract_pattern=r"https://\S+/verify\?token=\S+"),
        allow_write=True,
        environ=ENV,
        imap_factory=_factory_for(fake),
        monotonic=lambda: 0.0,
        wall_clock=lambda: now,
        sleep=lambda _s: None,
    )
    assert result.found is True
    assert result.value == link
    assert result.is_link is True


# ---- timeout ---------------------------------------------------------------


def test_times_out_cleanly_when_no_message():
    now = 1_700_000_000.0
    # A message that does not match the subject/sender, so nothing is extracted.
    raw = _raw_message("noreply@other.test", "Newsletter", "nothing useful here")
    fake = FakeIMAP([{"num": 1, "epoch": now - 5, "raw": raw}])
    slept: list[float] = []
    clock = iter([0.0, 100.0])  # deadline = 0 + 5; second read (100) is past it
    result = fetch_login_secret(
        _settings(),
        allow_write=True,
        environ=ENV,
        imap_factory=_factory_for(fake),
        monotonic=lambda: next(clock),
        wall_clock=lambda: now,
        sleep=lambda s: slept.append(s),
    )
    assert result.found is False
    assert result.value == ""
    assert slept == []  # deadline already passed, so no sleeping
    assert fake.closed and fake.logged_out  # still cleaned up


def test_ignores_message_older_than_max_age():
    now = 1_700_000_000.0
    stale = _raw_message("auth@service.test", "Your login code", "Your code is 999999 now.")
    fake = FakeIMAP([{"num": 1, "epoch": now - 10_000, "raw": stale}])  # far older than max age
    clock = iter([0.0, 100.0])
    result = fetch_login_secret(
        _settings(max_message_age_seconds=300.0),
        allow_write=True,
        environ=ENV,
        imap_factory=_factory_for(fake),
        monotonic=lambda: next(clock),
        wall_clock=lambda: now,
        sleep=lambda _s: None,
    )
    assert result.found is False


# ---- secret hygiene --------------------------------------------------------


def test_never_leaks_password_on_success():
    now = 1_700_000_000.0
    raw = _raw_message("auth@service.test", "Your login code", "Your code is 654321 now.")
    fake = FakeIMAP([{"num": 1, "epoch": now - 5, "raw": raw}])
    result = fetch_login_secret(
        _settings(),
        allow_write=True,
        environ=ENV,
        imap_factory=_factory_for(fake),
        monotonic=lambda: 0.0,
        wall_clock=lambda: now,
        sleep=lambda _s: None,
    )
    blob = repr(result) + result.safe_summary()
    assert PASSWORD not in blob
    assert "654321" not in result.safe_summary()  # the extracted value stays out of the summary


def test_never_leaks_password_on_login_failure():
    fake = FakeIMAP([], fail_login=True)
    with pytest.raises(HarnessError) as excinfo:
        fetch_login_secret(
            _settings(),
            allow_write=True,
            environ=ENV,
            imap_factory=_factory_for(fake),
            monotonic=lambda: 0.0,
            wall_clock=lambda: 1_700_000_000.0,
            sleep=lambda _s: None,
        )
    assert PASSWORD not in str(excinfo.value)
    assert "IMAP_PASS" in str(excinfo.value)  # names the env var, not the value
    assert fake.logged_out  # connection closed even on failure


# ---- gating and invalid settings -------------------------------------------


def test_refuses_without_allow_write():
    calls: list = []

    def factory(host, port, timeout):
        calls.append((host, port, timeout))
        return FakeIMAP([])

    with pytest.raises(HarnessError, match="--allow-write"):
        fetch_login_secret(_settings(), allow_write=False, environ=ENV, imap_factory=factory)
    assert calls == []  # never even connected


def test_refuses_when_credential_env_missing():
    fake = FakeIMAP([])
    factory = _factory_for(fake)
    with pytest.raises(HarnessError, match="IMAP_PASS"):
        fetch_login_secret(
            _settings(),
            allow_write=True,
            environ={"IMAP_HOST": "imap.example.test", "IMAP_USER": "u"},  # no IMAP_PASS
            imap_factory=factory,
        )
    assert factory.calls == []  # missing credential fails before any connection


def test_settings_reject_raw_secret_in_env_field():
    with pytest.raises(HarnessError, match="environment variable name"):
        _settings(password_env="sup3r-secret-app-password")  # a value, not an env name


def test_settings_require_a_match_pattern():
    with pytest.raises(HarnessError, match="sender_pattern or subject_pattern"):
        _settings(sender_pattern="", subject_pattern="")


def test_settings_reject_bad_extract_regex():
    with pytest.raises(HarnessError, match="extract_pattern"):
        _settings(extract_pattern=r"(unclosed")


def test_settings_reject_non_tls_host_value():
    now = 1_700_000_000.0
    fake = FakeIMAP([])
    with pytest.raises(HarnessError, match="IMAP over TLS"):
        fetch_login_secret(
            _settings(),
            allow_write=True,
            environ={**ENV, "IMAP_HOST": "imap://imap.example.test"},
            imap_factory=_factory_for(fake),
            monotonic=lambda: 0.0,
            wall_clock=lambda: now,
            sleep=lambda _s: None,
        )


def test_from_mapping_rejects_unknown_key():
    with pytest.raises(HarnessError, match="unknown email login setting"):
        MailLoginSettings.from_mapping(
            {
                "host_env": "IMAP_HOST",
                "user_env": "IMAP_USER",
                "password_env": "IMAP_PASS",
                "extract_pattern": r"(\d{6})",
                "subject_pattern": "login",
                "surprise": "x",
            }
        )


# --- loop tool (_mail_login_tool) ---------------------------------------------


def test_mail_login_tool_returns_value_on_hit(monkeypatch):
    from kaiken.loop import _mail_login_tool

    captured = {}

    def fake_fetch(settings, *, allow_write):
        captured["allow_write"] = allow_write
        return MailLoginResult(
            found=True, value="https://t/magic", is_link=True, subject="Login", sender="a@b"
        )

    monkeypatch.setattr("kaiken.maillogin.fetch_login_secret", fake_fetch)
    out = _mail_login_tool(_settings()).handler()
    assert captured["allow_write"] is True  # the tool completes the gated login
    assert "https://t/magic" in out
    assert "link" in out


def test_mail_login_tool_summary_on_miss(monkeypatch):
    from kaiken.loop import _mail_login_tool

    monkeypatch.setattr(
        "kaiken.maillogin.fetch_login_secret",
        lambda settings, *, allow_write: MailLoginResult(found=False),
    )
    out = _mail_login_tool(_settings()).handler()
    assert "no matching message" in out
    assert "https://" not in out


# --- CLI gate: email login needs --allow-write --------------------------------


def test_cli_build_email_login_requires_allow_write(tmp_path):
    import argparse

    from kaiken.cli import _build_email_login
    from kaiken.errors import HarnessError

    path = tmp_path / "mail.json"
    path.write_text(
        '{"host_env": "IMAP_HOST", "user_env": "IMAP_USER", "password_env": "IMAP_PASS",'
        ' "extract_pattern": "code is (\\\\d{6})", "subject_pattern": "login"}'
    )
    with pytest.raises(HarnessError, match="allow-write"):
        _build_email_login(argparse.Namespace(email_login_file=str(path), allow_write=False))
    built = _build_email_login(argparse.Namespace(email_login_file=str(path), allow_write=True))
    assert built is not None
    assert built.host_env == "IMAP_HOST"
    assert _build_email_login(argparse.Namespace(email_login_file="", allow_write=True)) is None
