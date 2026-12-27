"""Complete an email-based login by reading the magic link or OTP from a mailbox.

Some targets only offer email login: they mail a one-time link or code instead of
accepting a password or a ready-made auth header. This module polls an IMAP
mailbox over TLS for the most recent message that matches a sender/subject
pattern and pulls the login link or OTP out of the body with a caller-supplied
regex. The extracted link or code is the only thing returned; the scan then uses
it in scope.

Safe by construction:

- Every credential (IMAP host, user, password/app-password) is read ONLY from
  environment variables named by the caller. The settings hold env var *names*,
  never raw secrets, exactly like ``scope.identities``. A raw value in a settings
  field is refused by name. Credentials are never written to the case, a log, the
  output, an error message, or the returned result.
- The mailbox is opened read-only (``SELECT`` with ``readonly=True``), so nothing
  in the target's inbox is modified or marked read.
- The connection is always IMAP over TLS (``imaplib.IMAP4_SSL``); there is no
  plaintext path.
- Everything is bounded: a socket timeout, a polling deadline, a cap on messages
  scanned per poll, and a cap on the bytes read from a message. The IMAP
  connection is always closed in a ``finally``.
- Message bodies are target-controlled, so any header shown is wrapped with
  :func:`wrap_untrusted` and masked with :func:`mask_sensitive_text`.
- The extracted link is returned, never followed here.

The caller gates this behind ``--allow-write`` (a login is a write), the same gate
``scope.identities`` already sits behind. :func:`fetch_login_secret` also refuses
to run unless ``allow_write=True`` is passed, so a mis-wired caller cannot bypass
the gate.
"""

from __future__ import annotations

import contextlib
import email
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from email.header import decode_header
from email.message import Message
from typing import Any

from kaiken.errors import HarnessError
from kaiken.redact import mask_sensitive_text
from kaiken.untrusted import wrap_untrusted

# Environment variable names only, never secret values (matches auth.ENV_NAME_RE).
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

DEFAULT_IMAP_PORT = 993
DEFAULT_MAILBOX = "INBOX"
DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_POLL_INTERVAL_SECONDS = 5.0
DEFAULT_MAX_MESSAGES = 10
DEFAULT_MAX_BODY_BYTES = 262_144
DEFAULT_MAX_MESSAGE_AGE_SECONDS = 600.0

_MAX_TIMEOUT_SECONDS = 1800.0
_MAX_MAILBOX_CHARS = 200
_MAX_PATTERN_CHARS = 2000
_SETTINGS_KEYS = frozenset(
    {
        "host_env",
        "user_env",
        "password_env",
        "port",
        "mailbox",
        "sender_pattern",
        "subject_pattern",
        "extract_pattern",
        "timeout_seconds",
        "poll_interval_seconds",
        "max_messages",
        "max_body_bytes",
        "max_message_age_seconds",
    }
)


def _require_env_name(value: Any, label: str) -> str:
    text = value if isinstance(value, str) else ""
    if not _ENV_NAME_RE.fullmatch(text):
        raise HarnessError(
            f"{label} must be an environment variable name such as KAIKEN_IMAP_PASSWORD, "
            "not a secret value. The mailbox credential never lives in the settings."
        )
    return text


def _checked_number(value: Any, label: str, low: float, high: float, default: float) -> float:
    if value is None:
        return float(default)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise HarnessError(f"{label} must be a number from {low} to {high}")
    number = float(value)
    if not low <= number <= high:
        raise HarnessError(f"{label} must be a number from {low} to {high}")
    return number


def _compile_pattern(value: Any, label: str, *, required: bool) -> re.Pattern[str] | None:
    if value is None or value == "":
        if required:
            raise HarnessError(f"{label} is required")
        return None
    if not isinstance(value, str):
        raise HarnessError(f"{label} must be a string regular expression")
    if len(value) > _MAX_PATTERN_CHARS:
        raise HarnessError(f"{label} is too long")
    try:
        return re.compile(value, re.IGNORECASE)
    except re.error as exc:
        raise HarnessError(f"{label} is not a valid regular expression: {exc}") from None


@dataclass
class MailLoginSettings:
    """Where to look and what to match. Holds env var names, never secrets.

    ``host_env``, ``user_env`` and ``password_env`` name the environment variables
    that hold the IMAP host, username and password/app-password. ``extract_pattern``
    pulls the login link or OTP from the message body (its first capture group when
    it has one, otherwise the whole match). At least one of ``sender_pattern`` or
    ``subject_pattern`` must be set so the poll cannot grab an arbitrary message.
    """

    host_env: str
    user_env: str
    password_env: str
    extract_pattern: str
    port: int = DEFAULT_IMAP_PORT
    mailbox: str = DEFAULT_MAILBOX
    sender_pattern: str = ""
    subject_pattern: str = ""
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS
    max_messages: int = DEFAULT_MAX_MESSAGES
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    max_message_age_seconds: float = DEFAULT_MAX_MESSAGE_AGE_SECONDS

    sender_re: re.Pattern[str] | None = field(default=None, init=False, repr=False)
    subject_re: re.Pattern[str] | None = field(default=None, init=False, repr=False)
    extract_re: re.Pattern[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.host_env = _require_env_name(self.host_env, "host_env")
        self.user_env = _require_env_name(self.user_env, "user_env")
        self.password_env = _require_env_name(self.password_env, "password_env")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or not 1 <= self.port <= 65_535
        ):
            raise HarnessError("port must be a whole number from 1 to 65535")
        mailbox = self.mailbox if isinstance(self.mailbox, str) else ""
        mailbox = mailbox.strip() or DEFAULT_MAILBOX
        if len(mailbox) > _MAX_MAILBOX_CHARS or any(
            ord(ch) < 0x20 or ord(ch) == 0x7F for ch in mailbox
        ):
            raise HarnessError("mailbox name is invalid")
        self.mailbox = mailbox
        self.extract_re = _compile_pattern(  # type: ignore[assignment]
            self.extract_pattern, "extract_pattern", required=True
        )
        self.sender_re = _compile_pattern(self.sender_pattern, "sender_pattern", required=False)
        self.subject_re = _compile_pattern(self.subject_pattern, "subject_pattern", required=False)
        if self.sender_re is None and self.subject_re is None:
            raise HarnessError(
                "set at least one of sender_pattern or subject_pattern so the poll matches a "
                "specific login message, not any mail in the inbox"
            )
        self.timeout_seconds = _checked_number(
            self.timeout_seconds,
            "timeout_seconds",
            1.0,
            _MAX_TIMEOUT_SECONDS,
            DEFAULT_TIMEOUT_SECONDS,
        )
        self.poll_interval_seconds = _checked_number(
            self.poll_interval_seconds,
            "poll_interval_seconds",
            0.5,
            300.0,
            DEFAULT_POLL_INTERVAL_SECONDS,
        )
        self.max_message_age_seconds = _checked_number(
            self.max_message_age_seconds,
            "max_message_age_seconds",
            1.0,
            86_400.0,
            DEFAULT_MAX_MESSAGE_AGE_SECONDS,
        )
        self.max_messages = int(
            _checked_number(self.max_messages, "max_messages", 1, 100, DEFAULT_MAX_MESSAGES)
        )
        self.max_body_bytes = int(
            _checked_number(
                self.max_body_bytes, "max_body_bytes", 256, 1_000_000, DEFAULT_MAX_BODY_BYTES
            )
        )

    @classmethod
    def from_mapping(cls, data: Any) -> MailLoginSettings:
        """Build settings from a dict (an identity file block or config), validated.

        Unknown keys and any field that carries a raw secret instead of an env var
        name are refused, so a settings file can never smuggle a password in.
        """
        if not isinstance(data, Mapping):
            raise HarnessError("email login settings must be an object")
        unknown = sorted(set(data) - _SETTINGS_KEYS)
        if unknown:
            raise HarnessError(
                "unknown email login setting(s): " + ", ".join(str(k) for k in unknown)
            )
        for required in ("host_env", "user_env", "password_env", "extract_pattern"):
            if required not in data:
                raise HarnessError(f"email login settings need {required}")
        return cls(
            host_env=data["host_env"],
            user_env=data["user_env"],
            password_env=data["password_env"],
            extract_pattern=data["extract_pattern"],
            port=data.get("port", DEFAULT_IMAP_PORT),
            mailbox=data.get("mailbox", DEFAULT_MAILBOX),
            sender_pattern=data.get("sender_pattern", ""),
            subject_pattern=data.get("subject_pattern", ""),
            timeout_seconds=data.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS),
            poll_interval_seconds=data.get("poll_interval_seconds", DEFAULT_POLL_INTERVAL_SECONDS),
            max_messages=data.get("max_messages", DEFAULT_MAX_MESSAGES),
            max_body_bytes=data.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES),
            max_message_age_seconds=data.get(
                "max_message_age_seconds", DEFAULT_MAX_MESSAGE_AGE_SECONDS
            ),
        )


@dataclass(frozen=True)
class MailLoginResult:
    """The extracted login secret, or a clean miss. Never holds a mailbox credential."""

    found: bool
    value: str = ""
    is_link: bool = False
    subject: str = ""
    sender: str = ""
    received_epoch: float | None = None

    def safe_summary(self) -> str:
        """A one-line summary safe to log: it never includes the extracted value."""
        if not self.found:
            return "mail login: no matching message arrived before the timeout"
        kind = "link" if self.is_link else "code"
        headers = wrap_untrusted(
            mask_sensitive_text(f"from={self.sender} subject={self.subject}"),
            "mailbox headers",
        )
        return (
            f"mail login: matched a message ({headers}); extracted a {kind} of "
            f"{len(self.value)} characters for the scan to use in scope"
        )


# ---- IMAP helpers ----------------------------------------------------------


def _default_imap_factory(host: str, port: int, timeout: float) -> Any:
    import imaplib

    return imaplib.IMAP4_SSL(host=host, port=port, timeout=timeout)


def _decode_header_value(raw: Any) -> str:
    if raw is None:
        return ""
    parts: list[str] = []
    try:
        for text, charset in decode_header(str(raw)):
            if isinstance(text, bytes):
                parts.append(text.decode(charset or "utf-8", errors="replace"))
            else:
                parts.append(text)
    except (LookupError, ValueError):
        return str(raw)
    return "".join(parts)


def _message_text(message: Message, limit: int) -> str:
    """Decoded text/plain and text/html bodies, concatenated and capped at ``limit``."""
    chunks: list[str] = []
    total = 0
    for part in message.walk():
        if total >= limit:
            break
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        disposition = str(part.get("Content-Disposition") or "").lower()
        if "attachment" in disposition:
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, (bytes, bytearray)):
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset, errors="replace")
        except LookupError:
            text = payload.decode("utf-8", errors="replace")
        chunks.append(text)
        total += len(text)
    return "".join(chunks)[:limit]


def _parse_fetch(fetch_data: Any, limit: int) -> tuple[Message, float | None] | None:
    """Pull the raw message bytes and INTERNALDATE epoch out of a FETCH response."""
    if not isinstance(fetch_data, (list, tuple)):
        return None
    header_line = b""
    raw: bytes | None = None
    for item in fetch_data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
            if isinstance(item[0], (bytes, bytearray)):
                header_line = bytes(item[0])
            raw = bytes(item[1])[: max(limit, 1024)]
        elif isinstance(item, (bytes, bytearray)) and b"INTERNALDATE" in item and not header_line:
            header_line = bytes(item)
    if raw is None:
        return None
    message = email.message_from_bytes(raw)
    return message, _internaldate_epoch(header_line)


def _internaldate_epoch(header_line: bytes) -> float | None:
    import imaplib

    if not header_line:
        return None
    try:
        parsed = imaplib.Internaldate2tuple(header_line)
    except (ValueError, TypeError):
        return None
    if parsed is None:
        return None
    try:
        return time.mktime(parsed)
    except (ValueError, OverflowError):
        return None


def _search_ids(conn: Any, mailbox: str, limit: int) -> list[str]:
    """Message ids in the mailbox, newest first, capped at ``limit``."""
    try:
        conn.select(mailbox, readonly=True)
        typ, data = conn.search(None, "ALL")
    except Exception:
        return []
    if typ != "OK" or not data:
        return []
    first = data[0]
    if isinstance(first, (bytes, bytearray)):
        tokens = first.split()
    elif isinstance(first, str):
        tokens = first.encode().split()
    else:
        return []
    ids: list[int] = []
    for token in tokens:
        try:
            ids.append(int(token))
        except ValueError:
            continue
    ids.sort(reverse=True)
    return [str(num) for num in ids[:limit]]


# ---- public entry point ----------------------------------------------------


def fetch_login_secret(
    settings: MailLoginSettings,
    *,
    allow_write: bool = False,
    environ: Mapping[str, str] | None = None,
    imap_factory: Callable[[str, int, float], Any] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> MailLoginResult:
    """Poll an IMAP mailbox over TLS and return the login link or OTP it mails.

    Credentials are read only from the environment variables named in ``settings``;
    they are never returned, logged or placed in an error. The connection is always
    TLS and the mailbox is opened read-only. The returned :class:`MailLoginResult`
    carries only the extracted secret (for the scan to use in scope) plus the matched
    message's header metadata. Times out cleanly with ``found=False`` when no matching
    message arrives.

    ``allow_write`` must be True: an email login is a write, gated like identities.
    The ``imap_factory``, ``monotonic``, ``wall_clock`` and ``sleep`` hooks exist so
    the poll can be driven by fakes in tests with no network.
    """
    if not allow_write:
        raise HarnessError(
            "email login submits a login, which is a write, so it runs only when the scan is "
            "launched with --allow-write. Nothing was read."
        )
    env = environ if environ is not None else _os_environ()
    host = _resolve_secret(env, settings.host_env, "IMAP host")
    user = _resolve_secret(env, settings.user_env, "IMAP username")
    password = _resolve_secret(env, settings.password_env, "IMAP password")
    if "://" in host or any(ch.isspace() for ch in host):
        # Never echo the host value: it is operator config, kept out of errors like a secret.
        raise HarnessError(
            f"the value of {settings.host_env} is not a plain IMAP hostname (no scheme or spaces). "
            "The connection is always IMAP over TLS."
        )
    factory = imap_factory or _default_imap_factory
    socket_timeout = min(settings.timeout_seconds, 60.0)
    try:
        conn = factory(host, settings.port, socket_timeout)
    except Exception as exc:  # surface as a user-facing error without the host
        raise HarnessError(
            f"could not open a TLS connection to the IMAP server named by {settings.host_env}: "
            f"{type(exc).__name__}"
        ) from None
    try:
        try:
            conn.login(user, password)
        except Exception as exc:  # never echo the credentials
            raise HarnessError(
                f"IMAP login failed for the mailbox (check {settings.user_env} and "
                f"{settings.password_env}): {type(exc).__name__}"
            ) from None
        finally:
            # The password is no longer needed; drop the local reference promptly.
            password = ""
        deadline = monotonic() + settings.timeout_seconds
        while True:
            result = _scan_once(conn, settings, wall_clock)
            if result is not None:
                return result
            now = monotonic()
            if now >= deadline:
                return MailLoginResult(found=False)
            sleep(min(settings.poll_interval_seconds, max(0.0, deadline - now)))
    finally:
        _close_quietly(conn)


def _scan_once(
    conn: Any, settings: MailLoginSettings, wall_clock: Callable[[], float]
) -> MailLoginResult | None:
    """One pass over the newest messages. Returns a hit or None to keep polling."""
    cutoff = wall_clock() - settings.max_message_age_seconds
    for num in _search_ids(conn, settings.mailbox, settings.max_messages):
        try:
            typ, data = conn.fetch(num, "(INTERNALDATE RFC822)")
        except Exception:  # a flaky fetch should not abort the poll
            continue
        if typ != "OK":
            continue
        parsed = _parse_fetch(data, settings.max_body_bytes)
        if parsed is None:
            continue
        message, epoch = parsed
        # Only accept mail fresh enough to be this login attempt's, and only when the
        # received time can be verified.
        if epoch is None or epoch < cutoff:
            continue
        subject = _decode_header_value(message.get("Subject"))
        sender = _decode_header_value(message.get("From"))
        if settings.sender_re is not None and not settings.sender_re.search(sender):
            continue
        if settings.subject_re is not None and not settings.subject_re.search(subject):
            continue
        body = _message_text(message, settings.max_body_bytes)
        match = settings.extract_re.search(body)
        if match is None:
            continue
        value = (match.group(1) if match.lastindex else match.group(0)).strip()
        if not value:
            continue
        return MailLoginResult(
            found=True,
            value=value,
            is_link=value.lower().startswith(("http://", "https://")),
            subject=subject,
            sender=sender,
            received_epoch=epoch,
        )
    return None


def _resolve_secret(env: Mapping[str, str], name: str, label: str) -> str:
    value = env.get(name)
    if not value:
        raise HarnessError(
            f"environment variable {name} for the {label} is not set or is empty. "
            "The mailbox credential comes only from the environment."
        )
    return value


def _os_environ() -> Mapping[str, str]:
    import os

    return dict(os.environ)


def _close_quietly(conn: Any) -> None:
    for method in ("close", "logout"):
        action = getattr(conn, method, None)
        if action is None:
            continue
        with contextlib.suppress(Exception):
            # Closing a dead or half-open connection must never raise.
            action()
