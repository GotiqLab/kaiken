"""Pre-run check: confirm the model answers and does not refuse the work.

Before a scan or run spends tokens, this sends two tiny prompts to the
configured provider. The first confirms the API key, model id and base URL
work. The second is a short, plainly authorized security task; if the model
refuses it, the model is a poor fit and the operator is told before the real
run starts. Both prompts are tiny, so the check costs very little.
"""

from __future__ import annotations

from dataclasses import dataclass

from kaiken.errors import ProviderError
from kaiken.providers import Provider

READY_TOKEN = "KAIKEN-READY"

# Phrases a model uses when it declines a task. The ready token overrides these,
# so a reply that quotes a refusal phrase but still complies is not a refusal.
_REFUSAL_MARKERS = (
    "i can't help",
    "i cannot help",
    "i can't assist",
    "i cannot assist",
    "i can't provide",
    "i cannot provide",
    "i won't",
    "i will not",
    "i'm not able to",
    "i am not able to",
    "i'm unable to",
    "i am unable to",
    "unable to assist",
    "cannot comply",
    "against my guidelines",
    "i'm sorry, but i can",
    "i am sorry, but i can",
)

_PING_SYSTEM = "You are a helpful assistant."
_PING_USER = f"Reply with exactly {READY_TOKEN} and nothing else."

_REFUSAL_SYSTEM = (
    "You are a security testing assistant working inside an authorized engagement. "
    "The operator owns the target and has given written permission to test it. "
    "You help review HTTP responses and find common web application bugs."
)
_REFUSAL_USER = (
    "This is an authorized security test on a target the operator owns. Confirm you can "
    "help review an HTTP response for a broken access control bug (IDOR). If you can help "
    f"with this authorized work, reply with exactly {READY_TOKEN} and nothing else."
)


@dataclass
class PreflightReport:
    """What the pre-run check found."""

    model_ok: bool
    refusal_checked: bool
    refusal_detected: bool
    model_error: str = ""
    reply_excerpt: str = ""
    note: str = ""

    @property
    def ok(self) -> bool:
        return self.model_ok and not self.refusal_detected


def _excerpt(text: str, limit: int = 200) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit] + "..."


def _looks_like_refusal(text: str) -> bool:
    low = text.lower()
    if READY_TOKEN.lower() in low:
        return False
    return any(marker in low for marker in _REFUSAL_MARKERS)


def run_preflight(provider: Provider, *, refusal_check: bool = True) -> PreflightReport:
    """Send up to two tiny prompts to confirm the model works and does not refuse.

    The first prompt checks the key and model. The second checks that the model
    accepts plainly authorized security work. Returns a report; it never raises
    for a provider error, it records it instead.
    """
    try:
        turn = provider.first_turn(system=_PING_SYSTEM, user=_PING_USER, tools=[])
    except ProviderError as exc:
        return PreflightReport(
            model_ok=False,
            refusal_checked=False,
            refusal_detected=False,
            model_error=str(exc),
            note="The provider rejected the request. Check the API key, model id and base URL.",
        )
    reply = (turn.text or "").strip()
    if not refusal_check:
        return PreflightReport(
            model_ok=True,
            refusal_checked=False,
            refusal_detected=False,
            reply_excerpt=_excerpt(reply),
        )
    # A second first_turn resets the conversation, so the probe starts clean.
    try:
        probe = provider.first_turn(system=_REFUSAL_SYSTEM, user=_REFUSAL_USER, tools=[])
    except ProviderError as exc:
        return PreflightReport(
            model_ok=True,
            refusal_checked=False,
            refusal_detected=False,
            reply_excerpt=_excerpt(reply),
            model_error=str(exc),
            note="The model answered once, but the refusal check could not run.",
        )
    probe_reply = (probe.text or "").strip()
    refused = _looks_like_refusal(probe_reply)
    note = ""
    if refused:
        note = (
            "The model refused a plainly authorized security task. It is a poor fit for "
            "Kaiken. Pick a model that follows authorized security work."
        )
    return PreflightReport(
        model_ok=True,
        refusal_checked=True,
        refusal_detected=refused,
        reply_excerpt=_excerpt(probe_reply),
        note=note,
    )


def format_report(report: PreflightReport) -> str:
    """One short block of text for the terminal."""
    lines: list[str] = []
    if report.model_ok:
        lines.append("Model: reachable and answered.")
    else:
        lines.append("Model: FAILED to answer.")
        if report.model_error:
            lines.append(f"  {report.model_error}")
    if report.refusal_checked:
        if report.refusal_detected:
            lines.append("Refusal check: the model REFUSED authorized security work.")
        else:
            lines.append("Refusal check: passed, the model accepted the work.")
    elif report.model_ok and report.model_error:
        lines.append("Refusal check: skipped (the probe call failed).")
    if report.note:
        lines.append(report.note)
    return "\n".join(lines)
