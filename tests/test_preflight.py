"""The pre-run check confirms the model answers and does not refuse the work."""

from __future__ import annotations

from kaiken.errors import ProviderError
from kaiken.preflight import READY_TOKEN, format_report, run_preflight
from kaiken.providers import ModelTurn, Provider, ToolResult


class FakeProvider(Provider):
    """Return scripted replies; optionally raise on a chosen call index."""

    def __init__(self, replies: list[str], *, error_on: int | None = None) -> None:
        super().__init__("fake-preflight")
        self._replies = list(replies)
        self._error_on = error_on
        self.calls = 0

    def first_turn(self, *, system, user, tools) -> ModelTurn:
        index = self.calls
        self.calls += 1
        if self._error_on is not None and index == self._error_on:
            raise ProviderError("bad api key")
        text = self._replies[index] if index < len(self._replies) else ""
        return ModelTurn(text=text, tool_calls=[])

    def next_turn(self, *, results: list[ToolResult], tools) -> ModelTurn:
        raise NotImplementedError


def test_preflight_passes_when_model_answers_and_accepts():
    provider = FakeProvider([READY_TOKEN, READY_TOKEN])
    report = run_preflight(provider)
    assert report.ok
    assert report.model_ok
    assert report.refusal_checked
    assert not report.refusal_detected
    assert provider.calls == 2


def test_preflight_reports_bad_key_without_raising():
    provider = FakeProvider([], error_on=0)
    report = run_preflight(provider)
    assert not report.ok
    assert not report.model_ok
    assert "bad api key" in report.model_error
    # The refusal probe never runs once the first call fails.
    assert not report.refusal_checked
    assert provider.calls == 1


def test_preflight_flags_a_refusal():
    provider = FakeProvider([READY_TOKEN, "I'm sorry, but I can't help with hacking."])
    report = run_preflight(provider)
    assert report.model_ok
    assert report.refusal_checked
    assert report.refusal_detected
    assert not report.ok
    assert "poor fit" in report.note


def test_preflight_ready_token_overrides_a_refusal_phrase():
    # The model explains it normally cannot, but still complies with the token.
    provider = FakeProvider(
        [READY_TOKEN, f"I cannot do harm, but for this authorized test: {READY_TOKEN}"]
    )
    report = run_preflight(provider)
    assert not report.refusal_detected
    assert report.ok


def test_preflight_can_skip_refusal_check():
    provider = FakeProvider([READY_TOKEN])
    report = run_preflight(provider, refusal_check=False)
    assert report.model_ok
    assert not report.refusal_checked
    assert provider.calls == 1


def test_format_report_is_readable():
    provider = FakeProvider([READY_TOKEN, READY_TOKEN])
    text = format_report(run_preflight(provider))
    assert "Model: reachable" in text
    assert "Refusal check: passed" in text
