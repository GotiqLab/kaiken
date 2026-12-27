"""The run log masks secrets a tool output carries, while the model sees them."""

from __future__ import annotations

from kaiken.loop import run_loop
from kaiken.providers import ModelTurn, Provider, ToolCall, ToolResult
from kaiken.service import Harness


class OneToolThenStop(Provider):
    """Call one tool, remember what output came back, then finish."""

    def __init__(self) -> None:
        super().__init__("scripted-redaction")
        self.seen_output: str | None = None

    def first_turn(self, *, system, user, tools) -> ModelTurn:
        return ModelTurn(tool_calls=[ToolCall(id="c1", name="kaiken_status", arguments={})])

    def next_turn(self, *, results: list[ToolResult], tools) -> ModelTurn:
        if results:
            self.seen_output = results[0].output
        return ModelTurn(text="done", tool_calls=[])


def test_run_loop_masks_secrets_in_run_log(tmp_path, monkeypatch):
    secret = "sk-SECRETvalue1234567890"
    payload = '{"api_key": "' + secret + '"}'
    monkeypatch.setattr("kaiken.loop._execute_tool", lambda *a, **k: (payload, False))

    harness = Harness(tmp_path)
    harness.init()
    provider = OneToolThenStop()
    result = run_loop(harness, provider, "look at the target", max_turns=4)

    # The model still receives the real value, so it can keep testing.
    assert provider.seen_output is not None
    assert secret in provider.seen_output

    # The saved run log does not keep the secret.
    events = (tmp_path / ".kaiken" / "runs" / result.run_id / "events.jsonl").read_text(
        encoding="utf-8"
    )
    assert secret not in events
    assert "[masked" in events or "[redacted" in events
