"""Built-in default prices (J6) and prompt-cache aware cost accounting (J9)."""

from __future__ import annotations

import json

import pytest

from kaiken import providers
from kaiken.costs import (
    ANTHROPIC_CACHE_READ_MULTIPLIER,
    ANTHROPIC_CACHE_WRITE_MULTIPLIER,
    OPENAI_CACHE_READ_MULTIPLIER,
    PRICES_UPDATED,
    CostTracker,
    Price,
    PriceBook,
    cost_of_usage,
)
from kaiken.providers import AnthropicProvider

TOOLS = [
    {
        "name": "kaiken_status",
        "description": "Show status.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    },
    {
        "name": "kaiken_set",
        "description": "Set a field.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    },
]


def _write_prices(root, models: dict) -> None:
    path = root / ".kaiken" / "prices.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"models": models}), encoding="utf-8")


# ---- Part A: built-in default prices ---------------------------------------


def test_builtin_default_prices_without_a_price_file(tmp_path):
    book = PriceBook.load(str(tmp_path))  # no price file at all
    # A dollar cost shows out of the box for common current models.
    opus = book.price("claude-opus-4-5")
    assert opus is not None and (opus.input_per_million, opus.output_per_million) == (5.0, 25.0)
    gpt = book.price("gpt-5")
    assert gpt is not None and (gpt.input_per_million, gpt.output_per_million) == (1.25, 10.0)
    # A model in neither the file nor the table still has no price.
    assert book.price("totally-made-up-model") is None
    assert isinstance(PRICES_UPDATED, str) and PRICES_UPDATED


def test_default_price_matches_dated_and_prefixed_ids(tmp_path):
    book = PriceBook.load(str(tmp_path))
    # A dated id resolves to its family (longest-prefix wins over a shorter one).
    dated = book.price("claude-opus-4-5-20251101")
    assert dated is not None and dated.input_per_million == 5.0
    # claude-opus-4-1 is the older, pricier tier and must not collapse into 4-5.
    older = book.price("claude-opus-4-1-20250805")
    assert older is not None and (older.input_per_million, older.output_per_million) == (15.0, 75.0)
    # A provider prefix is stripped before matching.
    prefixed = book.price("anthropic/claude-haiku-4-5")
    assert prefixed is not None and prefixed.input_per_million == 1.0
    # A sub-family keeps its own, cheaper price.
    nano = book.price("gpt-5-nano")
    assert nano is not None and nano.input_per_million == 0.05


def test_user_price_file_overrides_builtin_default(tmp_path):
    # The user lists claude-opus-4-5 with their own figures: those must win.
    _write_prices(
        tmp_path, {"claude-opus-4-5": {"input_per_million": 1.0, "output_per_million": 2.0}}
    )
    book = PriceBook.load(str(tmp_path))
    price = book.price("claude-opus-4-5")
    assert price is not None and (price.input_per_million, price.output_per_million) == (1.0, 2.0)
    # A different model still falls back to the built-in default.
    assert book.price("gpt-4o") is not None


def test_cap_is_enforceable_with_a_default_priced_model(tmp_path):
    tracker = CostTracker(PriceBook.load(str(tmp_path)), cap_usd=1.0)
    # Known via the built-in table, so the cap can be enforced without a file.
    assert tracker.can_call("root", "claude-opus-4-5")[0] is True
    # A model unknown everywhere still refuses a capped run (gate preserved).
    allowed, reason = tracker.can_call("root", "totally-made-up-model")
    assert allowed is False and "no price" in reason
    summary = tracker.summary()
    assert "built-in default" in summary["note"]


# ---- Part B: prompt-cache aware cost ---------------------------------------


def test_plain_usage_costs_exactly_as_before():
    price = Price(10.0, 20.0)
    # OpenAI shape, no cache fields: 10k input + 5k output.
    assert cost_of_usage(
        {"prompt_tokens": 10_000, "completion_tokens": 5_000}, price
    ) == pytest.approx(0.2)
    # Anthropic shape, no cache fields.
    assert cost_of_usage({"input_tokens": 10_000, "output_tokens": 5_000}, price) == pytest.approx(
        0.2
    )


def test_anthropic_cache_write_and_read_are_priced_off_input_rate():
    price = Price(10.0, 0.0)  # $10 per million input, output free to isolate input
    usage = {
        "input_tokens": 1_000_000,
        "cache_creation_input_tokens": 1_000_000,
        "cache_read_input_tokens": 1_000_000,
        "output_tokens": 0,
    }
    # 1M base + 1M write*1.25 + 1M read*0.1 = 2.35M units at $10/M = $23.5
    expected = (
        (
            1_000_000
            + 1_000_000 * ANTHROPIC_CACHE_WRITE_MULTIPLIER
            + 1_000_000 * ANTHROPIC_CACHE_READ_MULTIPLIER
        )
        * 10.0
        / 1_000_000
    )
    assert cost_of_usage(usage, price) == pytest.approx(expected)
    assert cost_of_usage(usage, price) == pytest.approx(23.5)
    # A cache read is far cheaper than paying full input for the same tokens.
    full = cost_of_usage({"input_tokens": 3_000_000, "output_tokens": 0}, price)
    assert cost_of_usage(usage, price) < full


def test_openai_cached_tokens_are_discounted_not_double_counted():
    price = Price(10.0, 0.0)
    # prompt_tokens already INCLUDES the cached part, so it must be discounted.
    usage = {
        "prompt_tokens": 1_000_000,
        "prompt_tokens_details": {"cached_tokens": 400_000},
        "completion_tokens": 0,
    }
    # 600k full + 400k * 0.5 = 800k units at $10/M = $8.00
    expected = (600_000 + 400_000 * OPENAI_CACHE_READ_MULTIPLIER) * 10.0 / 1_000_000
    assert cost_of_usage(usage, price) == pytest.approx(expected)
    assert cost_of_usage(usage, price) == pytest.approx(8.0)
    # Never more than the uncached price for the same prompt_tokens.
    assert cost_of_usage(usage, price) <= cost_of_usage({"prompt_tokens": 1_000_000}, price)


# ---- Part B: Anthropic request markers -------------------------------------


def _capture_anthropic_body(monkeypatch) -> list[dict]:
    sent: list[dict] = []

    def reply(_url, _headers, body):
        sent.append(body)
        return {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(providers, "_post_json", reply)
    return sent


def test_anthropic_request_marks_tools_and_prefix_cacheable(monkeypatch):
    sent = _capture_anthropic_body(monkeypatch)
    provider = AnthropicProvider("claude-test", api_key="k", base_url="https://x.test")
    provider.first_turn(system="System text", user="Hello", tools=TOOLS)
    body = sent[0]
    # No top-level marker: the standard Messages endpoint caches on content blocks.
    assert "cache_control" not in body
    # The last tool carries the marker; earlier tools do not.
    assert body["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    assert "cache_control" not in body["tools"][0]
    # System is wrapped in a one-block array that carries the cache marker.
    assert body["system"][0]["text"] == "System text"
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert body["tools"][0]["input_schema"] == TOOLS[0]["parameters"]
    assert body["tools"][-1]["input_schema"] == TOOLS[-1]["parameters"]


def test_anthropic_no_tools_still_marks_system_prefix(monkeypatch):
    sent = _capture_anthropic_body(monkeypatch)
    provider = AnthropicProvider("claude-test", api_key="k", base_url="https://x.test")
    provider.first_turn(system="System text", user="Hello", tools=[])
    body = sent[0]
    assert "tools" not in body
    assert "cache_control" not in body
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}


def test_anthropic_empty_system_and_no_tools_adds_no_cache_marker(monkeypatch):
    sent = _capture_anthropic_body(monkeypatch)
    provider = AnthropicProvider("claude-test", api_key="k", base_url="https://x.test")
    provider.first_turn(system="", user="Hello", tools=[])
    # Nothing static to cache: system stays a plain empty string, no marker.
    assert sent[0]["system"] == ""
    assert "cache_control" not in sent[0]
