"""Money cap, editable price file and model-per-role settings for the own loop.

Price file (optional, user-edited JSON):

    {
      "models": {
        "model-name": {"input_per_million": 1.5, "output_per_million": 6.0}
      }
    }

The first readable file wins: ``KAIKEN_PRICES_FILE``, the project's
``.kaiken/prices.json``, then the user config (``~/.config/kaiken/prices.json``). A
model missing from the file falls back to a small built-in default price table
(see ``_DEFAULT_PRICES``), so a dollar cost shows without any price file. The
user's file always overrides the built-in figure for the same model. A model in
neither still has no price: its cost is reported as unknown and a cap cannot be
enforced, so a cap with an unknown model is refused up front. The cost of a call
is known only after it, so the last call can go a little over the cap.

Prompt caching: Anthropic reports input_tokens (uncached), cache_creation_input_tokens
(written to cache, about 1.25x the input rate) and cache_read_input_tokens (read
from cache, about 0.1x the input rate). OpenAI reports prompt_tokens (already
including cached tokens) and prompt_tokens_details.cached_tokens (a cheaper read).
cost_of_usage prices each of these so the reported cost reflects caching.

Model settings (optional, ``.kaiken/models.json``, ``~/.config/kaiken/models.json``
or ``KAIKEN_MODELS_FILE``):

    {"root_model": "...", "helper_model": "...", "fallbacks": ["..."], "rest_minutes": 5}

Standard library only.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PRICES_FILE = "prices.json"
MODELS_FILE = "models.json"
PRICES_ENV = "KAIKEN_PRICES_FILE"
MODELS_ENV = "KAIKEN_MODELS_FILE"
HELPER_CAP_FRACTION = 0.9
DEFAULT_REST_MINUTES = 5.0

# Prompt-caching price multipliers, relative to a model's base input rate.
# Anthropic ephemeral (5 minute) cache: a write costs about 1.25x the input rate,
# a read about 0.1x. OpenAI auto-caches input and bills a cached read at about
# half the input rate. These are approximate public ratios; see PRICES_UPDATED.
ANTHROPIC_CACHE_WRITE_MULTIPLIER = 1.25
ANTHROPIC_CACHE_READ_MULTIPLIER = 0.1
OPENAI_CACHE_READ_MULTIPLIER = 0.5


@dataclass(frozen=True)
class Price:
    input_per_million: float
    output_per_million: float


# Built-in default prices in USD per million tokens (input, output). These are
# approximate public list prices as of PRICES_UPDATED, offered so a dollar cost
# shows without a price file. They can drift and are not guaranteed accurate; a
# user's price file always overrides the figure for the same model. A model in
# neither the file nor this table keeps the old behavior: no dollar figure.
PRICES_UPDATED = "2026-12-27"
_DEFAULT_PRICES: dict[str, Price] = {
    # Anthropic Claude (opus / sonnet / haiku families).
    "claude-opus-5-5": Price(5.0, 25.0),
    "claude-opus-5": Price(5.0, 25.0),
    "claude-opus-4-8": Price(5.0, 25.0),
    "claude-opus-4-7": Price(5.0, 25.0),
    "claude-opus-4-6": Price(5.0, 25.0),
    "claude-opus-4-5": Price(5.0, 25.0),
    "claude-opus-4-1": Price(15.0, 75.0),
    "claude-opus-4": Price(15.0, 75.0),
    "claude-3-opus": Price(15.0, 75.0),
    "claude-sonnet-5": Price(3.0, 15.0),
    "claude-sonnet-4-6": Price(3.0, 15.0),
    "claude-sonnet-4-5": Price(3.0, 15.0),
    "claude-sonnet-4": Price(3.0, 15.0),
    "claude-3-7-sonnet": Price(3.0, 15.0),
    "claude-3-5-sonnet": Price(3.0, 15.0),
    "claude-haiku-4-5": Price(1.0, 5.0),
    "claude-3-5-haiku": Price(0.8, 4.0),
    "claude-3-haiku": Price(0.25, 1.25),
    # OpenAI GPT families.
    "gpt-5-nano": Price(0.05, 0.4),
    "gpt-5-mini": Price(0.25, 2.0),
    "gpt-5": Price(1.25, 10.0),
    "gpt-4.1-nano": Price(0.1, 0.4),
    "gpt-4.1-mini": Price(0.4, 1.6),
    "gpt-4.1": Price(2.0, 8.0),
    "gpt-4o-mini": Price(0.15, 0.6),
    "gpt-4o": Price(2.5, 10.0),
}


def _default_price(model: str) -> Price | None:
    """Best built-in default for a model id, matched by its longest family prefix.

    A dated or suffixed id such as ``claude-opus-4-5-20251101`` matches the
    ``claude-opus-4-5`` family. The longest matching key wins, so a specific
    family beats a shorter one. An id in no family returns None.
    """
    name = model.strip().lower()
    if "/" in name:  # drop a provider prefix like "anthropic/" or "openrouter/..."
        name = name.rsplit("/", 1)[-1]
    best_key: str | None = None
    for key in _DEFAULT_PRICES:
        matches = name == key or name.startswith(key + "-")
        if matches and (best_key is None or len(key) > len(best_key)):
            best_key = key
    return _DEFAULT_PRICES[best_key] if best_key is not None else None


def _user_config_file(name: str) -> Path | None:
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    candidate = root / "kaiken" / name
    return candidate if candidate.is_file() else None


def _read_json_file(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if number < 0 or number != number:
        return None
    return number


@dataclass
class PriceBook:
    """Model prices loaded from an optional user-edited file. Unknown models have no price."""

    models: dict[str, Price] = field(default_factory=dict)

    @classmethod
    def load(cls, root: str | Path, price_file: str = "") -> PriceBook:
        candidates: list[Path] = []
        if price_file:
            candidates.append(Path(price_file))
        env_file = os.environ.get(PRICES_ENV, "").strip()
        if env_file:
            candidates.append(Path(env_file))
        candidates.append(Path(root) / ".kaiken" / PRICES_FILE)
        user = _user_config_file(PRICES_FILE)
        if user is not None:
            candidates.append(user)
        data: dict[str, Any] | None = None
        for path in candidates:
            if path.is_file():
                data = _read_json_file(path)
                if data is not None:
                    break
        book = cls()
        raw_models = data.get("models") if isinstance(data, dict) else None
        if not isinstance(raw_models, dict):
            return book
        for name, raw in raw_models.items():
            if not isinstance(name, str) or not name.strip() or not isinstance(raw, dict):
                continue
            input_price = _number(raw.get("input_per_million"))
            output_price = _number(raw.get("output_per_million"))
            if input_price is None or output_price is None:
                continue
            book.models[name.strip()] = Price(input_price, output_price)
        return book

    def price(self, model: str) -> Price | None:
        """Price for a model: the user's file first, then the built-in defaults."""
        found = self.models.get(model)
        if found is not None:
            return found
        return _default_price(model)


def _non_negative(value: Any) -> float:
    try:
        number = float(value or 0)
    except (TypeError, ValueError):
        return 0.0
    return number if number > 0 else 0.0


def _openai_cached_tokens(usage: dict[str, Any]) -> float:
    """Cached input tokens from an OpenAI usage dict (a subset of prompt_tokens)."""
    details = usage.get("prompt_tokens_details")
    if isinstance(details, dict):
        return _non_negative(details.get("cached_tokens"))
    return 0.0


def cost_of_usage(usage: dict[str, Any], price: Price) -> float:
    """Dollar cost of one call from its usage counts, including prompt caching.

    Anthropic reports input_tokens (uncached, after the last cache breakpoint),
    cache_creation_input_tokens (written to cache) and cache_read_input_tokens
    (read from cache), each priced off the input rate. OpenAI reports prompt_tokens
    (which already includes any cached tokens) and prompt_tokens_details.cached_tokens
    (the cheaper cached read). A usage dict with no cache fields prices exactly as
    before, so plain input/output counts are unchanged.
    """
    in_rate = price.input_per_million
    out_rate = price.output_per_million

    output_tokens = usage.get("output_tokens")
    if output_tokens is None:
        output_tokens = usage.get("completion_tokens", 0)
    out = _non_negative(output_tokens)

    cache_write = _non_negative(usage.get("cache_creation_input_tokens"))
    raw_input = usage.get("input_tokens")
    if raw_input is not None:
        # Anthropic shape: input_tokens excludes cache-write and cache-read tokens.
        base_in = _non_negative(raw_input)
        cache_read = _non_negative(usage.get("cache_read_input_tokens"))
        input_units = (
            base_in
            + cache_write * ANTHROPIC_CACHE_WRITE_MULTIPLIER
            + cache_read * ANTHROPIC_CACHE_READ_MULTIPLIER
        )
    else:
        # OpenAI shape: prompt_tokens already includes cached_tokens, so discount
        # the cached part instead of adding it a second time.
        prompt = _non_negative(usage.get("prompt_tokens"))
        cached = min(_openai_cached_tokens(usage), prompt)
        input_units = (prompt - cached) + cached * OPENAI_CACHE_READ_MULTIPLIER

    return (input_units * in_rate + out * out_rate) / 1_000_000


class CostTracker:
    """Spend counted per model call from usage. Helpers stop at 90 percent of the cap."""

    def __init__(
        self,
        prices: PriceBook,
        *,
        cap_usd: float | None = None,
        helper_fraction: float = HELPER_CAP_FRACTION,
    ) -> None:
        if cap_usd is not None and (
            isinstance(cap_usd, bool) or not isinstance(cap_usd, (int, float)) or cap_usd <= 0
        ):
            raise ValueError("cap_usd must be a positive number")
        self.prices = prices
        self.cap_usd = float(cap_usd) if cap_usd is not None else None
        self.helper_fraction = helper_fraction
        self.spent_usd = 0.0
        self.calls = 0
        self.by_model: dict[str, float] = {}
        self.unknown_models: list[str] = []
        self.unknown_calls = 0

    def record(self, model: str, usage: dict[str, Any]) -> float | None:
        """Count one model call. Returns its cost in USD, or None when the price is unknown."""
        self.calls += 1
        price = self.prices.price(model)
        if price is None:
            self.unknown_calls += 1
            if model not in self.unknown_models:
                self.unknown_models.append(model)
            return None
        cost = cost_of_usage(usage if isinstance(usage, dict) else {}, price)
        self.spent_usd += cost
        self.by_model[model] = self.by_model.get(model, 0.0) + cost
        return cost

    def can_call(self, role: str, model: str) -> tuple[bool, str]:
        """Whether a call may start. Never lets a capped run use a model with no price."""
        if self.prices.price(model) is None:
            if self.cap_usd is not None:
                return False, (
                    f"no price for model {model!r}, so the ${self.cap_usd:.2f} cost cap "
                    "cannot be enforced. Add it to .kaiken/prices.json or drop --max-cost."
                )
            return True, ""
        if self.cap_usd is None:
            return True, ""
        limit = self.cap_usd
        if role == "helper":
            limit = self.cap_usd * self.helper_fraction
            if self.spent_usd >= limit:
                return False, (
                    f"helpers stop at 90% of the cost cap (${limit:.2f} of ${self.cap_usd:.2f} "
                    f"spent ${self.spent_usd:.4f}); the root agent keeps the rest to finish the report"
                )
            return True, ""
        if self.spent_usd >= limit:
            return False, (f"cost cap reached (${self.cap_usd:.2f} spent ${self.spent_usd:.4f})")
        return True, ""

    def summary(self) -> dict[str, Any]:
        known = not self.unknown_models
        note = (
            "cost in USD from the price file and Kaiken's built-in default prices "
            "(approximate; the price file overrides them)"
        )
        if not known:
            note = (
                "cost is unknown for model(s) with no price: "
                + ", ".join(self.unknown_models)
                + ". The reported spend does not include them."
            )
        out: dict[str, Any] = {
            "cap_usd": self.cap_usd,
            "spent_usd": round(self.spent_usd, 6),
            "remaining_usd": round(max(0.0, self.cap_usd - self.spent_usd), 6)
            if self.cap_usd is not None
            else None,
            "helper_stop_usd": round(self.cap_usd * self.helper_fraction, 6)
            if self.cap_usd is not None
            else None,
            "calls": self.calls,
            "by_model": {key: round(value, 6) for key, value in self.by_model.items()},
            "unknown_models": list(self.unknown_models),
            "unknown_calls": self.unknown_calls,
            "cost_known": known,
            "note": note,
        }
        return out


@dataclass
class ModelSettings:
    """Model per role from an optional user-edited settings file."""

    root_model: str = ""
    helper_model: str = ""
    fallbacks: list[str] = field(default_factory=list)
    rest_minutes: float = DEFAULT_REST_MINUTES


def load_model_settings(root: str | Path, models_file: str = "") -> ModelSettings:
    candidates: list[Path] = []
    if models_file:
        candidates.append(Path(models_file))
    env_file = os.environ.get(MODELS_ENV, "").strip()
    if env_file:
        candidates.append(Path(env_file))
    candidates.append(Path(root) / ".kaiken" / MODELS_FILE)
    user = _user_config_file(MODELS_FILE)
    if user is not None:
        candidates.append(user)
    data: dict[str, Any] | None = None
    for path in candidates:
        if path.is_file():
            data = _read_json_file(path)
            if data is not None:
                break
    if not isinstance(data, dict):
        return ModelSettings()
    settings = ModelSettings()
    raw_root = data.get("root_model")
    if isinstance(raw_root, str) and raw_root.strip():
        settings.root_model = raw_root.strip()
    raw_helper = data.get("helper_model")
    if isinstance(raw_helper, str) and raw_helper.strip():
        settings.helper_model = raw_helper.strip()
    raw_fallbacks = data.get("fallbacks")
    if isinstance(raw_fallbacks, list):
        settings.fallbacks = [
            item.strip() for item in raw_fallbacks if isinstance(item, str) and item.strip()
        ]
    rest = _number(data.get("rest_minutes"))
    if rest is not None and rest > 0:
        settings.rest_minutes = rest
    return settings
