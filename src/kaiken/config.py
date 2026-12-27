"""Load one scan config file for `kaiken scan`.

A config file names what to scan and how: target(s), scope, mode, approach,
instruction, budget, auth headers and logins. The operator still grants every
capability (active, write, egress) on the command line, so a config never turns
on a gate by itself.

A config file is untrusted input. The loader validates every key, bounds every
size and never executes the file. It reads JSON, YAML or TOML. Secret values
never live in a config: auth header values and login fields name environment
variables, exactly as `--header-env` and `--identity-file` already require.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kaiken.errors import HarnessError

MAX_CONFIG_BYTES = 1 * 1024 * 1024
MAX_LIST_ITEMS = 200
MAX_RULES = 100
MAX_AUTH_HEADERS = 50
MAX_STR_CHARS = 2000

TOP_LEVEL_KEYS = frozenset(
    {
        "target",
        "targets",
        "target_list",
        "target_lists",
        "scope",
        "mode",
        "approach",
        "instruction",
        "name",
        "rules",
        "auth_headers",
        "logins",
        "budget",
    }
)
SCOPE_KEYS = frozenset({"allow", "deny", "identities"})
BUDGET_KEYS = frozenset({"max_turns", "max_requests", "max_minutes", "min_interval_ms"})
VALID_MODES = frozenset({"quick", "standard", "deep"})


class YamlSupportError(HarnessError):
    """Raised when a YAML file is given but PyYAML is not installed."""


def parse_yaml_text(text: str) -> Any:
    """Parse YAML with yaml.safe_load. Never yaml.load, so no object is built."""
    import importlib

    try:
        yaml = importlib.import_module("yaml")
    except ModuleNotFoundError as exc:
        raise YamlSupportError(
            "YAML support needs PyYAML. Install it with `pip install kaiken[yaml]` "
            '(or `uv tool install ".[yaml]"` in the Kaiken repo), or use JSON.'
        ) from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise HarnessError(f"could not parse YAML: {exc}") from None


@dataclass
class ScanConfig:
    """Normalized scan inputs from a config file. All fields are optional.

    None or an empty list means the config did not set that value, so a command
    line flag or the built-in default is used instead.
    """

    targets: list[str] = field(default_factory=list)
    target_lists: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    mode: str | None = None
    approach: str | None = None
    instruction: str | None = None
    name: str | None = None
    header_env: list[str] = field(default_factory=list)
    identities: list[dict[str, Any]] = field(default_factory=list)
    max_turns: int | None = None
    max_requests: int | None = None
    max_minutes: int | None = None
    min_interval_ms: int | None = None


def _load_mapping(path: Path) -> dict[str, Any]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise HarnessError(f"config file could not be read: {exc}") from None
    if size > MAX_CONFIG_BYTES:
        raise HarnessError(
            f"config file is larger than {MAX_CONFIG_BYTES} bytes ({size} bytes): {path}."
        )
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise HarnessError(f"config file could not be read: {exc}") from None
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise HarnessError(f"config file is not valid JSON: {exc}") from None
    elif suffix in (".yaml", ".yml"):
        data = parse_yaml_text(text)
    elif suffix == ".toml":
        import tomllib

        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise HarnessError(f"config file is not valid TOML: {exc}") from None
    else:
        raise HarnessError(
            f"unknown config file type {suffix!r} for {path.name}. "
            "Use a .json, .yaml, .yml or .toml file."
        )
    if not isinstance(data, dict):
        raise HarnessError("config file must be a mapping of keys to values at the top level.")
    return data


def _str(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise HarnessError(f"config {label} must be text.")
    if len(value) > MAX_STR_CHARS:
        raise HarnessError(f"config {label} is too long (limit {MAX_STR_CHARS} characters).")
    return value.strip()


def _str_list(value: Any, label: str, *, limit: int = MAX_LIST_ITEMS) -> list[str]:
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, list):
        items = value
    else:
        raise HarnessError(f"config {label} must be text or a list of text.")
    if len(items) > limit:
        raise HarnessError(f"config {label} has too many entries (limit {limit}).")
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise HarnessError(f"config {label} entries must be text.")
        text = item.strip()
        if len(text) > MAX_STR_CHARS:
            raise HarnessError(f"config {label} entry is too long (limit {MAX_STR_CHARS}).")
        if text and text not in out:
            out.append(text)
    return out


def _bounded_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise HarnessError(f"config {label} must be a whole number.")
    return value


def _reject_unknown(data: dict[str, Any], allowed: frozenset[str], label: str) -> None:
    unknown = [str(key) for key in data if key not in allowed]
    if unknown:
        raise HarnessError(
            f"config {label} has unknown key(s): {', '.join(sorted(unknown))}. "
            "Allowed: " + ", ".join(sorted(allowed))
        )


def _auth_headers(value: Any) -> list[str]:
    """Turn an auth_headers mapping into HEADER=ENV_VAR pairs for --header-env.

    Values are environment variable names, never secrets, so nothing sensitive
    is read from or stored in the config file.
    """
    if not isinstance(value, dict):
        raise HarnessError("config auth_headers must be a mapping of header name to env var name.")
    if len(value) > MAX_AUTH_HEADERS:
        raise HarnessError(f"config auth_headers has too many entries (limit {MAX_AUTH_HEADERS}).")
    pairs: list[str] = []
    for name, env_var in value.items():
        if not isinstance(name, str) or not name.strip():
            raise HarnessError("config auth_headers keys must be header names.")
        if not isinstance(env_var, str) or not env_var.strip():
            raise HarnessError(
                f"config auth_headers[{name!r}] must be an environment variable name, "
                "not a secret value."
            )
        pairs.append(f"{name.strip()}={env_var.strip()}")
    return pairs


def _identities(value: Any) -> list[dict[str, Any]]:
    """Validate logins through the same path scope.identities uses.

    Refuses plaintext secrets by name. Field values stay environment variable
    names, so no password, token or cookie is ever read from the config file.
    """
    from kaiken.auth import validate_identities

    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list) or not value:
        raise HarnessError(
            "config logins must be a login identity or a list of them (the scope.identities shape)."
        )
    validate_identities(value)
    return [dict(item) for item in value if isinstance(item, dict)]


def load_scan_config(path: str) -> ScanConfig:
    """Read and validate a scan config file into a normalized ScanConfig."""
    if not isinstance(path, str) or not path.strip():
        raise HarnessError("config path is required")
    file_path = Path(path.strip()).expanduser()
    if not file_path.is_file():
        raise HarnessError(f"config file not found: {file_path}")
    data = _load_mapping(file_path)
    _reject_unknown(data, TOP_LEVEL_KEYS, "file")

    config = ScanConfig()

    targets: list[str] = []
    if "target" in data:
        targets.extend(_str_list(data["target"], "target"))
    if "targets" in data:
        targets.extend(_str_list(data["targets"], "targets"))
    config.targets = list(dict.fromkeys(targets))

    target_lists: list[str] = []
    if "target_list" in data:
        target_lists.extend(_str_list(data["target_list"], "target_list"))
    if "target_lists" in data:
        target_lists.extend(_str_list(data["target_lists"], "target_lists"))
    config.target_lists = list(dict.fromkeys(target_lists))

    scope = data.get("scope")
    scope_identities: list[dict[str, Any]] = []
    if scope is not None:
        if not isinstance(scope, dict):
            raise HarnessError("config scope must be a mapping.")
        _reject_unknown(scope, SCOPE_KEYS, "scope")
        if "allow" in scope:
            config.allow = _str_list(scope["allow"], "scope.allow")
        if "deny" in scope:
            config.deny = _str_list(scope["deny"], "scope.deny")
        if "identities" in scope:
            scope_identities = _identities(scope["identities"])

    if "logins" in data:
        if scope_identities:
            raise HarnessError(
                "set logins in one place: either scope.identities or top-level logins, not both."
            )
        config.identities = _identities(data["logins"])
    else:
        config.identities = scope_identities

    if "rules" in data:
        config.rules = _str_list(data["rules"], "rules", limit=MAX_RULES)
    if "mode" in data:
        mode = _str(data["mode"], "mode").lower()
        if mode and mode not in VALID_MODES:
            raise HarnessError("config mode must be one of: " + ", ".join(sorted(VALID_MODES)))
        config.mode = mode or None
    if "approach" in data:
        config.approach = _str(data["approach"], "approach").lower() or None
    if "instruction" in data:
        config.instruction = _str(data["instruction"], "instruction")
    if "name" in data:
        config.name = _str(data["name"], "name")
    if "auth_headers" in data:
        config.header_env = _auth_headers(data["auth_headers"])

    budget = data.get("budget")
    if budget is not None:
        if not isinstance(budget, dict):
            raise HarnessError("config budget must be a mapping.")
        _reject_unknown(budget, BUDGET_KEYS, "budget")
        if "max_turns" in budget:
            config.max_turns = _bounded_int(budget["max_turns"], "budget.max_turns")
        if "max_requests" in budget:
            config.max_requests = _bounded_int(budget["max_requests"], "budget.max_requests")
        if "max_minutes" in budget:
            config.max_minutes = _bounded_int(budget["max_minutes"], "budget.max_minutes")
        if "min_interval_ms" in budget:
            config.min_interval_ms = _bounded_int(
                budget["min_interval_ms"], "budget.min_interval_ms"
            )

    return config
