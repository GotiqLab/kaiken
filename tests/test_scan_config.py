"""`kaiken scan --config`: the config loader, precedence and the login gate.

A config file names what to scan and how. Capability flags (active, write,
egress) are never read from it, so a config cannot open a gate by itself, and a
login in a config still needs --allow-write exactly as --identity-file does.
No network, model or Docker is touched here.
"""

from __future__ import annotations

import json

import pytest

from kaiken.cli import EXIT_USAGE, _merge_scan_config, build_parser, main
from kaiken.config import ScanConfig, load_scan_config
from kaiken.errors import HarnessError
from kaiken.scan import build_scan_plan

TARGET = "http://127.0.0.1:9"


def _alice() -> dict:
    """A named user whose password comes from an env var, never from the file."""
    return {
        "name": "alice",
        "login_url": "/login",
        "fields": [
            {"name": "username", "value": "alice"},
            {"name": "password", "env": "ALICE_PASSWORD"},
        ],
        "success": {"status": 302, "location_contains": "/dashboard"},
    }


def _write(tmp_path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def _scan_args(*extra: str):
    return build_parser().parse_args(["scan", "--authorized-by", "x", *extra])


# ---- loading JSON, YAML and TOML --------------------------------------------


def test_load_json_config(tmp_path):
    path = _write(
        tmp_path,
        "scan.json",
        json.dumps(
            {
                "targets": [TARGET],
                "scope": {"allow": [f"{TARGET}/api"], "deny": [f"{TARGET}/admin"]},
                "mode": "deep",
                "approach": "tool",
                "instruction": "focus on auth",
                "name": "nightly",
                "rules": ["read-only"],
                "auth_headers": {"Authorization": "TOKEN_ENV"},
                "budget": {"max_requests": 500, "min_interval_ms": 250},
            }
        ),
    )
    config = load_scan_config(path)
    assert config.targets == [TARGET]
    assert config.allow == [f"{TARGET}/api"]
    assert config.deny == [f"{TARGET}/admin"]
    assert config.mode == "deep"
    assert config.approach == "tool"
    assert config.instruction == "focus on auth"
    assert config.name == "nightly"
    assert config.rules == ["read-only"]
    assert config.header_env == ["Authorization=TOKEN_ENV"]
    assert config.max_requests == 500
    assert config.min_interval_ms == 250


def test_load_yaml_config(tmp_path):
    path = _write(
        tmp_path,
        "scan.yaml",
        "targets:\n"
        f"  - {TARGET}\n"
        "scope:\n"
        f"  allow:\n    - {TARGET}/api\n"
        "mode: quick\n"
        "auth_headers:\n  X-Api-Key: KEY_ENV\n",
    )
    config = load_scan_config(path)
    assert config.targets == [TARGET]
    assert config.allow == [f"{TARGET}/api"]
    assert config.mode == "quick"
    assert config.header_env == ["X-Api-Key=KEY_ENV"]


def test_load_toml_config(tmp_path):
    path = _write(
        tmp_path,
        "scan.toml",
        f'targets = ["{TARGET}"]\nmode = "standard"\n\n[budget]\nmax_minutes = 30\n',
    )
    config = load_scan_config(path)
    assert config.targets == [TARGET]
    assert config.mode == "standard"
    assert config.max_minutes == 30


# ---- validation of untrusted input ------------------------------------------


def test_unknown_top_level_key_is_rejected(tmp_path):
    path = _write(tmp_path, "scan.json", json.dumps({"targets": [TARGET], "danger": True}))
    with pytest.raises(HarnessError, match="unknown key"):
        load_scan_config(path)


def test_unknown_scope_key_is_rejected(tmp_path):
    path = _write(tmp_path, "scan.json", json.dumps({"scope": {"allow": [], "exec": "x"}}))
    with pytest.raises(HarnessError, match="unknown key"):
        load_scan_config(path)


def test_bad_mode_is_rejected(tmp_path):
    path = _write(tmp_path, "scan.json", json.dumps({"mode": "turbo"}))
    with pytest.raises(HarnessError, match="mode must be one of"):
        load_scan_config(path)


def test_auth_header_value_must_be_env_var_name_not_secret(tmp_path):
    # A list (not an env var name) for the header value is refused, so a secret
    # cannot be smuggled in where only an env var name belongs.
    path = _write(tmp_path, "scan.json", json.dumps({"auth_headers": {"Authorization": ["x"]}}))
    with pytest.raises(HarnessError, match="environment variable name"):
        load_scan_config(path)


def test_logins_reject_plaintext_secret(tmp_path):
    bad = _alice()
    bad["fields"] = [{"name": "password", "value": "hunter2"}]  # literal secret, not env name
    path = _write(tmp_path, "scan.json", json.dumps({"logins": [bad]}))
    with pytest.raises(HarnessError):
        load_scan_config(path)


def test_logins_and_scope_identities_conflict(tmp_path):
    path = _write(
        tmp_path,
        "scan.json",
        json.dumps({"logins": [_alice()], "scope": {"identities": [_alice()]}}),
    )
    with pytest.raises(HarnessError, match="one place"):
        load_scan_config(path)


def test_scope_identities_shape_is_accepted(tmp_path):
    path = _write(tmp_path, "scan.json", json.dumps({"scope": {"identities": [_alice()]}}))
    config = load_scan_config(path)
    assert [item["name"] for item in config.identities] == ["alice"]


def test_unknown_extension_and_missing_file(tmp_path):
    with pytest.raises(HarnessError, match="not found"):
        load_scan_config(str(tmp_path / "nope.json"))
    path = _write(tmp_path, "scan.ini", "targets = x")
    with pytest.raises(HarnessError, match="unknown config file type"):
        load_scan_config(path)


def test_oversize_config_is_rejected(tmp_path, monkeypatch):
    import kaiken.config as config_module

    monkeypatch.setattr(config_module, "MAX_CONFIG_BYTES", 10)
    path = _write(tmp_path, "scan.json", json.dumps({"targets": [TARGET]}))
    with pytest.raises(HarnessError, match="larger than"):
        load_scan_config(path)


# ---- precedence: CLI over config over defaults ------------------------------


def test_cli_flags_override_config():
    config = ScanConfig(
        targets=["http://cfg:9"],
        allow=["http://cfg:9/api"],
        mode="deep",
        approach="tool",
        max_requests=500,
        min_interval_ms=250,
    )
    args = _scan_args("--target", "http://cli:9", "--mode", "quick", "--min-interval-ms", "10")
    merged = _merge_scan_config(args, config)
    assert merged["targets"] == ["http://cli:9"]
    assert merged["mode"] == "quick"
    assert merged["min_interval_ms"] == 10
    # Config still fills what the CLI left unset.
    assert merged["approach"] == "tool"
    assert merged["extra_allow"] == ["http://cfg:9/api"]
    assert merged["max_requests"] == 500


def test_config_fills_unset_values_and_none_falls_back_to_default():
    config = ScanConfig(targets=["http://cfg:9"], mode="deep")
    merged = _merge_scan_config(_scan_args(), config)
    assert merged["targets"] == ["http://cfg:9"]
    assert merged["mode"] == "deep"
    # min_interval_ms has no config value, so it is the built-in default of 0.
    assert merged["min_interval_ms"] == 0
    # No config at all leaves every value at its CLI default.
    plain = _merge_scan_config(_scan_args(), None)
    assert plain["targets"] == [] and plain["mode"] is None and plain["min_interval_ms"] == 0


def test_config_feeds_build_scan_plan_targets_scope_and_budget(tmp_path):
    path = _write(
        tmp_path,
        "scan.json",
        json.dumps(
            {
                "targets": [TARGET],
                "scope": {"allow": [f"{TARGET}/api"], "deny": [f"{TARGET}/admin"]},
                "mode": "deep",
                "rules": ["only touch /api"],
                "budget": {"max_requests": 400, "min_interval_ms": 300},
            }
        ),
    )
    config = load_scan_config(path)
    merged = _merge_scan_config(_scan_args(), config)
    plan = build_scan_plan(
        targets=merged["targets"],
        extra_allow=merged["extra_allow"],
        deny=merged["deny"],
        rules=merged["rules"],
        authorized_by="x",
        scan_mode=merged["mode"],
        max_requests=merged["max_requests"],
        min_interval_ms=merged["min_interval_ms"],
    )
    assert plan.targets == [TARGET]
    assert f"{TARGET}/api" in plan.allow
    assert plan.deny == [f"{TARGET}/admin"]
    assert plan.scan_mode == "deep"
    assert plan.max_requests == 400
    assert plan.min_interval_ms == 300
    assert "only touch /api" in plan.rules


# ---- the login write gate stays intact --------------------------------------


def test_config_login_needs_allow_write_in_build_scan_plan(tmp_path):
    config = load_scan_config(_write(tmp_path, "scan.json", json.dumps({"logins": [_alice()]})))
    with pytest.raises(HarnessError, match="--allow-write"):
        build_scan_plan(targets=[TARGET], authorized_by="x", identities=config.identities)


def test_scan_cli_config_login_without_allow_write_is_usage_error(tmp_path, capsys):
    path = _write(
        tmp_path, "scan.json", json.dumps({"targets": [TARGET], "logins": [_alice()]})
    )
    code = main(["scan", "--config", path, "--authorized-by", "x", "--path", str(tmp_path)])
    assert code == EXIT_USAGE
    assert "--allow-write" in capsys.readouterr().err
    # Nothing was scanned: no case was created.
    assert not (tmp_path / ".kaiken").exists()
