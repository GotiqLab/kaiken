"""`kaiken import-spec`: OpenAPI/Swagger (JSON and YAML) and Postman collection import.

Imported endpoints join the surface ledger as untested leads, the same path HAR
and OpenAPI import already use. Nothing is sent, and an imported endpoint is a
lead, never proof. No network, model or Docker is touched here.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kaiken import surface
from kaiken.cli import main as cli_main
from kaiken.errors import HarnessError
from kaiken.service import Harness

ORIGIN = "http://127.0.0.1:9"


def _case(tmp_path: Path, allow: list[str]) -> Harness:
    h = Harness(tmp_path)
    h.init(name="Spec case")
    h.set_field("scope.authorization", "Self-owned test target")
    h.set_field("scope.allow", json.dumps(allow))
    h.set_field("scope.budget", json.dumps({"max_requests": 20}))
    h.set_field("scope.rules", json.dumps(["read-only checks"]))
    return h


def _eps(h: Harness) -> dict[tuple[str, str], dict]:
    return {(e["method"], e["path"]): e for e in h.surface_summary()["endpoints"]}


def _openapi_json(tmp_path: Path, name: str = "api.json") -> str:
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": f"{ORIGIN}/api"}],
        "paths": {
            "/orders": {"get": {"summary": "List orders"}},
            "/orders/{id}": {
                "get": {"summary": "Get order"},
                "delete": {"summary": "Delete order"},
            },
        },
    }
    path = tmp_path / name
    path.write_text(json.dumps(spec), encoding="utf-8")
    return str(path)


POSTMAN = {
    "info": {
        "name": "Shop",
        "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    },
    "variable": [{"key": "baseUrl", "value": ORIGIN}],
    "item": [
        {"name": "List orders", "request": {"method": "GET", "url": "{{baseUrl}}/api/orders"}},
        {
            "name": "Order folder",
            "item": [
                {
                    "name": "Create order",
                    "request": {"method": "POST", "url": {"raw": "{{baseUrl}}/api/orders"}},
                },
                {
                    "name": "Get one order",
                    "request": {
                        "method": "GET",
                        "url": {
                            "raw": "{{baseUrl}}/api/orders/:id",
                            "host": ["{{baseUrl}}"],
                            "path": ["api", "orders", ":id"],
                        },
                    },
                },
            ],
        },
    ],
}


# ---- unit: surface parsers --------------------------------------------------


def test_parse_openapi_file_reads_yaml():
    text = (
        "openapi: 3.0.0\n"
        f"servers:\n  - url: {ORIGIN}/api\n"
        "paths:\n  /widgets:\n    get:\n      summary: list\n"
        "  /widgets/{id}:\n    get:\n      summary: one\n"
    )
    found, dropped, reason = surface.parse_openapi_file(text, ORIGIN)
    paths = {(e["method"], e["path"], e["template"]) for e in found}
    assert ("GET", "/api/widgets", False) in paths
    assert ("GET", "/api/widgets/{id}", True) in paths
    assert dropped == 0 and reason == ""


def test_parse_postman_full_walks_folders_and_resolves_variables():
    found, _dropped, reason = surface.parse_postman_full(json.dumps(POSTMAN))
    by_key = {(e["method"], e["path"]): e for e in found}
    assert ("GET", "/api/orders") in by_key
    assert ("POST", "/api/orders") in by_key
    assert ("GET", "/api/orders/{id}") in by_key  # :id becomes a template
    # A write request is marked so it is never probed automatically.
    assert by_key[("POST", "/api/orders")]["needs_approval"] is True
    assert reason == ""


def test_parse_postman_rejects_non_postman_json():
    found, _dropped, reason = surface.parse_postman_full(json.dumps({"openapi": "3.0.0"}))
    assert found == [] and "Postman" in reason


# ---- import_spec: OpenAPI JSON and YAML -------------------------------------


def test_import_openapi_json_adds_untested_leads(tmp_path):
    h = _case(tmp_path, [f"{ORIGIN}/api"])
    out = h.import_spec(_openapi_json(tmp_path))
    assert "3 endpoint(s) parsed" in out
    assert "leads, not proof" in out and "Sends nothing" in out
    eps = _eps(h)
    assert eps[("GET", "/api/orders")]["status"] == "untested"
    assert eps[("GET", "/api/orders")]["source"] == "openapi:api.json"
    # A write operation is recorded but auto-skipped behind the approval gate.
    assert eps[("DELETE", "/api/orders/{id}")]["status"] == "skipped"
    assert h.surface_summary()["untested"] >= 2


def test_import_openapi_yaml_file(tmp_path):
    h = _case(tmp_path, [f"{ORIGIN}/api"])
    path = tmp_path / "api.yaml"
    path.write_text(
        "openapi: 3.0.0\n"
        f"servers:\n  - url: {ORIGIN}/api\n"
        "paths:\n  /widgets:\n    get:\n      summary: list\n",
        encoding="utf-8",
    )
    out = h.import_spec(str(path))
    assert "1 endpoint(s) parsed" in out
    assert ("GET", "/api/widgets") in _eps(h)


def test_imported_endpoints_are_leads_not_proof(tmp_path):
    h = _case(tmp_path, [f"{ORIGIN}/api"])
    h.import_spec(_openapi_json(tmp_path))
    endpoint = _eps(h)[("GET", "/api/orders")]
    # A lead has no request evidence and no proof; it is untested.
    assert endpoint["status"] == "untested"
    assert endpoint.get("request_ids", []) == []


def test_out_of_scope_spec_endpoints_are_filtered(tmp_path):
    # The spec lives at :9 but scope only allows :8080, so nothing is tracked.
    h = _case(tmp_path, ["http://127.0.0.1:8080/api"])
    out = h.import_spec(_openapi_json(tmp_path))
    assert "0 in scope" in out
    assert "outside the recorded scope" in out
    assert _eps(h) == {}


def test_reimport_is_idempotent(tmp_path):
    h = _case(tmp_path, [f"{ORIGIN}/api"])
    path = _openapi_json(tmp_path)
    h.import_spec(path)
    again = h.import_spec(path)
    assert "0 added to the surface ledger" in again


# ---- base URL handling ------------------------------------------------------


def test_base_url_required_when_spec_has_no_servers(tmp_path):
    h = _case(tmp_path, [f"{ORIGIN}/api"])
    path = tmp_path / "noservers.json"
    path.write_text(
        json.dumps({"openapi": "3.0.0", "paths": {"/x": {"get": {}}}}), encoding="utf-8"
    )
    with pytest.raises(HarnessError, match="base URL"):
        h.import_spec(str(path))


def test_explicit_base_url_is_used(tmp_path):
    h = _case(tmp_path, [ORIGIN])
    path = tmp_path / "rel.json"
    path.write_text(
        json.dumps({"openapi": "3.0.0", "paths": {"/health": {"get": {}}}}), encoding="utf-8"
    )
    h.import_spec(str(path), base_url=ORIGIN)
    assert ("GET", "/health") in _eps(h)


# ---- Postman import ---------------------------------------------------------


def test_import_postman_collection_file(tmp_path):
    h = _case(tmp_path, [f"{ORIGIN}/api"])
    path = tmp_path / "shop.postman_collection.json"
    path.write_text(json.dumps(POSTMAN), encoding="utf-8")
    out = h.import_spec(str(path))
    assert "Postman collection" in out
    eps = _eps(h)
    assert eps[("GET", "/api/orders")]["status"] == "untested"
    assert eps[("GET", "/api/orders")]["source"] == "postman:shop.postman_collection.json"
    assert eps[("POST", "/api/orders")]["status"] == "skipped"
    assert ("GET", "/api/orders/{id}") in eps


# ---- file errors ------------------------------------------------------------


def test_import_spec_rejects_missing_and_oversize_file(tmp_path, monkeypatch):
    h = _case(tmp_path, [f"{ORIGIN}/api"])
    with pytest.raises(HarnessError, match="file not found"):
        h.import_spec(str(tmp_path / "missing.json"))
    import kaiken.service as service_module

    big = tmp_path / "big.json"
    big.write_text("{}" + " " * 100, encoding="utf-8")
    monkeypatch.setattr(service_module, "MAX_SPEC_BYTES", 10)
    with pytest.raises(HarnessError, match="larger than"):
        h.import_spec(str(big))


# ---- CLI --------------------------------------------------------------------


def test_cli_import_spec_openapi(tmp_path, capsys):
    _case(tmp_path, [f"{ORIGIN}/api"])
    code = cli_main(["import-spec", _openapi_json(tmp_path), "--path", str(tmp_path)])
    assert code == 0
    assert "added to the surface ledger as untested" in capsys.readouterr().out


def test_cli_import_spec_postman_with_kind(tmp_path, capsys):
    _case(tmp_path, [f"{ORIGIN}/api"])
    path = tmp_path / "c.json"
    path.write_text(json.dumps(POSTMAN), encoding="utf-8")
    code = cli_main(
        ["import-spec", str(path), "--kind", "postman", "--path", str(tmp_path)]
    )
    assert code == 0
    assert "Postman collection" in capsys.readouterr().out
