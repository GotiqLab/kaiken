"""Tests for offline nmap, nuclei and ffuf scan import.

These parse fixtures only. Nothing is sent, and every parsed record is a lead.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kaiken.errors import HarnessError
from kaiken.importscan import (
    MAX_SCAN_RECORDS,
    ScanImport,
    parse_ffuf,
    parse_nmap,
    parse_nuclei,
    parse_scan,
)

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -oX -">
  <host>
    <status state="up"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
    <hostnames><hostname name="web.example.com" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.9"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx" version="1.18.0" tunnel="ssl"/>
      </port>
      <port protocol="tcp" portid="3306">
        <state state="closed" reason="reset"/>
        <service name="mysql"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

NMAP_GREP = (
    "# Nmap 7.94 scan initiated\n"
    "Host: 10.0.0.5 (db.example.com)\tPorts: "
    "22/open/tcp//ssh//OpenSSH 8.9/, 80/open/tcp//http//nginx/, 3306/closed/tcp//mysql///\t"
    "Ignored State: filtered (997)\n"
    "# Nmap done\n"
)

NUCLEI_JSONL = "\n".join(
    [
        json.dumps(
            {
                "template-id": "tech-detect",
                "info": {"name": "Technology Detection", "severity": "info"},
                "host": "https://example.com",
                "matched-at": "https://example.com/",
            }
        ),
        json.dumps(
            {
                "template-id": "CVE-2021-12345",
                "info": {"name": "Example RCE", "severity": "critical"},
                "host": "https://example.com",
                "matched-at": "https://example.com/admin/login",
            }
        ),
    ]
)

NUCLEI_ARRAY = json.dumps(
    [
        {
            "templateID": "exposed-panel",
            "info": {"name": "Admin Panel", "severity": "medium"},
            "matched": "https://api.example.com:8443/panel",
        }
    ]
)

FFUF_JSON = json.dumps(
    {
        "commandline": "ffuf -u https://example.com/FUZZ -w words.txt -o out.json",
        "time": "2026-12-27T00:00:00Z",
        "results": [
            {
                "input": {"FUZZ": "admin"},
                "status": 200,
                "length": 1234,
                "url": "https://example.com/admin",
                "host": "example.com",
            },
            {
                "input": {"FUZZ": "robots.txt"},
                "status": 301,
                "length": 0,
                "url": "https://example.com/robots.txt",
                "host": "example.com",
            },
        ],
        "config": {},
    }
)

# A bare DOCTYPE with an internal entity. A safe parser must not expand it.
NMAP_XXE = """<?xml version="1.0"?>
<!DOCTYPE nmaprun [<!ENTITY xxe "PWNED">]>
<nmaprun>
  <host>
    <address addr="&xxe;" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="open"/></port></ports>
  </host>
</nmaprun>
"""


def _write(tmp_path: Path, name: str, body: str) -> str:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return str(path)


# ---- nmap ------------------------------------------------------------------


def test_nmap_xml_extracts_open_ports(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "scan.xml", NMAP_XML))
    assert result.tool == "nmap"
    ports = sorted(r["port"] for r in result.records)
    assert ports == [22, 443]  # the closed 3306 is excluded
    assert all(r["kind"] == "host" and r["source_tool"] == "nmap" for r in result.records)
    https = next(r for r in result.records if r["port"] == 443)
    assert https["url"] == "https://192.168.1.10:443"
    assert https["service"] == "https"
    assert "nginx" in https["detail"]
    ssh = next(r for r in result.records if r["port"] == 22)
    assert ssh["url"] is None  # ssh is not a web service


def test_nmap_greppable_fallback(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "scan.gnmap", NMAP_GREP), kind="nmap")
    assert result.tool == "nmap"
    ports = sorted(r["port"] for r in result.records)
    assert ports == [22, 80]
    web = next(r for r in result.records if r["port"] == 80)
    assert web["url"] == "http://10.0.0.5:80"
    assert web["host"] == "10.0.0.5"


def test_nmap_xml_entity_is_not_expanded(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "xxe.xml", NMAP_XXE))
    # The document is refused before parsing; the entity is never expanded.
    assert result.records == []
    assert "PWNED" not in json.dumps(result.records)
    assert result.reason


def test_nmap_direct_parser_handles_grep() -> None:
    assert parse_nmap(NMAP_GREP).records


# ---- nuclei ----------------------------------------------------------------


def test_nuclei_jsonl(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "out.jsonl", NUCLEI_JSONL))
    assert result.tool == "nuclei"
    assert len(result.records) == 2
    assert all(r["kind"] == "lead" for r in result.records)
    crit = next(r for r in result.records if r["severity"] == "critical")
    assert crit["url"] == "https://example.com/admin/login"
    assert "CVE-2021-12345" in crit["detail"]


def test_nuclei_json_array(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "out.json", NUCLEI_ARRAY))
    assert result.tool == "nuclei"
    assert len(result.records) == 1
    rec = result.records[0]
    assert rec["kind"] == "lead"
    assert rec["severity"] == "medium"
    assert rec["url"] == "https://api.example.com:8443/panel"
    assert rec["port"] == 8443


def test_nuclei_severity_kept_as_reported() -> None:
    body = json.dumps({"template-id": "x", "info": {"severity": "HIGH"}, "matched-at": "http://h/"})
    result = parse_nuclei(body)
    assert result.records[0]["severity"] == "high"


# ---- ffuf ------------------------------------------------------------------


def test_ffuf_json(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "ffuf.json", FFUF_JSON))
    assert result.tool == "ffuf"
    urls = sorted(r["url"] for r in result.records)
    assert urls == ["https://example.com/admin", "https://example.com/robots.txt"]
    admin = next(r for r in result.records if r["url"].endswith("/admin"))
    assert admin["kind"] == "endpoint"
    assert admin["method"] == "GET"
    assert "status 200" in admin["detail"]


# ---- auto sniffing ---------------------------------------------------------


def test_auto_sniff_each_format(tmp_path: Path) -> None:
    assert parse_scan(_write(tmp_path, "a.xml", NMAP_XML)).tool == "nmap"
    assert parse_scan(_write(tmp_path, "a.jsonl", NUCLEI_JSONL)).tool == "nuclei"
    assert parse_scan(_write(tmp_path, "a.arr.json", NUCLEI_ARRAY)).tool == "nuclei"
    assert parse_scan(_write(tmp_path, "a.ffuf.json", FFUF_JSON)).tool == "ffuf"


def test_auto_sniff_unknown(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "note.txt", "just some notes\n"))
    assert result.tool == "unknown"
    assert result.reason


# ---- caps and malformed input ----------------------------------------------


def test_record_cap(tmp_path: Path) -> None:
    many = [
        {"template-id": f"t{i}", "info": {"severity": "info"}, "matched-at": f"http://h/{i}"}
        for i in range(MAX_SCAN_RECORDS + 25)
    ]
    body = "\n".join(json.dumps(obj) for obj in many)
    result = parse_scan(_write(tmp_path, "big.jsonl", body), kind="nuclei")
    assert len(result.records) == MAX_SCAN_RECORDS
    assert result.dropped == 25


def test_size_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import kaiken.importscan as importscan

    monkeypatch.setattr(importscan, "MAX_SCAN_BYTES", 10)
    path = _write(tmp_path, "toobig.json", FFUF_JSON)
    with pytest.raises(HarnessError, match="larger than"):
        parse_scan(path)


def test_missing_file() -> None:
    with pytest.raises(HarnessError, match="file not found"):
        parse_scan("does-not-exist-12345.json")


def test_bad_kind(tmp_path: Path) -> None:
    with pytest.raises(HarnessError, match="kind must be"):
        parse_scan(_write(tmp_path, "x.json", FFUF_JSON), kind="zmap")


def test_malformed_input_does_not_raise(tmp_path: Path) -> None:
    # Broken JSONL lines are skipped, not fatal.
    body = "{not json\n" + json.dumps(
        {"template-id": "ok", "info": {"severity": "low"}, "matched-at": "http://h/ok"}
    )
    result = parse_scan(_write(tmp_path, "mixed.jsonl", body), kind="nuclei")
    assert len(result.records) == 1
    assert result.skipped >= 1


def test_malformed_xml_does_not_raise(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "broken.xml", "<nmaprun><host"), kind="nmap")
    assert result.records == []
    assert result.reason


def test_malformed_ffuf_does_not_raise(tmp_path: Path) -> None:
    result = parse_scan(_write(tmp_path, "notffuf.json", "{}"), kind="ffuf")
    assert result.records == []
    assert result.reason


def test_counts_shape() -> None:
    result = parse_nuclei(NUCLEI_JSONL)
    counts = result.counts()
    assert counts["records"] == 2
    assert counts["lead"] == 2
    assert counts["host"] == 0
    assert isinstance(result, ScanImport)


def test_record_shape_is_stable() -> None:
    result = parse_ffuf(FFUF_JSON)
    keys = {
        "kind",
        "source_tool",
        "host",
        "port",
        "url",
        "method",
        "service",
        "severity",
        "detail",
    }
    for record in result.records:
        assert set(record) == keys
