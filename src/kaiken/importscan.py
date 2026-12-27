"""Offline parse of nmap, nuclei and ffuf result files into surface leads.

This module reads the result files of three common recon tools and turns them
into a normalized list of records. It is a pure file parse. Nothing is ever
sent, no command is run, and no network call is made.

Everything imported here is a LEAD, never proof. A nuclei "finding" is
unconfirmed until Kaiken verifies it. Severity is kept exactly as the tool
reported it, labelled reported-by-the-tool, not as any Kaiken verdict.

Scope is not decided here. Records carry the raw host and url values the tools
wrote. The caller filters them against the recorded scope and records only the
in-scope ones. This module never deduces, asserts or enforces scope.

Untrusted input: these files come from other tools and may be hostile. The file
size is capped, the number of records is capped, every field is parsed
defensively and malformed input is turned into skipped counts instead of an
error. XML is parsed with xml.etree.ElementTree, which does not fetch external
entities or DTDs; this module never enables them, and it refuses any document
that declares an entity or points at an external DTD before parsing, so internal
entity expansion (billion laughs) and XXE cannot run. External entities and DTDs
are a known risk of xml.etree.ElementTree and are not relied on here.
"""

from __future__ import annotations

import contextlib
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from kaiken.errors import HarnessError

# Untrusted-input bounds. A scan file is capped like a HAR capture.
MAX_SCAN_BYTES = 32 * 1024 * 1024
MAX_SCAN_RECORDS = 5000
MAX_DETAIL_CHARS = 300
MAX_FIELD_CHARS = 200

_SCAN_KINDS = ("auto", "nmap", "nuclei", "ffuf")

_WEB_HTTPS_PORTS = {443, 8443, 4443, 9443}
_WEB_HTTP_PORTS = {80, 8080, 8000, 8008, 8888, 5000, 3000}
_HOST_CHARS = re.compile(r"^[A-Za-z0-9._:%\[\]-]{1,255}$")
_ENTITY_DECL = re.compile(r"<!ENTITY", re.IGNORECASE)
_EXTERNAL_DOCTYPE = re.compile(r"<!DOCTYPE[^>\[]*\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE)
_XML_DECL = re.compile(r"^\s*<\?xml[^>]*\?>")
_XML_ENCODING = re.compile(r'\s+encoding\s*=\s*(["\']).*?\1')


@dataclass
class ScanImport:
    """Normalized records from one scan file, plus counts. Leads, never proof."""

    tool: str
    records: list[dict[str, Any]] = field(default_factory=list)
    dropped: int = 0
    skipped: int = 0
    reason: str = ""

    def counts(self) -> dict[str, int]:
        """Record totals, including a breakdown by kind, for the caller."""
        kinds = {"host": 0, "endpoint": 0, "lead": 0}
        for record in self.records:
            kind = record.get("kind")
            if kind in kinds:
                kinds[kind] += 1
        return {
            "records": len(self.records),
            "dropped": self.dropped,
            "skipped": self.skipped,
            **kinds,
        }


class _Collector:
    """Builds records while enforcing the record cap and counting skips."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.dropped = 0
        self.skipped = 0

    def add(self, record: dict[str, Any]) -> None:
        if len(self.records) >= MAX_SCAN_RECORDS:
            self.dropped += 1
            return
        self.records.append(record)

    def result(self, tool: str, reason: str = "") -> ScanImport:
        text = reason if not self.records else ""
        return ScanImport(tool, self.records, self.dropped, self.skipped, text)


# ---- field cleaning --------------------------------------------------------


def _clean_text(value: Any, limit: int) -> str:
    """One trimmed single-line string, control characters dropped, capped."""
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    cleaned = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(cleaned.split())[:limit]


def _clean_host(value: Any) -> str | None:
    """A well-formed host or ip, shape checked only, or None."""
    if not isinstance(value, str):
        return None
    host = value.strip().rstrip(".")
    if not host or not _HOST_CHARS.match(host):
        return None
    return host[:255]


def _clean_url(value: Any) -> str | None:
    """A well-formed http or https url, shape checked only, or None."""
    if not isinstance(value, str):
        return None
    url = value.strip()
    if not url or len(url) > 2000 or any(ch.isspace() for ch in url):
        return None
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError on an invalid port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    return url


def _clean_severity(value: Any) -> str | None:
    """Severity as the tool reported it, lowercased and bounded, or None."""
    if not isinstance(value, str):
        return None
    text = value.strip().lower()
    return text[:20] or None


def _port_int(value: Any) -> int | None:
    """A port number in 1..65535, or None."""
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _first_str(obj: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _host_of(value: Any) -> str | None:
    """The host part of a url or a host:port string, shape checked, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if "://" in raw:
        try:
            host = urlsplit(raw).hostname
        except ValueError:
            return None
        return _clean_host(host) if host else None
    # A bare "host:port" where the host is not an ipv6 literal.
    if raw.count(":") == 1:
        raw = raw.split(":", 1)[0]
    return _clean_host(raw)


def _port_of(value: Any) -> int | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if "://" in raw:
        try:
            return _port_int(urlsplit(raw).port)
        except ValueError:
            return None
    if raw.count(":") == 1:
        return _port_int(raw.split(":", 1)[1])
    return None


def _record(
    kind: str,
    source_tool: str,
    *,
    host: str | None = None,
    port: int | None = None,
    url: str | None = None,
    method: str | None = None,
    service: str | None = None,
    severity: str | None = None,
    detail: str = "",
) -> dict[str, Any]:
    """One normalized record with a stable shape. Keys never vary."""
    return {
        "kind": kind,
        "source_tool": source_tool,
        "host": host,
        "port": port,
        "url": url,
        "method": method,
        "service": service,
        "severity": severity,
        "detail": _clean_text(detail, MAX_DETAIL_CHARS),
    }


def _loads(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


# ---- nmap ------------------------------------------------------------------


class _XmlUnsafe(Exception):
    """Raised when an XML document declares an entity or an external DTD."""


def _strip_xml_encoding(text: str) -> str:
    """Drop the encoding attribute from the XML declaration, if present.

    ElementTree refuses a str whose XML declaration names an encoding. Removing
    just that attribute lets the already-decoded text be parsed as a str.
    """
    match = _XML_DECL.match(text)
    if not match:
        return text
    decl = _XML_ENCODING.sub("", match.group(0))
    return decl + text[match.end() :]


def _safe_xml_parser() -> ET.XMLParser:
    """A parser that refuses any entity declaration, as defense in depth."""
    parser = ET.XMLParser()
    expat = getattr(parser, "parser", None)

    def _forbid(*_args: Any, **_kwargs: Any) -> None:
        raise _XmlUnsafe

    if expat is not None:
        with contextlib.suppress(AttributeError, TypeError):
            expat.EntityDeclHandler = _forbid
    return parser


def _parse_xml(text: str) -> ET.Element:
    """Parse XML safely, or raise. External entities and DTDs are refused."""
    if _ENTITY_DECL.search(text) or _EXTERNAL_DOCTYPE.search(text):
        raise _XmlUnsafe
    return ET.fromstring(_strip_xml_encoding(text), parser=_safe_xml_parser())


def _nmap_host_address(host_el: ET.Element) -> str | None:
    """A host's ipv4, then ipv6, then a hostname, shape checked, or None."""
    ipv4 = ipv6 = None
    for addr_el in host_el.findall("address"):
        kind = (addr_el.get("addrtype") or "").lower()
        addr = _clean_host(addr_el.get("addr"))
        if addr is None:
            continue
        if kind == "ipv4" and ipv4 is None:
            ipv4 = addr
        elif kind == "ipv6" and ipv6 is None:
            ipv6 = addr
    if ipv4 or ipv6:
        return ipv4 or ipv6
    hostnames = host_el.find("hostnames")
    if hostnames is not None:
        for name_el in hostnames.findall("hostname"):
            host = _clean_host(name_el.get("name"))
            if host is not None:
                return host
    return None


def _nmap_web_url(host: str, port: int, service: str | None, tunnel: str) -> str | None:
    """Build an http or https url when the port looks like a web service."""
    name = (service or "").lower()
    if "https" in name or tunnel == "ssl" or port in _WEB_HTTPS_PORTS:
        scheme = "https"
    elif "http" in name or port in _WEB_HTTP_PORTS:
        scheme = "http"
    else:
        return None
    authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return _clean_url(f"{scheme}://{authority}:{port}")


def parse_nmap_xml(text: str) -> ScanImport:
    """Hosts, open ports and services from an nmap XML report (nmap -oX)."""
    out = _Collector()
    try:
        root = _parse_xml(text)
    except _XmlUnsafe:
        return ScanImport(
            "nmap", reason="nmap XML declares an entity or an external DTD; refused for safety."
        )
    except ET.ParseError:
        return ScanImport("nmap", reason="could not parse the file as nmap XML.")
    if root.tag != "nmaprun":
        return ScanImport("nmap", reason="not an nmap XML report (no <nmaprun> root).")
    for host_el in root.findall("host"):
        host = _nmap_host_address(host_el)
        for port_el in host_el.iter("port"):
            state_el = port_el.find("state")
            if state_el is None or (state_el.get("state") or "") != "open":
                continue
            port = _port_int(port_el.get("portid"))
            if host is None or port is None:
                out.skipped += 1
                continue
            proto = _clean_text(port_el.get("protocol") or "", 10)
            svc_el = port_el.find("service")
            service = product = version = None
            tunnel = ""
            if svc_el is not None:
                service = _clean_text(svc_el.get("name") or "", MAX_FIELD_CHARS) or None
                product = _clean_text(svc_el.get("product") or "", MAX_FIELD_CHARS) or None
                version = _clean_text(svc_el.get("version") or "", MAX_FIELD_CHARS) or None
                tunnel = (svc_el.get("tunnel") or "").lower()
            url = _nmap_web_url(host, port, service, tunnel)
            detail = " ".join(bit for bit in (proto, service, product, version) if bit)
            out.add(
                _record(
                    "host",
                    "nmap",
                    host=host,
                    port=port,
                    url=url,
                    method="GET" if url else None,
                    service=service,
                    detail=detail,
                )
            )
    return out.result("nmap", "no open ports were found in the nmap report.")


def _grep_section(line: str, label: str) -> str:
    for chunk in line.split("\t"):
        stripped = chunk.strip()
        if stripped.startswith(label):
            return stripped[len(label) :].strip()
    return ""


def parse_nmap_grep(text: str) -> ScanImport:
    """Hosts, open ports and services from greppable nmap output (nmap -oG)."""
    out = _Collector()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith("Host:"):
            continue
        host = _clean_host(_grep_section(line, "Host:").split(" ", 1)[0])
        ports = _grep_section(line, "Ports:")
        if not ports:
            continue
        for spec in ports.split(","):
            fields = spec.strip().split("/")
            if len(fields) < 2 or fields[1] != "open":
                continue
            port = _port_int(fields[0])
            if host is None or port is None:
                out.skipped += 1
                continue
            proto = _clean_text(fields[2], 10) if len(fields) > 2 else ""
            service = _clean_text(fields[4], MAX_FIELD_CHARS) if len(fields) > 4 else ""
            version = _clean_text(fields[6], MAX_FIELD_CHARS) if len(fields) > 6 else ""
            url = _nmap_web_url(host, port, service or None, "")
            detail = " ".join(bit for bit in (proto, service, version) if bit)
            out.add(
                _record(
                    "host",
                    "nmap",
                    host=host,
                    port=port,
                    url=url,
                    method="GET" if url else None,
                    service=service or None,
                    detail=detail,
                )
            )
    return out.result("nmap", "no open ports were found in the greppable nmap output.")


def parse_nmap(text: str) -> ScanImport:
    """Dispatch to the nmap XML or greppable parser by content."""
    head = text.lstrip("\ufeff \t\r\n")
    if head.startswith("<"):
        return parse_nmap_xml(text)
    if head.startswith("Host:") or "\tPorts:" in text or "Status:" in head[:4000]:
        return parse_nmap_grep(text)
    return ScanImport("nmap", reason="not an nmap XML or greppable report.")


# ---- nuclei ----------------------------------------------------------------


def _nuclei_objects(text: str) -> tuple[list[dict[str, Any]], int]:
    """Finding objects from a JSON array or JSONL body, plus a skipped count."""
    head = text.lstrip("\ufeff \t\r\n")
    objects: list[dict[str, Any]] = []
    skipped = 0
    if head.startswith("["):
        data = _loads(text)
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    objects.append(item)
                else:
                    skipped += 1
            return objects, skipped
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            skipped += 1
            continue
        item = _loads(line)
        if isinstance(item, dict):
            objects.append(item)
        else:
            skipped += 1
    return objects, skipped


def _is_nuclei_obj(obj: dict[str, Any]) -> bool:
    if _first_str(obj, ("template-id", "templateID", "template_id")):
        return True
    if _first_str(obj, ("matched-at", "matched_at", "matched")):
        return True
    info = obj.get("info")
    return isinstance(info, dict) and ("severity" in info or "name" in info)


def _nuclei_record(obj: dict[str, Any]) -> dict[str, Any] | None:
    template = _first_str(obj, ("template-id", "templateID", "template_id", "template"))
    raw_info = obj.get("info")
    info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
    name = _clean_text(info.get("name") or "", MAX_FIELD_CHARS)
    severity = _clean_severity(info.get("severity") or obj.get("severity"))
    matched = _first_str(obj, ("matched-at", "matched_at", "matched", "matched-line"))
    host_raw = _first_str(obj, ("host", "ip"))
    url = _clean_url(matched) or _clean_url(host_raw)
    host = _host_of(matched) or _host_of(host_raw) or _clean_host(host_raw)
    if not (template or name or url or host):
        return None
    detail = " ".join(bit for bit in (template, name) if bit) or "nuclei finding"
    return _record(
        "lead",
        "nuclei",
        host=host,
        port=_port_of(matched) or _port_of(host_raw),
        url=url,
        method="GET" if url else None,
        severity=severity,
        detail=detail,
    )


def parse_nuclei(text: str) -> ScanImport:
    """Unconfirmed findings from nuclei JSONL or a JSON array (nuclei -jsonl).

    Every record is a lead. Severity is kept as nuclei reported it.
    """
    out = _Collector()
    objects, skipped = _nuclei_objects(text)
    out.skipped += skipped
    for obj in objects:
        record = _nuclei_record(obj)
        if record is None:
            out.skipped += 1
            continue
        out.add(record)
    return out.result("nuclei", "no nuclei findings were found in the file.")


# ---- ffuf ------------------------------------------------------------------


def _is_ffuf_obj(obj: dict[str, Any]) -> bool:
    return isinstance(obj.get("results"), list) and "commandline" in obj


def parse_ffuf(text: str) -> ScanImport:
    """Discovered urls, status codes and lengths from ffuf JSON (ffuf -o)."""
    out = _Collector()
    data = _loads(text)
    if not isinstance(data, dict):
        return ScanImport("ffuf", reason="could not parse the file as ffuf JSON.")
    results = data.get("results")
    if not isinstance(results, list):
        return ScanImport("ffuf", reason="no ffuf results array was found in the file.")
    for item in results:
        if not isinstance(item, dict):
            out.skipped += 1
            continue
        raw_url = item.get("url")
        url = _clean_url(raw_url)
        host = _clean_host(item.get("host")) or _host_of(raw_url)
        if url is None and host is None:
            out.skipped += 1
            continue
        status = _int_or_none(item.get("status"))
        length = _int_or_none(item.get("length"))
        bits = []
        if status is not None:
            bits.append(f"status {status}")
        if length is not None:
            bits.append(f"length {length}")
        fuzz = item.get("input")
        if isinstance(fuzz, dict):
            keyword = _first_str(fuzz, ("FUZZ",))
            if keyword:
                bits.append(f"FUZZ={_clean_text(keyword, 80)}")
        out.add(
            _record(
                "endpoint",
                "ffuf",
                host=host,
                port=_port_of(raw_url),
                url=url,
                method="GET",
                detail=", ".join(bits) or "ffuf hit",
            )
        )
    return out.result("ffuf", "no usable results were found in the ffuf output.")


# ---- sniffing and entry point ----------------------------------------------


def _sniff(text: str) -> str:
    """Guess the tool from the content. Returns nmap, nuclei, ffuf or unknown."""
    head = text.lstrip("\ufeff \t\r\n")
    if not head:
        return "unknown"
    first = head[0]
    if first == "<":
        return "nmap" if "<nmaprun" in head[:8000] else "unknown"
    if first == "[":
        return "nuclei"
    if first == "{":
        obj = _loads(text)
        if isinstance(obj, dict):
            if _is_ffuf_obj(obj):
                return "ffuf"
            return "nuclei" if _is_nuclei_obj(obj) else "unknown"
        line = _loads(head.splitlines()[0].strip()) if head.splitlines() else None
        if isinstance(line, dict) and _is_nuclei_obj(line):
            return "nuclei"
        return "unknown"
    if head.startswith("Host:") or "\tPorts:" in text:
        return "nmap"
    return "unknown"


def _read_scan_file(raw_path: str) -> str:
    """Read a scan result file with a size cap. Returns its text."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise HarnessError("path is required")
    path = Path(raw_path.strip()).expanduser()
    if not path.is_file():
        raise HarnessError(f"file not found: {path}")
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise HarnessError(f"file could not be read: {exc}") from None
    if size > MAX_SCAN_BYTES:
        raise HarnessError(f"file is larger than {MAX_SCAN_BYTES} bytes ({size} bytes): {path}.")
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise HarnessError(f"file could not be read: {exc}") from None


def parse_scan(path: str, kind: str = "auto") -> ScanImport:
    """Parse an nmap, nuclei or ffuf result file into normalized lead records.

    kind is auto, nmap, nuclei or ffuf. auto sniffs the tool from the content.
    This reads the file offline and parses it. It sends nothing, runs nothing and
    never decides scope. Every record is a lead, never proof.
    """
    chosen = (kind or "auto").strip().lower()
    if chosen not in _SCAN_KINDS:
        raise HarnessError("kind must be auto, nmap, nuclei or ffuf")
    text = _read_scan_file(path)
    if chosen == "auto":
        chosen = _sniff(text)
    if chosen == "nmap":
        return parse_nmap(text)
    if chosen == "nuclei":
        return parse_nuclei(text)
    if chosen == "ffuf":
        return parse_ffuf(text)
    return ScanImport(
        "unknown",
        reason="could not tell the scan tool from the file. Pass kind nmap, nuclei or ffuf.",
    )
