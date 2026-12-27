"""Registry of the ten sandbox security tools.

Each entry says what the tool is for and how to call it from the sandbox
against an in-scope host or port. Scanner output is a lead, never proof. The
summary helper keeps a result short and always carries that label so an agent
does not paste raw scanner output into a finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from kaiken.errors import HarnessError

LEAD_LABEL = "Lead, not proof"
MAX_SUMMARY_CHARS = 700
MAX_SUMMARY_LINES = 8
MAX_LINE_CHARS = 160
WORDLIST_PATH = "/opt/kaiken/wordlists/common.txt"
OPENGREP_RULES_PATH = "/opt/kaiken/rules/opengrep-minimal.yml"
NUCLEI_TEMPLATES_PATH = "/opt/kaiken/nuclei-templates"
FULL_NUCLEI_TEMPLATES_PATH = "/home/pentester/.local/nuclei-templates"

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OSV_DB_ERROR = re.compile(
    r"Error running|could not load db|network is unreachable|"
    r"no offline version of the OSV database|failed resolution",
    re.IGNORECASE,
)
# OSV table rows for alternate IDs (GHSA next to PYSEC) carry empty columns;
# skip them so the summary keeps the rows that show CVSS and fixed versions.
_OSV_ALIAS_ROW = re.compile(r"^\|\s*https?://\S+\s*\|[\s|]*$")
_GITLEAKS_SKIP = re.compile(
    r"permission denied|unable to read|failed to read|cannot read|can't read|"
    r"access denied|skipping|skipped|error opening",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ToolInfo:
    name: str
    purpose: str
    example_command: str
    extra_commands: tuple[str, ...] = ()


TOOLS: dict[str, ToolInfo] = {
    "nmap": ToolInfo(
        name="nmap",
        purpose="Check which ports and service versions answer on an in-scope host and port.",
        example_command="nmap -sT -Pn -sV --version-light -p {target_port} {target_host}",
    ),
    "ffuf": ToolInfo(
        name="ffuf",
        purpose=(
            "Find hidden paths under an in-scope URL with a few thousand common web and API "
            "paths bundled in the image."
        ),
        example_command=(
            "ffuf -s -u {target_url}/FUZZ -w "
            + WORDLIST_PATH
            + " -mc 200,204,301,302,401,403 -rate 100 -t 10"
        ),
    ),
    "nuclei": ToolInfo(
        name="nuclei",
        purpose="Match bundled offline templates for known misconfigurations and CVEs.",
        example_command=(
            "nuclei -u {target_url} -silent -nc -duc -ni -rl 10 -c 2 "
            f"-t {NUCLEI_TEMPLATES_PATH} -severity info,low,medium,high,critical"
        ),
        extra_commands=(
            (
                "timeout 60 nuclei -u {target_url} -silent -nc -duc -ni -rl 10 -c 3 "
                "--timeout 5 -etags dos,fuzz,intrusive -severity high,critical "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/exposures/configs "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/exposures/backups "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/exposures/logs "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/exposures/apis "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/misconfiguration/springboot "
                f"-t {FULL_NUCLEI_TEMPLATES_PATH}/http/default-logins/apache"
            ),
        ),
    ),
    "sqlmap": ToolInfo(
        name="sqlmap",
        purpose="Probe one parameter for SQL injection with low-risk batch flags.",
        example_command=(
            'sqlmap -u "{target_url}/?id=1" '
            "--batch --smart --level 1 --risk 1 --threads 1 --timeout 10 --retries 0 "
            "--flush-session --output-dir=/tmp/kaiken-sqlmap"
        ),
    ),
    "httpx": ToolInfo(
        name="httpx",
        purpose="Confirm that an in-scope URL answers and show status, title and content type.",
        example_command="httpx -u {target_url} -sc -title -ct -silent -nc -duc -timeout 5",
    ),
    "katana": ToolInfo(
        name="katana",
        purpose="Crawl one level of an in-scope site to collect linked URLs and forms.",
        example_command="katana -u {target_url} -d 1 -silent -nc -duc -rl 10 -c 2",
    ),
    "gitleaks": ToolInfo(
        name="gitleaks",
        purpose=(
            "Scan the mounted project in /workspace for hardcoded secrets. The example "
            "scans current files only. Use the extra command to scan git history (past "
            "commits), which the file scan misses. Secret values stay redacted either way."
        ),
        example_command=("gitleaks dir /workspace --no-banner --redact --exit-code 0 --verbose"),
        extra_commands=(
            "gitleaks git /workspace --no-banner --redact --exit-code 0 --verbose",
        ),
    ),
    "osv-scanner": ToolInfo(
        name="osv-scanner",
        purpose=(
            "Scan every lockfile found under /workspace for known dependency advisories "
            "using the bundled offline databases. It reads all ecosystems it finds (npm, "
            "Go, Maven and more), but only ecosystems with an offline database in the image "
            "are actually checked; the rest are reported as not checked, never as clean. A "
            "hit flags a vulnerable version, not a reachable code path."
        ),
        example_command=(
            "osv-scanner scan source -r /workspace --offline-vulnerabilities --offline --format table"
        ),
    ),
    "opengrep": ToolInfo(
        name="opengrep",
        purpose=(
            "Run the bundled minimal offline rules over source files in /workspace "
            "to find risky sinks."
        ),
        example_command=f"opengrep scan --config {OPENGREP_RULES_PATH} --quiet /workspace",
    ),
    "jq": ToolInfo(
        name="jq",
        purpose="Read and filter JSON such as the range OpenAPI document or recorded responses.",
        example_command="curl -s {target_url}/openapi.json | jq -r '.paths | keys[]'",
    ),
}

_FILTERS: dict[str, re.Pattern[str]] = {
    "nmap": re.compile(
        r"Nmap scan report|Host is up|^\d+/(?:tcp|udp)\s+open|Service Info|MAC Address",
        re.IGNORECASE,
    ),
    "ffuf": re.compile(r"\[Status:\s*\d+|^\S+$", re.IGNORECASE),
    "nuclei": re.compile(r"\[(?:info|low|medium|high|critical)\]\s+\S+", re.IGNORECASE),
    "sqlmap": re.compile(
        r"\binjectable\b|vulnerable|back-end DBMS|Parameter:|Type:|Title:|Payload:|DBMS|"
        r"not authorized|does not appear to be injectable|all tested parameters",
        re.IGNORECASE,
    ),
    "httpx": re.compile(r"https?://\S+", re.IGNORECASE),
    "katana": re.compile(r"^https?://\S+", re.IGNORECASE),
    "gitleaks": re.compile(
        r"RuleID:|Secret:|File:|Line:|Finding:|leaks? found|no leaks",
        re.IGNORECASE,
    ),
    "osv-scanner": re.compile(
        r"Vulnerability|Package|Summary|CVE-\d{4}-\d+|GHSA-|PYSEC-|OSV-|Total \d+|"
        r"https://osv\.dev/\S+|No issues found|Fixed|Error running|network is unreachable|"
        r"could not load db",
        re.IGNORECASE,
    ),
    "opengrep": re.compile(
        r"kaiken-[a-z0-9-]+|\.\w+:\d+|findings?|^/\S+\.(?:py|js|ts|jsx|tsx|go|java|rb|php)$",
        re.IGNORECASE,
    ),
    "jq": re.compile(r"\S"),
}


def tool_names() -> tuple[str, ...]:
    """Return the registered tool names in guide order."""
    return tuple(TOOLS)


def get_tool(name: str) -> ToolInfo:
    """Look up one tool or raise an actionable error."""
    info = TOOLS.get(name)
    if info is None:
        available = ", ".join(TOOLS)
        raise HarnessError(f"unknown sandbox tool {name!r}. Available: {available}")
    return info


def _format_values(target_url: str, target_host: str, target_port: int | str) -> dict[str, str]:
    return {
        "target_url": str(target_url).rstrip("/"),
        "target_host": str(target_host),
        "target_port": str(int(target_port)),
    }


def format_command(
    name: str,
    *,
    target_url: str,
    target_host: str,
    target_port: int | str,
) -> str:
    """Fill the range placeholders in a tool example command."""
    info = get_tool(name)
    return info.example_command.format(**_format_values(target_url, target_host, target_port))


def format_extra_commands(
    name: str,
    *,
    target_url: str,
    target_host: str,
    target_port: int | str,
) -> list[str]:
    """Fill placeholders in the extra examples for a tool."""
    info = get_tool(name)
    values = _format_values(target_url, target_host, target_port)
    return [command.format(**values) for command in info.extra_commands]


def summarize_output(tool: str, output: str, limit: int = MAX_SUMMARY_CHARS) -> str:
    """Keep the useful lines of a tool result and mark it as a lead.

    The result length is bounded by ``limit`` characters and always starts with
    the lead label. An empty or unrecognised result still says what happened.
    """
    get_tool(tool)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 40:
        raise HarnessError("summary limit must be an integer of at least 40 characters")
    prefix = f"{LEAD_LABEL}: "
    raw_text = output if isinstance(output, str) else str(output)
    text = _ANSI.sub("", raw_text)
    if tool == "osv-scanner" and _OSV_DB_ERROR.search(text):
        errors: list[str] = []
        for raw_line in text.splitlines():
            line = " ".join(raw_line.strip().split())
            if not line or not _OSV_DB_ERROR.search(line):
                continue
            if len(line) > MAX_LINE_CHARS:
                line = line[: MAX_LINE_CHARS - 3].rstrip() + "..."
            errors.append(line)
            if len(errors) >= 3:
                break
        detail = " | ".join(errors) if errors else "vulnerability database error"
        body = f"{detail} (results incomplete; do not treat as clean)"
        budget = limit - len(prefix)
        if len(body) > budget:
            body = body[: max(0, budget - 3)].rstrip() + "..."
        return prefix + body
    pattern = _FILTERS[tool]
    picked: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = " ".join(raw_line.strip().split())
        if tool == "osv-scanner" and _OSV_ALIAS_ROW.match(line):
            continue
        if not line or line in seen or not pattern.search(line):
            continue
        seen.add(line)
        if len(line) > MAX_LINE_CHARS:
            line = line[: MAX_LINE_CHARS - 3].rstrip() + "..."
        picked.append(line)
        if len(picked) >= MAX_SUMMARY_LINES:
            break
    body = " | ".join(picked) if picked else "no matching output; check the command and exit status"
    if tool == "gitleaks" and _GITLEAKS_SKIP.search(text):
        body = "results incomplete; some files could not be read | " + body
    budget = limit - len(prefix)
    if len(body) > budget:
        body = body[: max(0, budget - 3)].rstrip() + "..." if budget > 3 else ""
    return prefix + body


# ---- scanner leads ---------------------------------------------------------

SCANNER_TOOLS = ("gitleaks", "osv-scanner", "opengrep")
_GITLEAKS_FIELD = re.compile(
    r"^\s*(RuleID|File|Line|Finding|Secret|Entropy|Fingerprint|Commit):\s*(.*)$"
)
_GITLEAKS_CLEAN = re.compile(r"no leaks found|leaks found:\s*0\b|no leaks", re.IGNORECASE)
_OSV_URL = re.compile(r"https?://osv\.dev/(?:vulnerability/)?([A-Za-z0-9._-]+)")
_OSV_ECOSYSTEMS = {
    "npm",
    "pypi",
    "maven",
    "go",
    "crates.io",
    "rubygems",
    "nuget",
    "packagist",
    "pub",
    "hex",
    "swifturl",
    "github actions",
    "deb",
    "alpine",
}
# osv-scanner prints one "Scanned <path> file and found N packages" line per
# lockfile it reads. We use these to say which lockfiles were actually scanned,
# so a clean result never claims coverage of an ecosystem we did not check.
_OSV_SCANNED = re.compile(r"Scanned\s+(\S+)\s+file", re.IGNORECASE)
# A missing per-ecosystem offline database. osv-scanner errors rather than
# scanning silently, so these lines are a coverage gap, not a clean result.
_OSV_DB_GAP = re.compile(r"no (?:offline|local)[^\n]*database", re.IGNORECASE)
_LOCKFILE_ECOSYSTEM: dict[str, str] = {
    "requirements.txt": "PyPI",
    "poetry.lock": "PyPI",
    "pipfile.lock": "PyPI",
    "pdm.lock": "PyPI",
    "pyproject.toml": "PyPI",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "package.json": "npm",
    "go.mod": "Go",
    "go.sum": "Go",
    "pom.xml": "Maven",
    "gradle.lockfile": "Maven",
    "gemfile.lock": "RubyGems",
    "cargo.lock": "crates.io",
    "composer.lock": "Packagist",
    "packages.lock.json": "NuGet",
    "pubspec.lock": "Pub",
    "mix.lock": "Hex",
}
# Ecosystem tokens we can name inside a missing-database error line.
_OSV_ECO_DISPLAY: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "maven": "Maven",
    "rubygems": "RubyGems",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "packagist": "Packagist",
    "composer": "Packagist",
    "nuget": "NuGet",
    "pub": "Pub",
    "hex": "Hex",
}
_OSV_REACH = (
    "reachability is not proven; osv-scanner flags a vulnerable dependency version, "
    "not whether the vulnerable code path is reached"
)
_OPENGREP_RULE = re.compile(r"\b(kaiken-[a-z0-9-]+)\b")
_OPENGREP_LOC = re.compile(
    r"(?:^|[\s>])((?:/workspace/)?[A-Za-z0-9_./\\-]+\.(?:py|js|jsx|ts|tsx|go|java|rb|php)):(\d+)"
)
_OPENGREP_FILE = re.compile(
    r"^\s*((?:/workspace/)?[A-Za-z0-9_./\\-]+\.(?:py|js|jsx|ts|tsx|go|java|rb|php))\s*$"
)
_OPENGREP_CLEAN = re.compile(r"\b0 findings\b|no findings", re.IGNORECASE)


def _scanner_lead(tool: str, **fields: object) -> dict[str, object]:
    lead: dict[str, object] = {
        "tool": tool,
        "label": LEAD_LABEL,
        "file": "",
        "line": None,
    }
    for key, value in fields.items():
        if value not in (None, ""):
            lead[key] = value
    return lead


def _gitleaks_leads(text: str) -> list[dict[str, object]]:
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw_line in text.splitlines():
        match = _GITLEAKS_FIELD.match(_ANSI.sub("", raw_line))
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        if key in ("Finding", "RuleID") and current.get("RuleID"):
            blocks.append(current)
            current = {}
        if key in ("Finding", "Secret"):
            # Never keep the secret value or the raw finding line in a lead.
            current.setdefault("_seen", "1")
            continue
        current[key] = value
    if current.get("RuleID") or current.get("File"):
        blocks.append(current)
    leads: list[dict[str, object]] = []
    seen: set[tuple[str, str, int | None, str]] = set()
    for block in blocks:
        rule = block.get("RuleID", "") or "gitleaks"
        file = _relative_container_path(block.get("File", ""))
        line_no: int | None = None
        if block.get("Line", "").isdigit():
            line_no = int(block["Line"])
        if not file and line_no is None:
            continue
        # Commit is present only for git-history scans. Keep a short hash so an
        # agent can find the leak in history, never the secret value itself.
        commit = block.get("Commit", "").strip()
        short_commit = commit[:10] if commit.isalnum() else ""
        key = (rule, file, line_no, short_commit)
        if key in seen:
            continue
        seen.add(key)
        detail = f"secret candidate rule {rule}"
        if file:
            detail += f" at {file}:{line_no if line_no is not None else '?'}"
        if short_commit:
            detail += f" in git history commit {short_commit}"
        detail += "; value hidden"
        leads.append(
            _scanner_lead(
                "gitleaks",
                kind="secret",
                rule=rule,
                file=file,
                line=line_no,
                commit=short_commit,
                detail=detail,
            )
        )
    return leads


def _relative_container_path(raw: str) -> str:
    text = raw.strip()
    if text.startswith("/workspace/"):
        return text[len("/workspace/") :]
    return text


def _osv_table_leads(text: str) -> list[dict[str, object]]:
    leads: list[dict[str, object]] = []
    for raw_line in text.splitlines():
        line = _ANSI.sub("", raw_line).strip()
        if "osv.dev/" not in line or "|" not in line:
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        cells = [cell for cell in cells if cell]
        vuln_id = ""
        rest: list[str] = []
        for cell in cells:
            match = _OSV_URL.search(cell)
            if match and not vuln_id:
                vuln_id = match.group(1)
            elif vuln_id:
                rest.append(cell)
        if not vuln_id:
            continue
        ecosystem = ""
        package = ""
        for index, cell in enumerate(rest):
            if cell.lower() in _OSV_ECOSYSTEMS:
                ecosystem = cell
                if index + 1 < len(rest):
                    package = rest[index + 1]
                break
        if not package:
            for cell in rest:
                if not cell.replace(".", "", 1).isdigit() and not _OSV_URL.search(cell):
                    package = cell
                    break
        summary = max(
            (cell for cell in rest if len(cell) > 12 and not _OSV_URL.search(cell)),
            key=len,
            default="",
        )
        file_path = next(
            (cell for cell in rest if cell.endswith((".json", ".lock", ".txt", ".mod", ".sum"))),
            "",
        )
        detail = f"known advisory {vuln_id}"
        if package:
            detail += f" in {package}"
        if ecosystem:
            detail += f" ({ecosystem})"
        if summary and summary != package:
            detail += f": {summary}"
        detail += "; reachability not proven"
        leads.append(
            _scanner_lead(
                "osv-scanner",
                kind="dependency",
                rule=vuln_id,
                package=package,
                ecosystem=ecosystem,
                file=_relative_container_path(file_path),
                detail=detail[:300],
            )
        )
    return leads


def _osv_labeled_leads(text: str) -> list[dict[str, object]]:
    scanned_file = ""
    match = re.search(r"Scanned\s+(\S+)", text)
    if match:
        scanned_file = _relative_container_path(match.group(1))
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = _ANSI.sub("", raw_line).strip()
        match = re.match(r"^(Package|Vulnerability|Summary|Fixed versions|Source):\s*(.*)$", line)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        if key == "Package" and current:
            blocks.append(current)
            current = {}
        current[key] = value
    if current:
        blocks.append(current)
    leads: list[dict[str, object]] = []
    for block in blocks:
        vuln_id = block.get("Vulnerability", "").split()[0] if block.get("Vulnerability") else ""
        if not vuln_id:
            continue
        package = block.get("Package", "")
        if "@" in package:
            package = package.rsplit("@", 1)[0]
        file_path = _relative_container_path(block.get("Source", "") or scanned_file)
        detail = f"known advisory {vuln_id}"
        if package:
            detail += f" in {package}"
        if block.get("Summary"):
            detail += f": {block['Summary']}"
        detail += "; reachability not proven"
        leads.append(
            _scanner_lead(
                "osv-scanner",
                kind="dependency",
                rule=vuln_id,
                package=package,
                file=file_path,
                detail=detail[:300],
            )
        )
    return leads


def _opengrep_leads(text: str) -> list[dict[str, object]]:
    leads: list[dict[str, object]] = []
    seen: set[tuple[str, str, int | None]] = set()
    current_rule = ""
    pending_file = ""
    pending_loc: tuple[str, int] | None = None

    def add(rule: str, file: str, line_no: int | None) -> None:
        if not rule or (not file and line_no is None):
            return
        key = (rule, file, line_no)
        if key in seen:
            return
        seen.add(key)
        detail = f"risky pattern {rule}"
        if file:
            detail += f" at {file}:{line_no if line_no is not None else '?'}"
        detail += "; verify data flow and runtime effect"
        leads.append(
            _scanner_lead(
                "opengrep",
                kind="pattern",
                rule=rule,
                file=file,
                line=line_no,
                detail=detail,
            )
        )

    for raw_line in text.splitlines():
        line = _ANSI.sub("", raw_line)
        loc_match = _OPENGREP_LOC.search(line)
        rule_match = _OPENGREP_RULE.search(line)
        if loc_match:
            loc_path = _relative_container_path(loc_match.group(1))
            line_no = int(loc_match.group(2))
            if rule_match:
                rule = rule_match.group(1)
                current_rule = rule
                add(rule, loc_path, line_no)
                pending_loc = None
            else:
                pending_loc = (loc_path, line_no)
                if current_rule:
                    add(current_rule, loc_path, line_no)
                    pending_loc = None
            continue
        if rule_match:
            rule = rule_match.group(1)
            current_rule = rule
            if pending_loc is not None:
                add(rule, pending_loc[0], pending_loc[1])
                pending_loc = None
            elif pending_file:
                add(rule, pending_file, None)
                pending_file = ""
            continue
        file_match = _OPENGREP_FILE.match(line)
        if file_match:
            pending_file = _relative_container_path(file_match.group(1))
    return leads


def _osv_scanned_lockfiles(text: str) -> list[str]:
    """List the lockfiles osv-scanner actually read, each with its ecosystem.

    Used so a clean or partial result names the lockfiles that were scanned and
    never implies coverage of an ecosystem whose database was not present.
    """
    out: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        match = _OSV_SCANNED.search(_ANSI.sub("", raw_line))
        if not match:
            continue
        path = _relative_container_path(match.group(1))
        base = path.replace("\\", "/").rsplit("/", 1)[-1]
        key = base.lower()
        if key in seen:
            continue
        seen.add(key)
        ecosystem = _LOCKFILE_ECOSYSTEM.get(key, "")
        out.append(f"{base} ({ecosystem})" if ecosystem else base)
        if len(out) >= 8:
            break
    return out


def _osv_db_gap_note(text: str) -> str:
    """Name ecosystems whose offline database was missing, honestly or vaguely."""
    named: set[str] = set()
    found = False
    for raw_line in text.splitlines():
        line = _ANSI.sub("", raw_line)
        if not _OSV_DB_GAP.search(line):
            continue
        found = True
        low = line.lower()
        for token, display in _OSV_ECO_DISPLAY.items():
            if re.search(r"\b" + re.escape(token) + r"\b", low):
                named.add(display)
    if not found:
        return ""
    if named:
        return (
            "No offline database for "
            + ", ".join(sorted(named))
            + "; those lockfiles were not checked, so this is not a clean result for them."
        )
    return (
        "Some lockfiles had no offline database and were not checked, "
        "so this is not a clean result for them."
    )


def parse_scanner_output(tool: str, output: str) -> dict[str, object]:
    """Turn scanner output into unproven leads with honest clean/offline summaries."""
    if tool not in SCANNER_TOOLS:
        raise HarnessError("scanner leads are supported for " + ", ".join(SCANNER_TOOLS))
    text = _ANSI.sub("", output if isinstance(output, str) else str(output))
    if tool == "gitleaks":
        leads = _gitleaks_leads(text)
        if leads:
            summary = (
                f"{LEAD_LABEL}: {len(leads)} gitleaks secret lead(s) recorded; values hidden. "
                "Leads only, never findings."
            )
            if _GITLEAKS_SKIP.search(text):
                summary += " Results may be incomplete; some files could not be read."
            return {"leads": leads, "status": "leads", "summary": summary}
        if _GITLEAKS_SKIP.search(text):
            return {
                "leads": [],
                "status": "incomplete",
                "summary": (
                    f"{LEAD_LABEL}: gitleaks results are incomplete; some files could not be "
                    "read. This is not a clean result."
                ),
            }
        if _GITLEAKS_CLEAN.search(text):
            return {
                "leads": [],
                "status": "clean",
                "summary": (
                    f"{LEAD_LABEL}: gitleaks reported no leaks in this scan. "
                    "Clean is not proof that the project is safe."
                ),
            }
        return {
            "leads": [],
            "status": "unknown",
            "summary": (
                f"{LEAD_LABEL}: no gitleaks findings were parsed; check the command and exit "
                "status. This is not a clean result."
            ),
        }
    if tool == "osv-scanner":
        leads = _osv_table_leads(text) + _osv_labeled_leads(text)
        deduped: list[dict[str, object]] = []
        seen: set[tuple[object, object, object]] = set()
        for lead in leads:
            key = (lead.get("rule"), lead.get("package"), lead.get("file"))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(lead)
        scanned = _osv_scanned_lockfiles(text)
        covered = f" Scanned lockfiles: {', '.join(scanned)}." if scanned else ""
        gap = _osv_db_gap_note(text)
        if _OSV_DB_ERROR.search(text) or gap:
            summary = (
                f"{LEAD_LABEL}: osv-scanner could not use part of its offline vulnerability "
                "database (offline or database error); results are incomplete and not clean."
            )
            if gap:
                summary += " " + gap
            summary += covered
            return {"leads": deduped, "status": "offline", "summary": summary}
        if deduped:
            return {
                "leads": deduped,
                "status": "leads",
                "summary": (
                    f"{LEAD_LABEL}: {len(deduped)} osv-scanner advisory lead(s) recorded; "
                    f"{_OSV_REACH}.{covered} Leads only, never findings."
                ),
            }
        if re.search(r"No issues found|Total 0 packages affected|0 known vulnerabilities", text):
            return {
                "leads": [],
                "status": "clean",
                "summary": (
                    f"{LEAD_LABEL}: osv-scanner reported no known vulnerabilities for the "
                    f"ecosystems whose offline database was present.{covered} Clean for those "
                    "ecosystems only, not proof, and not a check of ecosystems without an "
                    "offline database."
                ),
            }
        return {
            "leads": [],
            "status": "unknown",
            "summary": (
                f"{LEAD_LABEL}: no osv-scanner advisories were parsed; check the command and "
                "exit status. This is not a clean result."
            ),
        }
    leads = _opengrep_leads(text)
    if leads:
        return {
            "leads": leads,
            "status": "leads",
            "summary": (
                f"{LEAD_LABEL}: {len(leads)} opengrep pattern lead(s) recorded; pattern hits "
                "are where to look, never findings."
            ),
        }
    if _OPENGREP_CLEAN.search(text):
        return {
            "leads": [],
            "status": "clean",
            "summary": (
                f"{LEAD_LABEL}: opengrep reported 0 findings for the rules it ran. "
                "Clean for this scan only, not proof."
            ),
        }
    return {
        "leads": [],
        "status": "unknown",
        "summary": (
            f"{LEAD_LABEL}: no opengrep findings were parsed; check the command and exit "
            "status. This is not a clean result."
        ),
    }
