"""Deeper dependency and secret checks: gitleaks git history (E41), honest
osv-scanner ecosystem coverage (E39) and the reachability caveat (D12).

These are canned-string parser tests. They need no network or Docker: each
feeds a fixed scanner output to the toolbox parsers and checks the leads and
summaries. Secret values must never appear in a lead, and clean results must
never claim coverage of an ecosystem whose offline database was absent.
"""

from __future__ import annotations

import json
from typing import Any

from kaiken import toolbox


def _parse(tool: str, output: str) -> dict[str, Any]:
    """Call the parser and widen the value type so indexing stays readable."""
    result: dict[str, Any] = toolbox.parse_scanner_output(tool, output)
    return result


# ---- gitleaks git-history secret scan (E41) --------------------------------

# One finding block as `gitleaks git --verbose` prints it: it adds Commit,
# Author and Date fields that the file (`dir`) scan does not. The secret value
# is a fake placeholder and must stay out of every lead.
GITLEAKS_GIT_OUTPUT = (
    "Finding:     api_key = 'FAKE-HISTORY-SECRET-not-real'\n"
    "Secret:      FAKE-HISTORY-SECRET-not-real\n"
    "RuleID:      generic-api-key\n"
    "Entropy:     3.5\n"
    "File:        app/old_config.py\n"
    "Line:        7\n"
    "Commit:      a1b2c3d4e5f6a7b8\n"
    "Author:      Dev One\n"
    "Date:        2024-02-01T10:00:00Z\n"
    "Email:       dev@example.com\n"
    "Fingerprint: a1b2c3d4e5f6a7b8:app/old_config.py:generic-api-key:7\n"
    "9:41PM WRN leaks found: 1\n"
)

# The same rule, file and line seen in two different commits in history: the
# commit keeps them as two distinct leads instead of collapsing to one.
GITLEAKS_GIT_TWO_COMMITS = (
    "Finding:     api_key = 'FAKE-ONE'\n"
    "Secret:      FAKE-ONE\n"
    "RuleID:      generic-api-key\n"
    "File:        app/config.py\n"
    "Line:        5\n"
    "Commit:      1111111111111111\n"
    "Finding:     api_key = 'FAKE-TWO'\n"
    "Secret:      FAKE-TWO\n"
    "RuleID:      generic-api-key\n"
    "File:        app/config.py\n"
    "Line:        5\n"
    "Commit:      2222222222222222\n"
    "leaks found: 2\n"
)

# A current-files (`dir`) scan has no Commit field; behaviour is unchanged.
GITLEAKS_DIR_OUTPUT = (
    "Finding:     token = 'FAKE-DEBUG-SECRET-do-not-use'\n"
    "Secret:      FAKE-DEBUG-SECRET-do-not-use\n"
    "RuleID:      generic-api-key\n"
    "File:        app/config.py\n"
    "Line:        12\n"
    "leaks found: 1\n"
)


def test_gitleaks_git_history_lead_carries_commit_and_hides_value():
    result = _parse("gitleaks", GITLEAKS_GIT_OUTPUT)
    assert result["status"] == "leads"
    assert len(result["leads"]) == 1
    lead = result["leads"][0]
    assert lead["tool"] == "gitleaks"
    assert lead["rule"] == "generic-api-key"
    assert lead["file"] == "app/old_config.py"
    assert lead["line"] == 7
    assert lead["label"] == "Lead, not proof"
    # Short commit hash is surfaced so the leak can be found in history.
    assert lead["commit"] == "a1b2c3d4e5"
    assert "git history commit a1b2c3d4e5" in lead["detail"]
    # The secret value never appears anywhere in the result.
    assert "FAKE-HISTORY-SECRET-not-real" not in json.dumps(result)


def test_gitleaks_history_keeps_same_location_from_distinct_commits():
    result = _parse("gitleaks", GITLEAKS_GIT_TWO_COMMITS)
    assert result["status"] == "leads"
    assert len(result["leads"]) == 2
    commits = {lead["commit"] for lead in result["leads"]}
    assert commits == {"1111111111", "2222222222"}
    assert "FAKE-ONE" not in json.dumps(result)
    assert "FAKE-TWO" not in json.dumps(result)


def test_gitleaks_dir_scan_has_no_commit_and_still_reports_leads():
    result = _parse("gitleaks", GITLEAKS_DIR_OUTPUT)
    assert result["status"] == "leads"
    lead = result["leads"][0]
    assert "commit" not in lead
    assert "git history commit" not in lead["detail"]
    assert "FAKE-DEBUG-SECRET-do-not-use" not in json.dumps(result)


def test_registry_exposes_a_git_history_scan_command():
    info = toolbox.get_tool("gitleaks")
    assert info.extra_commands
    extra = toolbox.format_extra_commands(
        "gitleaks", target_url="http://127.0.0.1:9", target_host="127.0.0.1", target_port=9
    )
    assert len(extra) == 1
    history = extra[0]
    assert history.startswith("gitleaks git /workspace")
    # History scanning keeps the same redaction and masking as the file scan.
    assert "--redact" in history
    assert "--verbose" in history
    # No em dash anywhere in the user-facing registry strings.
    assert "\u2014" not in info.purpose
    assert "\u2014" not in history


# ---- osv-scanner honest ecosystem coverage (E39) and reachability (D12) -----

OSV_TABLE = (
    "Total 1 package affected by 1 known vulnerability from 1 ecosystem.\n"
    "+--------------------------------------+------+---------+---------+---------+\n"
    "| https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc | 7.5 | npm | lodash "
    "| 4.17.15 | Prototype Pollution in lodash | 4.17.21 |\n"
)

# A clean scan that read two lockfiles from two ecosystems, both with an
# offline database present.
OSV_CLEAN_MULTI = (
    "Scanning dir /workspace\n"
    "Scanned /workspace/requirements.txt file and found 12 packages\n"
    "Scanned /workspace/go.mod file and found 30 packages\n"
    "No issues found\n"
    "Total 0 packages affected by 0 known vulnerabilities from 2 ecosystems.\n"
)

# A scan where the npm offline database is missing: the npm lockfile was read
# but never checked, so this must not be reported as clean.
OSV_DB_GAP = (
    "Scanning dir /workspace\n"
    "Scanned /workspace/requirements.txt file and found 12 packages\n"
    "Scanned /workspace/package-lock.json file and found 50 packages\n"
    "no offline database for npm found; run with --download-offline-databases\n"
    "Total 0 packages affected by 0 known vulnerabilities from 1 ecosystem.\n"
)

# The database could not be loaded at all (no network, nothing cached).
OSV_NETWORK_OFFLINE = (
    "Error running vulnmatch/osvdev enricher: dial tcp: lookup api.osv.dev: "
    "network is unreachable\n"
    "Total 0 packages affected by 0 known vulnerabilities.\n"
)


def test_osv_dependency_lead_notes_reachability_is_not_proven():
    result = _parse("osv-scanner", OSV_TABLE)
    assert result["status"] == "leads"
    lead = result["leads"][0]
    assert lead["rule"] == "GHSA-aaaa-bbbb-cccc"
    assert lead["package"] == "lodash"
    assert "reachability not proven" in lead["detail"]
    assert "reachability is not proven" in result["summary"]


def test_osv_clean_names_scanned_lockfiles_without_overclaiming():
    result = _parse("osv-scanner", OSV_CLEAN_MULTI)
    assert result["status"] == "clean"
    assert result["leads"] == []
    summary = result["summary"]
    assert "requirements.txt (PyPI)" in summary
    assert "go.mod (Go)" in summary
    assert "not proof" in summary.lower()
    # Honest: it does not claim coverage of ecosystems without a database.
    assert "without an offline database" in summary.lower()


def test_osv_missing_ecosystem_database_is_not_clean():
    result = _parse("osv-scanner", OSV_DB_GAP)
    assert result["status"] == "offline"
    summary = result["summary"]
    assert "not clean" in summary.lower()
    # The ecosystem we could not check is named by its display name.
    assert "No offline database for npm" in summary
    # The lockfiles that were read are still listed honestly.
    assert "package-lock.json (npm)" in summary


def test_osv_total_database_failure_stays_offline_and_not_clean():
    result = _parse("osv-scanner", OSV_NETWORK_OFFLINE)
    assert result["status"] == "offline"
    assert result["leads"] == []
    lowered = result["summary"].lower()
    assert "not clean" in lowered or "incomplete" in lowered
