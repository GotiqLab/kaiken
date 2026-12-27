"""Executive summary, suggested-fix diff and PDF export tests.

Covers three report features that must agree with Kaiken's honest tone: an
executive summary at the top of the Markdown and HTML reports, an optional
model-supplied fix diff rendered under a finding (fenced in Markdown, escaped in
HTML), and a binary PDF export that reuses the same summary data and keeps secret
masking. Nothing here is executed; a fix diff is only displayed.
"""

from __future__ import annotations

import builtins
from typing import Any

import pytest

from kaiken.errors import HarnessError
from kaiken.pdfreport import render_pdf
from kaiken.report import (
    export_bytes,
    render_html,
    render_report,
    summary_data,
)

SECRET = "AKIAABCDEFGHIJKLMNOP"
SECRET_MASK = "redacted:aws_access_key"
FIX_DIFF = (
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1,3 +1,3 @@\n"
    "-render(user_input)  # <script>alert(1)</script>\n"
    "+render(escape(user_input))\n"
)


def _hyp(**overrides: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": "H-1",
        "title": "Reflected cross-site scripting",
        "bug_class": "cross-site scripting",
        "target": "GET /search?q=",
        "why": "The query is echoed.",
        "impact": "Script runs in another user's session.",
        "test_plan": "Send a script tag in q.",
        "risk": "read_only",
        "status": "proven",
        "proof": "The response echoed the script tag unescaped.",
        "evidence_ids": ["E-1"],
        "severity": "high",
        "severity_reason": "Needs a victim to open the crafted link.",
        "steps": ["Open /search?q=<script>alert(1)</script>."],
        "fix": "Escape q on output.",
        "verification": "Repeat and expect an escaped value.",
    }
    item.update(overrides)
    return item


def _case(**overrides: Any) -> dict[str, Any]:
    case: dict[str, Any] = {
        "id": "case-20261227-1",
        "title": "Shop review",
        "status": "open",
        "stage": "report",
        "track": "bounty",
        "created_at": "2026-12-25T10:00:00+00:00",
        "updated_at": "2026-12-26T11:00:00+00:00",
        "target": {
            "name": "Shop app",
            "kind": "web",
            "url": "https://shop.example.test",
            "revision": "abc123",
        },
        "scope": {
            "authorization": "Authorised by Owner for a paid test",
            "allow": ["https://shop.example.test"],
            "deny": [],
            "budget": {"max_requests": 20},
            "rules": ["read only"],
        },
        "map": {
            "summary": "Shop web app.",
            "assets": ["web"],
            "entrypoints": ["GET /search"],
            "trust_boundaries": ["internet -> app"],
        },
        "hypotheses": [
            _hyp(),
            _hyp(
                id="H-2",
                title="Verbose error page",
                bug_class="information disclosure",
                target="GET /api/error",
                severity="medium",
                evidence_ids=["E-1"],
                proof="The stack trace appeared.",
            ),
            _hyp(
                id="H-3",
                title="Possible open redirect",
                bug_class="open redirect",
                target="GET /go",
                status="open",
                evidence_ids=[],
                proof="",
            ),
        ],
        "evidence": [
            {
                "id": "E-1",
                "kind": "request",
                "summary": "Response reflected the script tag.",
                "reference": "GET /search?q=test",
                "redacted": True,
                "recorded": False,
            }
        ],
        "report": {
            "title": "Reflected cross-site scripting on search",
            "severity": "high",
            "summary": "The search query is reflected without escaping.",
            "steps": ["Open /search?q=<script>alert(1)</script>."],
            "impact": "Script runs in a victim's session.",
            "fix": "Escape q on output.",
            "verification": "Repeat and expect an escaped value.",
            "hypothesis_id": "H-1",
            "evidence_ids": ["E-1"],
            "private": True,
        },
    }
    case.update(overrides)
    return case


# ---- Feature A: executive summary ------------------------------------------


def test_summary_data_counts_proven_by_severity_and_leads():
    data = summary_data(_case())
    assert data["severity_counts"] == {
        "critical": 0,
        "high": 1,
        "medium": 1,
        "low": 0,
        "info": 0,
    }
    assert data["proven"] == 2
    assert data["leads"] == 1
    assert data["target"] == "https://shop.example.test"
    assert data["run_date"] == "2026-12-25T10:00:00+00:00"
    # Worst finding drives the takeaway; nothing is overstated.
    assert "H-1" in data["takeaway"] and "high" in data["takeaway"]


def test_executive_summary_in_markdown_with_counts():
    md = render_report(_case())
    section = md.split("## Executive summary", 1)
    assert len(section) == 2, "executive summary heading missing"
    block = section[1].split("## Summary", 1)[0]
    assert "- **Target:** https://shop.example.test" in block
    assert "- **Run date:** 2026-12-25T10:00:00+00:00" in block
    assert "critical 0, high 1, medium 1, low 0, info 0" in block
    assert "2 proven, 1 unproven lead(s)" in block
    assert "**Most important:**" in block
    assert "**Posture:**" in block
    # The summary sits above the detailed Summary section.
    assert md.index("## Executive summary") < md.index("## Summary")
    # It never borrows the workflow-status label the header deliberately drops.
    assert "- **Status:**" not in md.split("## Summary", 1)[0]


def test_executive_summary_in_html_with_counts():
    html = render_html(_case())
    assert '<section id="executive-summary">' in html
    assert "<h2>Executive summary</h2>" in html
    assert "critical 0, high 1, medium 1, low 0, info 0" in html
    assert "2 proven, 1 unproven lead(s)" in html
    assert html.index("Executive summary") < html.index("<h2>Summary</h2>")


# ---- Feature B: suggested fix as a code diff --------------------------------


def test_fix_diff_renders_as_fenced_diff_block_in_markdown():
    case = _case()
    case["hypotheses"][0]["fix_diff"] = FIX_DIFF
    md = render_report(case)
    assert "```diff" in md
    assert "Suggested fix (unverified" in md
    assert "+render(escape(user_input))" in md
    assert "--- a/app.py" in md


def test_fix_diff_is_html_escaped_in_html():
    case = _case()
    case["hypotheses"][0]["fix_diff"] = FIX_DIFF
    html = render_html(case)
    assert '<pre class="fix-diff">' in html
    assert "Suggested fix (unverified)" in html
    # The untrusted diff is escaped, never injected as live markup.
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_fix_diff_accepts_remediation_dict_shape():
    case = _case()
    case["hypotheses"][0]["remediation"] = {"diff": FIX_DIFF}
    md = render_report(case)
    assert "```diff" in md
    assert "+render(escape(user_input))" in md


def test_absent_fix_diff_renders_no_diff_block():
    md = render_report(_case())
    assert "```diff" not in md
    assert "Suggested fix" not in md


# ---- Feature C: PDF export --------------------------------------------------


def test_render_pdf_returns_pdf_bytes():
    pytest.importorskip("reportlab")
    pdf = render_pdf(_case())
    assert isinstance(pdf, bytes)
    assert pdf[:4] == b"%PDF"
    # export_bytes routes pdf to the same renderer.
    assert export_bytes(_case(), "pdf")[:4] == b"%PDF"


def test_render_pdf_includes_fix_diff_without_error():
    pytest.importorskip("reportlab")
    case = _case()
    case["hypotheses"][0]["fix_diff"] = FIX_DIFF
    pdf = render_pdf(case)
    assert pdf[:4] == b"%PDF"


def test_export_bytes_rejects_non_pdf_formats():
    with pytest.raises(HarnessError, match="binary"):
        export_bytes(_case(), "md")
    with pytest.raises(HarnessError, match="binary"):
        export_bytes(_case(), "html")


def test_render_pdf_raises_clear_error_when_reportlab_missing(monkeypatch):
    real_import = builtins.__import__

    def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "reportlab" or name.startswith("reportlab."):
            raise ImportError("no reportlab")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(HarnessError, match=r"reportlab.*pdf"):
        render_pdf(_case())


def test_secret_is_masked_in_summary_and_pdf():
    case = _case()
    # A secret in the worst finding flows into the takeaway and the finding block.
    case["hypotheses"][0]["title"] = f"XSS leaking {SECRET}"
    case["report"]["summary"] = f"Leaked key {SECRET} in the page."
    md = render_report(case)
    html = render_html(case)
    for text in (md, html):
        assert SECRET not in text
        assert SECRET_MASK in text
    data = summary_data(case)
    # summary_data holds raw values; renderers mask at their boundary.
    assert SECRET in data["takeaway"]

    pytest.importorskip("reportlab")
    pdf = render_pdf(case)
    assert pdf[:4] == b"%PDF"
    assert SECRET.encode() not in pdf
