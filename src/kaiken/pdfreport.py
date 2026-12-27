"""Render a case as a PDF report. Binary output, so it lives outside export_content.

The PDF reuses the same findings and executive-summary data as the Markdown and
HTML reports, through summary_data in report.py, so the three never drift. Every
string is masked for secrets with the same pass the other reports use before it
reaches the page. Nothing here runs or applies a suggested fix: a fix diff is
shown as monospaced text for a human to review.
"""

from __future__ import annotations

import html
import io
from typing import Any

from kaiken import __version__
from kaiken.errors import HarnessError
from kaiken.gates import SEVERITIES
from kaiken.report import (
    _clean_text,
    _mask,
    _severity_breakdown_text,
    findings,
    summary_data,
)

_INSTALL_HINT = (
    "PDF export needs reportlab, which is not installed. Install the pdf extra: "
    "pip install 'kaiken[pdf]' (or uv sync --extra pdf)."
)


def _inline(value: Any) -> str:
    """Masked, XML-escaped text for a Paragraph. Newlines become line breaks."""
    cleaned = _mask(_clean_text("" if value is None else str(value)))
    return html.escape(cleaned, quote=False).replace("\n", "<br/>")


def _mono(value: Any) -> str:
    """Masked, XML-escaped text for a Preformatted block. Newlines kept."""
    cleaned = _mask(_clean_text("" if value is None else str(value)))
    return html.escape(cleaned, quote=False)


def render_pdf(case: dict[str, Any]) -> bytes:
    """Render the case as PDF bytes. Raises HarnessError if reportlab is absent."""
    try:
        from reportlab.lib import colors  # type: ignore[import-untyped]
        from reportlab.lib.pagesizes import A4  # type: ignore[import-untyped]
        from reportlab.lib.styles import (  # type: ignore[import-untyped]
            ParagraphStyle,
            getSampleStyleSheet,
        )
        from reportlab.lib.units import mm  # type: ignore[import-untyped]
        from reportlab.platypus import (  # type: ignore[import-untyped]
            Paragraph,
            Preformatted,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )
    except ImportError as exc:
        raise HarnessError(_INSTALL_HINT) from exc

    data = summary_data(case)
    items = findings(case)
    styles = getSampleStyleSheet()
    diff_style = ParagraphStyle(
        "KaikenDiff", parent=styles["Code"], fontSize=7.5, leading=9, spaceBefore=2, spaceAfter=6
    )

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=_mask(_clean_text(data["title"])),
        author="Kaiken",
    )

    flow: list[Any] = []

    # Title block.
    flow.append(Paragraph(_inline(data["title"]), styles["Title"]))
    flow.append(
        Paragraph(f"Kaiken security report, version {_inline(__version__)}", styles["Normal"])
    )
    flow.append(Spacer(1, 4 * mm))
    for label, value in (
        ("Target", data["target"]),
        ("Run date", data["run_date"]),
        ("State", data["state"]),
    ):
        flow.append(Paragraph(f"<b>{_inline(label)}:</b> {_inline(value)}", styles["Normal"]))
    flow.append(Spacer(1, 6 * mm))

    # Executive summary.
    flow.append(Paragraph("Executive summary", styles["Heading2"]))
    scope_text = ", ".join(data["scope"]) or "not recorded"
    summary_rows = [
        ("In scope", scope_text),
        ("Proven findings by severity", _severity_breakdown_text(data["severity_counts"])),
        ("Proven vs leads", f"{data['proven']} proven, {data['leads']} unproven lead(s)"),
        ("Most important", data["takeaway"]),
        ("Posture", data["posture"]),
    ]
    for label, value in summary_rows:
        flow.append(Paragraph(f"<b>{_inline(label)}:</b> {_inline(value)}", styles["Normal"]))
    flow.append(Spacer(1, 6 * mm))

    # Severity table.
    counts = data["severity_counts"]
    table_data = [
        ["Severity", *[sev.capitalize() for sev in SEVERITIES]],
        ["Proven", *[str(counts.get(sev, 0)) for sev in SEVERITIES]],
    ]
    table = Table(table_data, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("BACKGROUND", (0, 0), (-1, 0), colors.whitesmoke),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (0, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("ALIGN", (1, 0), (-1, -1), "CENTER"),
            ]
        )
    )
    flow.append(table)
    flow.append(Spacer(1, 6 * mm))

    # One block per proven finding.
    flow.append(Paragraph("Findings", styles["Heading2"]))
    if not items:
        flow.append(Paragraph("No proven finding recorded.", styles["Normal"]))
    for item in items:
        flow.append(
            Paragraph(
                f"{_inline(item['id'])}: {_inline(item['title'])} ({_inline(item['severity'])})",
                styles["Heading3"],
            )
        )
        meta: list[tuple[str, str]] = [("Status", str(item.get("status", "proven")))]
        location = str(item.get("file") or "")
        if location and item.get("line"):
            location = f"{location}:{item['line']}"
        if location:
            meta.append(("Location", location))
        if item.get("bug_class"):
            meta.append(("Bug class", str(item["bug_class"])))
        reason = str(item.get("severity_reason") or "")
        if reason:
            meta.append(("Severity reason", reason))
        for label, value in meta:
            flow.append(Paragraph(f"<b>{_inline(label)}:</b> {_inline(value)}", styles["Normal"]))
        description = str(item.get("impact") or item.get("proof") or "")
        if description:
            flow.append(
                Paragraph(f"<b>Description:</b> {_inline(description[:800])}", styles["Normal"])
            )
        if item.get("fix_diff"):
            flow.append(
                Paragraph(
                    "<b>Suggested fix (unverified, review before applying):</b>", styles["Normal"]
                )
            )
            flow.append(Preformatted(_mono(item["fix_diff"]), diff_style, maxLineLength=95))
        flow.append(Spacer(1, 4 * mm))

    flow.append(Spacer(1, 2 * mm))
    flow.append(
        Paragraph(
            "Generated by Kaiken. Keep this report private until disclosure is approved. A "
            "suggested fix is a model suggestion a human must review. Kaiken did not apply or "
            "run it.",
            styles["Normal"],
        )
    )

    doc.build(flow)
    return buffer.getvalue()
