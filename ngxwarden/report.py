"""Render laporan tabel CLI dan struktur JSON."""

from __future__ import annotations

import os
import shutil
from typing import Any, Iterable, Optional, Sequence

from .engine import ScanReport
from .registry import CIS_SECTION_TITLES
from .schema import STATUS_FAIL, STATUS_MANUAL, STATUS_PASS

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _display_path(path: Optional[str]) -> str:
    if not path:
        return "-"
    try:
        relative = os.path.relpath(path, os.getcwd())
        if not relative.startswith(".." + os.sep):
            return relative
    except (OSError, ValueError):
        pass
    return path


def _cell(value: Any, width: int) -> str:
    text = " ".join(str("" if value is None else value).split())
    if len(text) > width:
        text = text[: max(0, width - 3)].rstrip() + "..."
    return text.ljust(width)


def _border(widths: Sequence[int]) -> str:
    return "+" + "+".join("-" * (width + 2) for width in widths) + "+"


def _table(headers: Sequence[str], rows: Iterable[Sequence[Any]], widths: Sequence[int]) -> list[str]:
    lines = [_border(widths)]
    lines.append("| " + " | ".join(_cell(header, width) for header, width in zip(headers, widths)) + " |")
    lines.append(_border(widths))
    for row in rows:
        cells = list(row) + [""] * max(0, len(widths) - len(row))
        lines.append("| " + " | ".join(_cell(cell, width) for cell, width in zip(cells, widths)) + " |")
    lines.append(_border(widths))
    return lines


def _section_breakdown(report: ScanReport) -> list[str]:
    summary = report.summary()["cis"]["by_section"]
    if not summary:
        return []
    parts = []
    for section in sorted(summary, key=lambda value: int(value) if value.isdigit() else 99):
        counts = summary[section]
        label = CIS_SECTION_TITLES.get(section, f"Section {section}")
        parts.append(
            f"  {section}. {label:<38} "
            f"PASS {counts.get(STATUS_PASS, 0):>2} | "
            f"FAIL {counts.get(STATUS_FAIL, 0):>2} | "
            f"MANUAL {counts.get(STATUS_MANUAL, 0):>2}"
        )
    return parts


def render_report(report: ScanReport, *, width: Optional[int] = None) -> str:
    """Hasilkan seluruh teks tabel CLI siap cetak."""
    terminal_width = width or shutil.get_terminal_size((140, 24)).columns
    terminal_width = max(120, min(160, terminal_width))

    summary = report.summary()
    files = report.parsed.files
    file_preview = ", ".join(_display_path(path) for path in files[:3])
    if len(files) > 3:
        file_preview += f" (+{len(files) - 3} lainnya)"

    parser_label = report.parsed.parser
    if report.parsed.fallback_used:
        parser_label += " (fallback aktif)"
    if report.parsed.crossplane_version:
        parser_label += f" {report.parsed.crossplane_version}"

    lines: list[str] = []
    lines.append("=" * terminal_width)
    lines.append(" ngxwarden - NGINX Security Configuration Scanner")
    lines.append(" Hybrid: Rule-Based + CIS NGINX Benchmark v2.1.0 (read-only)")
    lines.append("=" * terminal_width)
    lines.append(f" Target        : {report.target}")
    lines.append(f" Parser        : {parser_label}")
    lines.append(f" Config files  : {len(files)}  [{file_preview}]")
    lines.append(f" Generated     : {report.generated_at}")
    lines.append(f" Duration      : {report.duration_ms} ms")
    lines.append("-" * terminal_width)
    lines.append(" SUMMARY")
    cis = summary["cis"]
    rules = summary["rules"]
    lines.append(
        f"   CIS checks    : {cis['checks']:>3}  "
        f"(PASS {cis['pass']} | FAIL {cis['fail']} | MANUAL_REVIEW {cis['manual_review']}"
        + (f" | ERROR {cis['errors']}" if cis["errors"] else "")
        + ")"
    )
    lines.append(
        f"   Rule checks   : {rules['checks']:>3}  "
        f"(triggered {rules['triggered']} | clean {rules['clean']}"
        + (f" | ERROR {rules['errors']}" if rules["errors"] else "")
        + ")"
    )
    severity_bits = [
        f"{severity} {summary['by_severity'].get(severity, 0)}"
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        if summary["by_severity"].get(severity, 0)
    ]
    lines.append(f"   Violations    : {summary['violations']}  " + " | ".join(severity_bits))
    lines.extend(_section_breakdown(report))
    lines.append("-" * terminal_width)

    # ------------------------------------------------------------------ CIS
    cis_findings = [finding for finding in report.findings if finding.source == "CIS"]
    lines.append(f" CIS COMPLIANCE RESULTS ({len(cis_findings)} checks)")
    cis_widths = [9, 13, 9, 21, 31, max(24, terminal_width - 113)]
    cis_rows = []
    for finding in cis_findings:
        cis_rows.append(
            [
                finding.rule_id,
                finding.status,
                finding.assessment,
                finding.category,
                finding.title,
                finding.detail or "-",
            ]
        )
    lines.extend(
        _table(
            ["ID", "Status", "Assess", "Category", "Title", "Detail"],
            cis_rows,
            cis_widths,
        )
    )

    # ------------------------------------------------------------- Rule-Based
    rule_findings = sorted(
        (finding for finding in report.findings if finding.source == "RULE"),
        key=lambda finding: (_SEVERITY_RANK.get(finding.severity, 9), finding.rule_id),
    )
    lines.append("")
    lines.append(f" RULE-BASED FINDINGS ({len(rule_findings)} hits)")
    if rule_findings:
        rule_widths = [8, 8, 27, 32, max(28, terminal_width - 105)]
        rule_rows = []
        for finding in rule_findings:
            location = f"{_display_path(finding.file)}:{finding.line}" if finding.line else _display_path(finding.file)
            rule_rows.append(
                [finding.rule_id, finding.severity, location, finding.title, finding.detail or "-"]
            )
        lines.extend(
            _table(
                ["ID", "Severity", "Location", "Title", "Detail"],
                rule_rows,
                rule_widths,
            )
        )
    else:
        lines.append(" Tidak ada temuan rule-based.")
        lines.append("-" * terminal_width)

    if report.errors:
        lines.append("")
        lines.append(f" SCANNER NOTES / ERRORS ({len(report.errors)})")
        for message in report.errors[:12]:
            lines.append(f"   - {message}")
        if len(report.errors) > 12:
            lines.append(f"   ... dan {len(report.errors) - 12} catatan lainnya (lihat JSON).")

    return "\n".join(lines)
