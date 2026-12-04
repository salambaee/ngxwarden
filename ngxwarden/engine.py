"""Aggregator pemindaian hybrid: CIS Section 1-5 + Rule-Based."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from . import __version__
from .adapters import invoke_cis_check, invoke_rule_check
from .parser import ParsedConfig, ScanError, parse_target
from .registry import (
    CIS_BENCHMARK,
    SECTIONS,
    all_rule_specs,
    discover_cis_checks,
    import_callable,
)
from .schema import (
    STATUS_FAIL,
    STATUS_MANUAL,
    STATUS_PASS,
    SEVERITY_ORDER,
    Finding,
    dedupe_findings,
    normalize_cis_result,
    normalize_rule_hit,
)


@dataclass
class ScanReport:
    target: str
    parsed: ParsedConfig
    findings: list[Finding] = field(default_factory=list)
    cis_checks: list[dict[str, Any]] = field(default_factory=list)
    rule_checks: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_ms: int = 0

    def summary(self) -> dict[str, Any]:
        cis_findings = [f for f in self.findings if f.source == "CIS"]
        rule_findings = [f for f in self.findings if f.source == "RULE"]

        cis_pass = sum(1 for f in cis_findings if f.status == STATUS_PASS)
        cis_fail = sum(1 for f in cis_findings if f.status == STATUS_FAIL)
        cis_manual = sum(1 for f in cis_findings if f.status == STATUS_MANUAL)

        by_severity = {severity: 0 for severity in SEVERITY_ORDER}
        for finding in cis_findings + rule_findings:
            if finding.status == STATUS_PASS or finding.severity == "INFO":
                continue
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1

        by_section: dict[str, dict[str, int]] = {}
        for finding in cis_findings:
            section = finding.section or "?"
            bucket = by_section.setdefault(
                section,
                {"PASS": 0, "FAIL": 0, "MANUAL_REVIEW": 0, "total": 0},
            )
            bucket[finding.status] = bucket.get(finding.status, 0) + 1
            bucket["total"] += 1

        return {
            "total_checks": len(self.cis_checks) + len(self.rule_checks),
            "cis": {
                "checks": len(self.cis_checks),
                "pass": cis_pass,
                "fail": cis_fail,
                "manual_review": cis_manual,
                "errors": sum(1 for check in self.cis_checks if check.get("error")),
                "by_section": by_section,
            },
            "rules": {
                "checks": len(self.rule_checks),
                "triggered": len(rule_findings),
                "clean": sum(1 for check in self.rule_checks if check.get("status") == STATUS_PASS),
                "errors": sum(1 for check in self.rule_checks if check.get("status") == "ERROR"),
            },
            "rule_hits": len(rule_findings),
            "violations": cis_fail + len(rule_findings),
            "by_severity": by_severity,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": {
                "name": "ngxwarden",
                "version": __version__,
                "benchmark": CIS_BENCHMARK,
                "mode": "read-only hybrid (rule-based + compliance-based)",
            },
            "generated_at": self.generated_at,
            "duration_ms": self.duration_ms,
            "target": self.target,
            "parser": self.parsed.to_dict(),
            "summary": self.summary(),
            "cis_checks": self.cis_checks,
            "rule_checks": self.rule_checks,
            "findings": [finding.to_dict() for finding in self.findings],
            "errors": self.errors,
        }


class Scanner:
    """Orkestrator tunggal untuk seluruh pemeriksaan.

    Parameters
    ----------
    target:
        Path ke ``nginx.conf`` utama.
    sections:
        Daftar section CIS yang dijalankan (``["1", ..., "5"]``).
    run_cis, run_rules:
        Matikan salah satu lapisan bila hanya ingin memeriksa sebagian.
    extra_patterns:
        Pola include tambahan (relatif terhadap direktori target).
    """

    def __init__(
        self,
        target: str,
        *,
        sections: Optional[list[str]] = None,
        run_cis: bool = True,
        run_rules: bool = True,
        extra_patterns: Optional[list[str]] = None,
    ) -> None:
        self.target = target
        self.sections = sections or list(SECTIONS.keys())
        unknown = [section for section in self.sections if section not in SECTIONS]
        if unknown:
            raise ValueError(f"Section CIS tidak dikenal: {', '.join(unknown)}")
        self.run_cis = run_cis
        self.run_rules = run_rules
        base_dir = os.path.dirname(os.path.abspath(os.path.expanduser(target)))
        self.extra_patterns = []
        for pattern in extra_patterns or []:
            expanded = os.path.expanduser(pattern)
            if not os.path.isabs(expanded):
                expanded = os.path.join(base_dir, expanded)
            self.extra_patterns.append(expanded)

    def _run_rules(
        self,
        parsed: ParsedConfig,
        *,
        findings: list[Finding],
        rule_checks: list[dict[str, Any]],
        errors: list[str],
    ) -> None:
        for spec in all_rule_specs():
            started = time.perf_counter()
            check: dict[str, Any] = {
                "rule_id": spec.rule_id,
                "title": spec.title,
                "severity": spec.severity,
                "module": spec.module,
                "function": spec.function,
                "status": STATUS_PASS,
                "finding_count": 0,
            }
            try:
                func = import_callable(spec.module, spec.function)
                hits = invoke_rule_check(
                    func,
                    statements=parsed.statements,
                    target=parsed.target,
                )
            except Exception as exc:
                check["status"] = "ERROR"
                check["error"] = f"{type(exc).__name__}: {exc}"
                errors.append(f"[{spec.rule_id}] gagal dijalankan: {exc}")
                rule_checks.append(check)
                continue

            normalized: list[Finding] = []
            for hit in hits or []:
                finding = normalize_rule_hit(
                    hit,
                    rule_id=spec.rule_id,
                    title=spec.title,
                    severity=spec.severity,
                    category=spec.category,
                )
                finding.scanned_files = list(parsed.files)
                if not finding.file:
                    finding.file = parsed.target
                normalized.append(finding)

            normalized = dedupe_findings(normalized)
            findings.extend(normalized)
            check["status"] = STATUS_FAIL if normalized else STATUS_PASS
            check["finding_count"] = len(normalized)
            check["duration_ms"] = int((time.perf_counter() - started) * 1000)
            rule_checks.append(check)

    def _run_cis(
        self,
        parsed: ParsedConfig,
        *,
        findings: list[Finding],
        cis_checks: list[dict[str, Any]],
        errors: list[str],
    ) -> None:
        for spec in discover_cis_checks():
            if spec.section not in self.sections:
                continue

            started = time.perf_counter()
            check: dict[str, Any] = {
                "rule_id": spec.rule_id,
                "title": spec.title,
                "section": spec.section,
                "module": spec.module,
                "function": spec.function,
                "status": STATUS_MANUAL,
                "result_count": 0,
            }

            if spec.error or not spec.function:
                message = spec.error or "Fungsi pemeriksaan tidak tersedia"
                errors.append(f"[{spec.rule_id}] {message}")
                findings.append(
                    normalize_cis_result(
                        None,
                        rule_id=spec.rule_id,
                        title=spec.title,
                        section=spec.section,
                        category=spec.category,
                    )
                )
                check["error"] = message
                cis_checks.append(check)
                continue

            try:
                func = import_callable(spec.module, spec.function)
                raw_output = invoke_cis_check(
                    func,
                    target=parsed.target,
                    extra_patterns=self.extra_patterns,
                )
            except Exception as exc:
                message = f"{type(exc).__name__}: {exc}"
                errors.append(f"[{spec.rule_id}] gagal dijalankan: {message}")
                failing = normalize_cis_result(
                    None,
                    rule_id=spec.rule_id,
                    title=spec.title,
                    section=spec.section,
                    category=spec.category,
                )
                failing.detail = f"Pemeriksaan gagal dijalankan: {message}"
                failing.evidence = {"error": message}
                findings.append(failing)
                check["error"] = message
                cis_checks.append(check)
                continue

            raw_items = raw_output if isinstance(raw_output, list) else [raw_output]
            statuses: list[str] = []
            for raw in raw_items:
                finding = normalize_cis_result(
                    raw,
                    rule_id=spec.rule_id,
                    title=spec.title,
                    section=spec.section,
                    category=spec.category,
                )
                findings.append(finding)
                statuses.append(finding.status)

            if STATUS_FAIL in statuses:
                aggregate = STATUS_FAIL
            elif STATUS_MANUAL in statuses or not statuses:
                aggregate = STATUS_MANUAL
            else:
                aggregate = STATUS_PASS

            check["status"] = aggregate
            check["result_count"] = len(raw_items)
            check["duration_ms"] = int((time.perf_counter() - started) * 1000)
            cis_checks.append(check)

    def run(self) -> ScanReport:
        started = time.perf_counter()
        parsed = parse_target(self.target, self.extra_patterns)

        findings: list[Finding] = []
        cis_checks: list[dict[str, Any]] = []
        rule_checks: list[dict[str, Any]] = []
        errors: list[str] = list(parsed.errors)

        if self.run_rules:
            self._run_rules(
                parsed,
                findings=findings,
                rule_checks=rule_checks,
                errors=errors,
            )
        if self.run_cis:
            self._run_cis(
                parsed,
                findings=findings,
                cis_checks=cis_checks,
                errors=errors,
            )

        findings = dedupe_findings(findings)
        return ScanReport(
            target=parsed.target,
            parsed=parsed,
            findings=findings,
            cis_checks=cis_checks,
            rule_checks=rule_checks,
            errors=list(dict.fromkeys(errors)),
            duration_ms=int((time.perf_counter() - started) * 1000),
        )


def scan(
    target: str,
    *,
    sections: Optional[list[str]] = None,
    run_cis: bool = True,
    run_rules: bool = True,
    extra_patterns: Optional[list[str]] = None,
) -> ScanReport:
    """Fungsi convenience untuk pemakaian dari kode lain / notebook."""
    return Scanner(
        target,
        sections=sections,
        run_cis=run_cis,
        run_rules=run_rules,
        extra_patterns=extra_patterns,
    ).run()


__all__ = ["Scanner", "ScanReport", "scan", "ScanError"]
