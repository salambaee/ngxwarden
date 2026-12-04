"""Skema hasil pemindaian `ngxwarden`.

Seluruh modul CIS (Section 1-5) dan modul Rule-Based dinormalisasi ke satu
bentuk ``Finding``. Modul asli tidak perlu diubah: nilai mentah yang tidak
dikenali tetap disimpan di ``Finding.evidence`` agar dapat dianalisis lebih
lanjut (mis. untuk lampiran artikel KTI).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_MANUAL = "MANUAL_REVIEW"
VALID_STATUSES = (STATUS_PASS, STATUS_FAIL, STATUS_MANUAL)

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

_STATUS_ALIASES = {
    "PASS": STATUS_PASS,
    "PASSED": STATUS_PASS,
    "OK": STATUS_PASS,
    "FAIL": STATUS_FAIL,
    "FAILED": STATUS_FAIL,
    "ERROR": STATUS_FAIL,
    "MANUAL": STATUS_MANUAL,
    "MANUAL_REVIEW": STATUS_MANUAL,
    "MANUAL REVIEW": STATUS_MANUAL,
    "REVIEW": STATUS_MANUAL,
    "NOT_APPLICABLE": STATUS_MANUAL,
    "N/A": STATUS_MANUAL,
}


def normalize_status(value: Any) -> str:
    """Kembalikan status baku; nilai tak dikenal dianggap MANUAL_REVIEW."""
    if value is None:
        return STATUS_MANUAL
    key = str(value).strip().upper().replace("-", "_")
    return _STATUS_ALIASES.get(key, STATUS_MANUAL)


def normalize_severity(value: Any, default: str = "INFO") -> str:
    if not value:
        return default
    text = str(value).strip().upper()
    return text if text in SEVERITY_ORDER else default


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        return ", ".join(_as_text(v) for v in value if v is not None)
    if isinstance(value, Mapping):
        return ", ".join(f"{k}={_as_text(v)}" for k, v in value.items())
    return str(value)


def _as_str_list(value: Any) -> list[str]:
    """Ubah referensi/audit command menjadi list string yang bersih."""
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, Mapping):
        for key in ("command", "cmd", "path", "file"):
            if value.get(key):
                return [str(value[key])]
        return []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            out.extend(_as_str_list(item))
        return out
    return [str(value)]


def _first_location(raw: Mapping[str, Any]) -> tuple[Optional[str], Optional[int]]:
    """Cari lokasi file/line pertama tanpa mengubah struktur modul asli."""
    direct_file = raw.get("file") or raw.get("conf_path") or raw.get("config_path")
    direct_line = raw.get("line") if isinstance(raw.get("line"), int) else None
    if direct_file:
        return str(direct_file), direct_line

    for value in raw.values():
        if isinstance(value, Mapping):
            file_path, line_no = _first_location(value)
            if file_path:
                return file_path, line_no
        elif isinstance(value, (list, tuple)):
            for item in value:
                if isinstance(item, Mapping):
                    file_path, line_no = _first_location(item)
                    if file_path:
                        return file_path, line_no
    return None, None


def _scanned_files(raw: Mapping[str, Any]) -> list[str]:
    files: list[str] = []

    def add(value: Any) -> None:
        for item in _as_str_list(value):
            if item and item not in files:
                files.append(item)

    add(raw.get("scanned_files"))
    add(raw.get("conf_path"))
    if not files:
        add(raw.get("checked_files"))
    return files


def _references(raw: Mapping[str, Any]) -> list[str]:
    refs: list[str] = []
    for key in ("references", "reference", "audit_commands", "audit_command"):
        for ref in _as_str_list(raw.get(key)):
            if ref and ref not in refs:
                refs.append(ref)
    return refs


@dataclass
class Finding:
    """Satu baris hasil pemindaian dengan skema seragam."""

    rule_id: str
    title: str
    source: str  # "CIS" | "RULE"
    category: str
    status: str
    assessment: str = "Automated"
    severity: str = "INFO"
    detail: str = ""
    section: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None
    scanned_files: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "source": self.source,
            "category": self.category,
            "section": self.section,
            "assessment": self.assessment,
            "status": self.status,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "detail": self.detail,
            "scanned_files": self.scanned_files,
            "references": self.references,
            "evidence": self.evidence,
        }


def normalize_cis_result(
    raw: Any,
    *,
    rule_id: str,
    title: str,
    section: str,
    category: str,
) -> Finding:
    """Normalisasi keluaran modul CIS menjadi ``Finding``.

    ``raw`` boleh berupa dict (format modul CIS saat ini) atau ``None``.
    """
    if not isinstance(raw, Mapping):
        return Finding(
            rule_id=rule_id,
            title=title,
            source="CIS",
            category=category,
            section=section,
            status=STATUS_MANUAL,
            assessment="Manual",
            severity="INFO",
            detail="Modul tidak mengembalikan hasil yang dapat dibaca.",
            evidence={"raw": raw},
        )

    status = normalize_status(raw.get("status"))
    if status == STATUS_FAIL:
        default_severity = "MEDIUM"
    else:
        default_severity = "INFO"

    file_path, line_no = _first_location(raw)
    return Finding(
        rule_id=str(raw.get("rule_id") or rule_id),
        title=str(raw.get("title") or title),
        source="CIS",
        category=str(raw.get("category") or category),
        section=section,
        status=status,
        assessment=str(raw.get("assessment") or "Manual"),
        severity=normalize_severity(raw.get("severity"), default=default_severity),
        detail=_as_text(raw.get("detail")),
        file=file_path,
        line=line_no,
        scanned_files=_scanned_files(raw),
        references=_references(raw),
        evidence=dict(raw),
    )


_RULE_DETAIL_KEYS: Sequence[str] = (
    "target",
    "location",
    "root",
    "variable",
    "args",
    "context",
)


def _rule_detail(hit: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in _RULE_DETAIL_KEYS:
        value = hit.get(key)
        if value in (None, "", [], {}):
            continue
        parts.append(f"{key}={_as_text(value)}")
    return "; ".join(parts)


def normalize_rule_hit(
    hit: Any,
    *,
    rule_id: str,
    title: str,
    severity: str,
    category: str = "Rule-Based",
) -> Finding:
    """Normalisasi satu temuan Rule-Based menjadi ``Finding``."""
    if not isinstance(hit, Mapping):
        hit = {"detail": _as_text(hit)}

    detail = _rule_detail(hit) or _as_text(hit.get("detail"))
    return Finding(
        rule_id=str(hit.get("rule_id") or rule_id),
        title=str(hit.get("title") or title),
        source="RULE",
        category=str(hit.get("category") or category),
        status=STATUS_FAIL,
        assessment="Automated",
        severity=normalize_severity(hit.get("severity"), default=normalize_severity(severity)),
        detail=detail,
        file=str(hit.get("file")) if hit.get("file") else None,
        line=hit.get("line") if isinstance(hit.get("line"), int) else None,
        references=_as_str_list(hit.get("references") or hit.get("reference")),
        evidence=dict(hit),
    )


def dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    seen: set[tuple[Any, ...]] = set()
    out: list[Finding] = []
    for finding in findings:
        key = (
            finding.rule_id,
            finding.source,
            finding.file,
            finding.line,
            finding.detail,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out
