"""Registry pemeriksaan CIS dan Rule-Based.

CIS Section 1-5 ditemukan otomatis dari paket ``compliance.*``. Selama sebuah
modul mengekspos satu fungsi publik bernama ``cisX_Y`` atau
``check_cis_X_Y_*`` yang mengembalikan dict hasil, modul tersebut langsung
terdaftar tanpa mengubah kode inti. Modul tambahan juga dapat didaftarkan
manual melalui ``register_cis_check`` / ``register_rule``.

Modul Rule-Based didaftarkan eksplisit karena setiap fungsi memiliki metadata
``rule_id``/``severity`` yang perlu dipetakan ke kategori laporan.
"""

from __future__ import annotations

import importlib
import pkgutil
import re
from dataclasses import dataclass
from typing import Optional

CIS_BENCHMARK = "CIS NGINX Benchmark v2.1.0"

SECTIONS: dict[str, tuple[str, str]] = {
    "1": ("Initial Setup", "compliance.init_setup"),
    "2": ("Basic Configuration", "compliance.basic_configuration"),
    "3": ("Logging", "compliance.logging"),
    "4": ("Encryption", "compliance.encryption"),
    "5": ("Request Filtering and Restrictions", "compliance.request_filtering_restrictions"),
}

_CIS_FUNC_RE = re.compile(r"^(?:check_)?cis_?(\d+(?:_\d+)*)", re.IGNORECASE)


@dataclass(frozen=True)
class CheckSpec:
    rule_id: str
    section: str
    category: str
    module: str
    function: str
    title: str
    error: Optional[str] = None


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    category: str
    module: str
    function: str


CIS_SECTION_TITLES = {key: value[0] for key, value in SECTIONS.items()}

RULE_SPECS: list[RuleSpec] = [
    RuleSpec("RULE-01", "Alias Path Traversal", "HIGH", "Path Traversal", "rule.path_traversal", "alias_path_traversal"),
    RuleSpec("RULE-02", "CRLF Injection", "HIGH", "Injection", "rule.crlf_injection", "crlf_injection"),
    RuleSpec("RULE-03", "proxy_pass SSRF", "HIGH", "SSRF", "rule.proxy_pass", "proxy_pass"),
    RuleSpec("RULE-04", "add_header Redefinition", "MEDIUM", "Header Security", "rule.add_header", "add_header_redefinition"),
    RuleSpec("RULE-05", "merge_slashes Set To Off", "MEDIUM", "URL Normalization", "rule.merge_slashes", "merge_slashes_off"),
    RuleSpec("RULE-06", "Missing root Location", "MEDIUM", "Information Disclosure", "rule.missing_root_location", "missing_root_location"),
    RuleSpec("RULE-07", "Dangerous root Location", "HIGH", "Information Disclosure", "rule.dangerous_root_location", "dangerous_root_location"),
    RuleSpec("RULE-08", "Missing map Default Value", "LOW", "Configuration Hardening", "rule.missing_map_default_value", "missing_map_default_value"),
    RuleSpec("RULE-09", "none in valid_referers", "MEDIUM", "Referer Validation", "rule.none_in_valid_referers", "none_in_valid_referers"),
    RuleSpec("RULE-10", "Exposed Sensitive Paths", "HIGH", "Information Disclosure", "rule.exposed_sensitive_paths", "exposed_sensitive_paths"),
]

_CUSTOM_CIS: list[CheckSpec] = []
_CUSTOM_RULES: list[RuleSpec] = []


def _rule_id_from_function(function_name: str) -> str:
    match = _CIS_FUNC_RE.match(function_name)
    if not match:
        return function_name
    return "CIS-" + ".".join(match.group(1).split("_"))


def _title_from_function(function_name: str) -> str:
    name = re.sub(r"^(?:check_)?cis_?\d+(?:_\d+)*", "", function_name, flags=re.IGNORECASE)
    words = [word for word in name.strip("_").split("_") if word]
    return " ".join(word.capitalize() for word in words) or function_name


def _candidate_functions(module: object) -> list[tuple[str, object]]:
    candidates: list[tuple[str, object]] = []
    for name in dir(module):
        if name.startswith("_") or not _CIS_FUNC_RE.match(name):
            continue
        value = getattr(module, name)
        if callable(value) and getattr(value, "__module__", None) == module.__name__:
            candidates.append((name, value))
    return sorted(candidates, key=lambda item: item[0])


def _sort_key(spec: CheckSpec) -> tuple:
    parts = re.findall(r"\d+", spec.rule_id)
    return (int(spec.section) if spec.section.isdigit() else 99, tuple(int(p) for p in parts), spec.rule_id)


def discover_cis_checks() -> list[CheckSpec]:
    """Temukan seluruh pemeriksaan CIS Section 1-5 secara otomatis."""
    specs: list[CheckSpec] = []

    for section, (category, package_name) in SECTIONS.items():
        try:
            package = importlib.import_module(package_name)
        except Exception as exc:  # modul paket rusak tidak boleh menggagalkan scan
            specs.append(
                CheckSpec(
                    rule_id=f"CIS-SECTION-{section}",
                    section=section,
                    category=category,
                    module=package_name,
                    function="",
                    title=f"Section {section} - {category}",
                    error=f"Gagal mengimpor paket {package_name}: {exc}",
                )
            )
            continue

        module_names = sorted(info.name for info in pkgutil.iter_modules(package.__path__))
        for module_name in module_names:
            full_name = f"{package_name}.{module_name}"
            fallback_id = _rule_id_from_function(module_name)
            try:
                module = importlib.import_module(full_name)
            except Exception as exc:
                specs.append(
                    CheckSpec(
                        rule_id=fallback_id,
                        section=section,
                        category=category,
                        module=full_name,
                        function="",
                        title=_title_from_function(module_name),
                        error=f"Gagal mengimpor {full_name}: {exc}",
                    )
                )
                continue

            candidates = _candidate_functions(module)
            if not candidates:
                specs.append(
                    CheckSpec(
                        rule_id=fallback_id,
                        section=section,
                        category=category,
                        module=full_name,
                        function="",
                        title=_title_from_function(module_name),
                        error=f"Tidak ada fungsi pemeriksaan publik di {full_name}",
                    )
                )
                continue

            function_name, _ = candidates[0]
            specs.append(
                CheckSpec(
                    rule_id=_rule_id_from_function(function_name),
                    section=section,
                    category=category,
                    module=full_name,
                    function=function_name,
                    title=_title_from_function(function_name),
                )
            )

    combined = specs + _CUSTOM_CIS
    deduped: dict[tuple[str, str], CheckSpec] = {}
    for spec in combined:
        deduped[(spec.module, spec.function or spec.rule_id)] = spec
    return sorted(deduped.values(), key=_sort_key)


def all_rule_specs() -> list[RuleSpec]:
    combined = RULE_SPECS + _CUSTOM_RULES
    deduped: dict[str, RuleSpec] = {}
    for spec in combined:
        deduped[spec.rule_id] = spec
    return sorted(deduped.values(), key=lambda spec: spec.rule_id)


def register_cis_check(
    *,
    section: str,
    module: str,
    function: str,
    rule_id: Optional[str] = None,
    title: Optional[str] = None,
    category: Optional[str] = None,
) -> CheckSpec:
    """Daftarkan modul CIS tambahan tanpa mengubah engine.

    Contoh::

        register_cis_check(
            section="5",
            module="my_checks.custom_xss",
            function="check_custom_xss",
            rule_id="CIS-5.3.5",
            title="Ensure custom XSS filter is enabled",
        )
    """
    if section not in SECTIONS:
        raise ValueError(f"Section tidak dikenal: {section!r}")
    spec = CheckSpec(
        rule_id=rule_id or _rule_id_from_function(function),
        section=section,
        category=category or SECTIONS[section][0],
        module=module,
        function=function,
        title=title or _title_from_function(function),
    )
    _CUSTOM_CIS.append(spec)
    return spec


def register_rule(spec: RuleSpec) -> RuleSpec:
    """Daftarkan aturan Rule-Based tambahan (fungsi ``fn(nodes, path, output)``)."""
    _CUSTOM_RULES.append(spec)
    return spec


def import_callable(module_name: str, function_name: str):
    module = importlib.import_module(module_name)
    return getattr(module, function_name)
