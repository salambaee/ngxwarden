import glob
import json
import os
import re


def _collect_config_files(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    if extra_patterns is None:
        extra_patterns = ["/etc/nginx/conf.d/*"]

    files = []
    seen = set()

    def _add_file(path):
        norm = os.path.abspath(path)
        if os.path.isfile(norm) and norm not in seen:
            seen.add(norm)
            files.append(norm)

    def _scan_includes(filepath, depth=0):
        if depth > 20 or not os.path.isfile(filepath):
            return
        base_dir = os.path.dirname(os.path.abspath(filepath))
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    code_part = stripped.split("#", 1)[0].strip()
                    inc_match = re.match(r"^include\s+([^;]+);$", code_part, re.IGNORECASE)
                    if inc_match:
                        pattern = inc_match.group(1).strip().strip('"').strip("'")
                        if not os.path.isabs(pattern):
                            pattern = os.path.join(base_dir, pattern)
                        for matched in sorted(glob.glob(pattern)):
                            if os.path.isfile(matched):
                                _add_file(matched)
                                _scan_includes(matched, depth + 1)
        except OSError:
            pass

    _add_file(main_conf)
    _scan_includes(main_conf)

    for pat in extra_patterns:
        for matched in sorted(glob.glob(pat)):
            if os.path.isfile(matched):
                _add_file(matched)

    return files


def cis2_1_4(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    target_files = _collect_config_files(main_conf=main_conf, extra_patterns=extra_patterns)

    if not target_files:
        return {
            "rule_id": "CIS-2.1.4",
            "title": "Ensure the autoindex module is disabled",
            "category": "Basic Configuration - Minimize NGINX Modules",
            "profile_applicability": [
                "Level 1 - Webserver",
            ],
            "scope": "Config-Scannable",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "scanned_files": [],
            "enabled_findings": [],
            "all_autoindex_directives": [],
            "detail": "No NGINX configuration files found at target paths; verify configuration paths manually.",
        }

    directive_regex = re.compile(r"^\s*autoindex\s+([^;]+);", re.IGNORECASE)
    enabled_findings = []
    all_directives = []

    for fpath in target_files:
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for line_no, raw_line in enumerate(f, start=1):
                    code_part = raw_line.split("#", 1)[0].strip()
                    if not code_part:
                        continue
                    match = directive_regex.match(code_part)
                    if match:
                        value = match.group(1).strip().lower()
                        entry = {
                            "file": fpath,
                            "line": line_no,
                            "value": value,
                            "directive": code_part,
                        }
                        all_directives.append(entry)
                        if value == "on":
                            enabled_findings.append(entry)
        except OSError as exc:
            enabled_findings.append({
                "file": fpath,
                "line": None,
                "value": "error",
                "directive": f"Unable to read file: {exc}",
            })

    has_enabled = any(item.get("value") == "on" for item in enabled_findings)
    has_read_error = any(item.get("value") == "error" for item in enabled_findings)

    if has_enabled:
        status = "FAIL"
    elif has_read_error:
        status = "MANUAL_REVIEW"
    else:
        status = "PASS"

    return {
        "rule_id": "CIS-2.1.4",
        "title": "Ensure the autoindex *module* is disabled",
        "category": "Basic Configuration - Minimize NGINX Modules",
        "profile_applicability": [
            "Level 1 - Webserver",
        ],
        "scope": "Config-Scannable",
        "assessment": "Automated",
        "status": status,
        "scanned_files": target_files,
        "enabled_findings": enabled_findings,
        "all_autoindex_directives": all_directives,
        "reference": "http://nginx.org/en/docs/http/ngx_http_autoindex_module.html",
        "detail": (
            f"Found {len(enabled_findings)} active 'autoindex on' directive(s); disable or set to 'off'."
            if has_enabled
            else "No active 'autoindex on' directives found across scanned NGINX configuration files."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(cis2_1_4(), indent=2, ensure_ascii=False))