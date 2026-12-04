import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


def _collect_files(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    if extra_patterns is None:
        extra_patterns = ["/etc/nginx/conf.d/*.conf"]
    files, seen = [], set()

    def _add(p):
        ap = os.path.abspath(p)
        if os.path.isfile(ap) and ap not in seen:
            seen.add(ap)
            files.append(ap)

    def _walk(fp, depth=0):
        if depth > 20 or not os.path.isfile(fp):
            return
        base = os.path.dirname(os.path.abspath(fp))
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    code = line.split("#", 1)[0].strip()
                    m = re.match(r"^include\s+([^;]+);$", code, re.IGNORECASE)
                    if m:
                        pat = m.group(1).strip().strip('"').strip("'")
                        if not os.path.isabs(pat):
                            pat = os.path.join(base, pat)
                        for hit in sorted(glob.glob(pat)):
                            if os.path.isfile(hit):
                                _add(hit)
                                _walk(hit, depth + 1)
        except OSError:
            pass

    _add(main_conf)
    _walk(main_conf)
    for pat in extra_patterns:
        for hit in sorted(glob.glob(pat)):
            if os.path.isfile(hit):
                _add(hit)
    return files


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack
        ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

        if d in {"ssl_stapling", "ssl_stapling_verify"} and args:
            val = args[0].lower()
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                "value": val,
                "is_on": val == "on",
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, findings)


def _scan_fallback(fpath):
    findings = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return findings

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\b(ssl_stapling_verify|ssl_stapling)\s+([^;]+);", clean, re.IGNORECASE):
        d_name = m.group(1).lower()
        val = m.group(2).strip().strip('"').strip("'").lower()
        line_no = clean.count("\n", 0, m.start()) + 1
        findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": d_name,
            "value": val,
            "is_on": val == "on",
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("directive"),
            item.get("value"),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_7_ocsp_stapling_enabled(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    findings = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), [], findings)
        else:
            findings.extend(_scan_fallback(fp))

    findings = _dedup_findings(findings)
    stapling_on = [f for f in findings if f["directive"] == "ssl_stapling" and f["is_on"]]
    stapling_verify_on = [f for f in findings if f["directive"] == "ssl_stapling_verify" and f["is_on"]]
    non_on_entries = [f for f in findings if not f["is_on"]]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify OCSP stapling directives manually."
    elif stapling_on and stapling_verify_on and not non_on_entries:
        status = "PASS"
        detail = (
            f"OCSP stapling is enabled ({len(stapling_on)} 'ssl_stapling on' and "
            f"{len(stapling_verify_on)} 'ssl_stapling_verify on' directive(s) found)."
        )
    else:
        missing_parts = []
        if not stapling_on:
            missing_parts.append("'ssl_stapling on;' not found")
        if not stapling_verify_on:
            missing_parts.append("'ssl_stapling_verify on;' not found")
        if non_on_entries:
            missing_parts.append(f"{len(non_on_entries)} stapling directive(s) not set to 'on'")
        status = "FAIL"
        detail = (
            "OCSP stapling check failed (" + "; ".join(missing_parts) + "); "
            "configure 'ssl_stapling on;' and 'ssl_stapling_verify on;'."
        )

    return {
        "rule_id": "CIS-4.1.7",
        "title": "Ensure Online Certificate Status Protocol (OCSP) stapling is enabled",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir ssl_stapling /etc/nginx",
        "scanned_files": files,
        "stapling_directives": findings,
        "ssl_stapling_on_count": len(stapling_on),
        "ssl_stapling_verify_on_count": len(stapling_verify_on),
        "reference": "https://www.digicert.com/ssl-support/nginx-enable-ocsp-stapling-on-server.htm",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_7_ocsp_stapling_enabled(), indent=2, ensure_ascii=False))