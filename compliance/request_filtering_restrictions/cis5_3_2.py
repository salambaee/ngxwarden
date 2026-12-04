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


def _evaluate_xcto_args(args):
    cleaned = [str(a).strip('"').strip("'") for a in (args or [])]
    if len(cleaned) < 2:
        return {
            "raw_args": cleaned,
            "value": None,
            "has_always": False,
            "is_nosniff": False,
        }

    val = cleaned[1].strip()
    extra_params = [p.lower() for p in cleaned[2:]]
    has_always = "always" in extra_params
    is_nosniff = val.lower() == "nosniff"

    return {
        "raw_args": cleaned,
        "value": val,
        "has_always": has_always,
        "is_nosniff": is_nosniff,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "add_header" and len(args) >= 1:
            header_name = str(args[0]).strip('"').strip("'")
            if header_name.lower() == "x-content-type-options":
                findings.append({
                    "file": file_path,
                    "line": stmt.get("line"),
                    "context": ctx_label,
                    "directive": d,
                    "header_name": header_name,
                    **_evaluate_xcto_args(args),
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
    for m in re.finditer(r"\badd_header\s+([^;]+);", clean, re.IGNORECASE):
        tokens = m.group(1).strip().split()
        if not tokens:
            continue
        header_name = tokens[0].strip('"').strip("'")
        if header_name.lower() == "x-content-type-options":
            line_no = clean.count("\n", 0, m.start()) + 1
            findings.append({
                "file": fpath,
                "line": line_no,
                "context": "unknown",
                "directive": "add_header",
                "header_name": header_name,
                **_evaluate_xcto_args(tokens),
            })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            tuple(item.get("raw_args") or []),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_5_3_2_x_content_type_options_enabled(
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
):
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
    compliant_headers = [f for f in findings if f.get("is_nosniff")]
    non_compliant_headers = [f for f in findings if not f.get("is_nosniff")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = (
            "No NGINX configuration files found; verify 'add_header X-Content-Type-Options \"nosniff\" always;' manually."
        )
    elif compliant_headers and not non_compliant_headers:
        status = "PASS"
        detail = (
            f"X-Content-Type-Options is set to 'nosniff' ({len(compliant_headers)} compliant directive(s) found); "
            "ensure it is applied across all relevant server blocks."
        )
    elif not findings:
        status = "FAIL"
        detail = (
            "No 'add_header X-Content-Type-Options' directive found (not implemented by default); "
            "configure 'add_header X-Content-Type-Options \"nosniff\" always;' in server block(s)."
        )
    else:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant_headers)} of {len(findings)} 'X-Content-Type-Options' directive(s) "
            "not set to 'nosniff'; configure 'add_header X-Content-Type-Options \"nosniff\" always;'."
        )

    return {
        "rule_id": "CIS-5.3.2",
        "title": "Ensure X-Content-Type-Options header is configured and enabled",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.3 HTTP Response Headers",
        "profile_applicability": [
            "Level 1 - Webserver",
        ],
        "scope": "Config-Scannable (Partial)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir X-Content-Type-Options /etc/nginx",
        "scanned_files": files,
        "x_content_type_options_directives": findings,
        "compliant_directives": compliant_headers,
        "non_compliant_directives": non_compliant_headers,
        "references": [
            "https://scotthelme.co.uk/hardening-your-http-response-headers/",
            "https://www.veracode.com/blog/2014/03/guidelines-for-setting-security-headers",
            "https://www.owasp.org/index.php/OWASP_Secure_Headers_Project",
            "https://fetch.spec.whatwg.org/#x-content-type-options-header",
            "https://www.iana.org/assignments/message-headers/message-headers.xml#perm-headers",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_3_2_x_content_type_options_enabled(), indent=2, ensure_ascii=False))