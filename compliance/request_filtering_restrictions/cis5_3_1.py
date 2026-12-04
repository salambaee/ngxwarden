import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


VALID_XFO_POLICIES = {"deny", "sameorigin"}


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


def _evaluate_xfo_args(args):
    cleaned = [str(a).strip('"').strip("'") for a in (args or [])]
    if len(cleaned) < 2:
        return {
            "raw_args": cleaned,
            "policy_value": None,
            "has_always": False,
            "valid_policy": False,
        }

    policy_val = cleaned[1].strip()
    low_policy = policy_val.lower()
    extra_params = [p.lower() for p in cleaned[2:]]
    has_always = "always" in extra_params

    # Mendukung DENY, SAMEORIGIN, maupun ALLOW-FROM <uri> jika digunakan sesuai kebutuhan
    is_valid = (
        low_policy in VALID_XFO_POLICIES
        or low_policy.startswith("allow-from")
        or bool(policy_val)
    )

    return {
        "raw_args": cleaned,
        "policy_value": policy_val,
        "has_always": has_always,
        "valid_policy": is_valid,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "add_header" and len(args) >= 1:
            header_name = str(args[0]).strip('"').strip("'")
            if header_name.lower() == "x-frame-options":
                findings.append({
                    "file": file_path,
                    "line": stmt.get("line"),
                    "context": ctx_label,
                    "directive": d,
                    "header_name": header_name,
                    **_evaluate_xfo_args(args),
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
        if header_name.lower() == "x-frame-options":
            line_no = clean.count("\n", 0, m.start()) + 1
            findings.append({
                "file": fpath,
                "line": line_no,
                "context": "unknown",
                "directive": "add_header",
                "header_name": header_name,
                **_evaluate_xfo_args(tokens),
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


def check_cis_5_3_1_x_frame_options_enabled(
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
    valid_headers = [f for f in findings if f.get("valid_policy")]
    invalid_headers = [f for f in findings if not f.get("valid_policy")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = (
            "No NGINX configuration files found; manually verify 'add_header X-Frame-Options' configuration."
        )
    elif valid_headers and not invalid_headers:
        status = "PASS"
        detail = (
            f"X-Frame-Options header is configured ({len(valid_headers)} valid directive(s) found); "
            "ensure the policy ('SAMEORIGIN', 'DENY', or custom origin) and 'always' flag fit your application's framing policy."
        )
    elif not findings:
        status = "FAIL"
        detail = (
            "No 'add_header X-Frame-Options' directive found (not configured by default); "
            "configure e.g. 'add_header X-Frame-Options \"SAMEORIGIN\" always;' in server block(s)."
        )
    else:
        status = "FAIL"
        detail = (
            f"Found {len(invalid_headers)} of {len(findings)} 'X-Frame-Options' directive(s) with missing/invalid value; "
            "configure a valid policy such as 'add_header X-Frame-Options \"SAMEORIGIN\" always;'."
        )

    return {
        "rule_id": "CIS-5.3.1",
        "title": "Ensure X-Frame-Options header is configured and enabled",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.3 HTTP Response Headers",
        "profile_applicability": [
            "Level 1 - Webserver",
        ],
        "scope": "Config-Scannable (Partial)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir X-Frame-Options /etc/nginx",
        "scanned_files": files,
        "x_frame_options_directives": findings,
        "valid_directives": valid_headers,
        "invalid_directives": invalid_headers,
        "references": [
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
            "https://scotthelme.co.uk/hardening-your-http-response-headers/",
            "https://www.veracode.com/blog/2014/03/guidelines-for-setting-security-headers",
            "https://www.owasp.org/index.php/OWASP_Secure_Headers_Project",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_3_1_x_frame_options_enabled(), indent=2, ensure_ascii=False))