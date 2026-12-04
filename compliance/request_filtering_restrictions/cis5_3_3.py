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


def _evaluate_csp_args(args):
    cleaned = [str(a).strip('"').strip("'") for a in (args or [])]
    if len(cleaned) < 2:
        return {
            "raw_args": cleaned,
            "policy_value": None,
            "directives_found": [],
            "has_default_src": False,
            "has_always": False,
            "has_policy": False,
        }

    policy_val = cleaned[1].strip()
    extra_params = [p.lower() for p in cleaned[2:]]
    has_always = "always" in extra_params

    # Pisahkan direktif CSP berdasarkan ';' bila ada
    raw_parts = [part.strip() for part in policy_val.split(";") if part.strip()]
    directives = []
    for part in raw_parts:
        d_name = part.split()[0].lower()
        if d_name not in directives:
            directives.append(d_name)

    return {
        "raw_args": cleaned,
        "policy_value": policy_val,
        "directives_found": directives,
        "has_default_src": "default-src" in directives,
        "has_always": has_always,
        "has_policy": bool(policy_val),
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "add_header" and len(args) >= 1:
            header_name = str(args[0]).strip('"').strip("'")
            if header_name.lower() == "content-security-policy":
                findings.append({
                    "file": file_path,
                    "line": stmt.get("line"),
                    "context": ctx_label,
                    "directive": d,
                    "header_name": header_name,
                    **_evaluate_csp_args(args),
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
        if header_name.lower() == "content-security-policy":
            line_no = clean.count("\n", 0, m.start()) + 1
            findings.append({
                "file": fpath,
                "line": line_no,
                "context": "unknown",
                "directive": "add_header",
                "header_name": header_name,
                **_evaluate_csp_args(tokens),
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


def check_cis_5_3_3_csp_enabled_and_configured(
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
    configured_csp = [f for f in findings if f.get("has_policy")]

    if not files:
        detail = (
            "No NGINX configuration files found; manually verify 'Content-Security-Policy' header configuration."
        )
    elif not configured_csp:
        detail = (
            "No 'add_header Content-Security-Policy' directive found (not enabled by default); "
            "manually configure and validate a CSP tailored to your application (e.g., "
            "'add_header Content-Security-Policy \"default-src \\'self\\'\" always;') across server blocks."
        )
    else:
        detail = (
            f"Found {len(configured_csp)} 'Content-Security-Policy' directive(s); "
            "manually verify that directives, allowed origins, and 'always' usage match application needs without blocking legitimate resources."
        )

    return {
        "rule_id": "CIS-5.3.3",
        "title": "Ensure that Content Security Policy (CSP) is enabled and configured properly",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.3 HTTP Response Headers",
        "profile_applicability": [
            "Level 2 - Webserver",
        ],
        "scope": "Config-Scannable (Manual Policy Review)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_command": "grep -ir Content-Security-Policy /etc/nginx",
        "scanned_files": files,
        "csp_directives": findings,
        "references": [
            "https://scotthelme.co.uk/hardening-your-http-response-headers/",
            "https://www.owasp.org/index.php/OWASP_Secure_Headers_Project",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
            "https://www.w3.org/TR/CSP3/",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_3_3_csp_enabled_and_configured(), indent=2, ensure_ascii=False))