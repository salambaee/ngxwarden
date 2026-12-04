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
    ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "limit_except" and args:
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "mechanism": "limit_except",
                "allowed_methods": [a.upper() for a in args],
                "raw_args": args,
            })
        elif d == "if" and args and "$request_method" in " ".join(args):
            cond_expr = " ".join(args)
            methods = re.findall(r"\b(GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS|TRACE|CONNECT)\b", cond_expr, re.IGNORECASE)
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "mechanism": "if_request_method",
                "condition": cond_expr,
                "referenced_methods": sorted({m.upper() for m in methods}),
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
    for m in re.finditer(r"\blimit_except\s+([^{;]+)", clean, re.IGNORECASE):
        args = m.group(1).strip().split()
        findings.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "context": "unknown",
            "mechanism": "limit_except",
            "allowed_methods": [a.upper() for a in args],
            "raw_args": args,
        })

    for m in re.finditer(r"\bif\s*\(([^)]*\$request_method[^)]*)\)", clean, re.IGNORECASE):
        cond_expr = f"({m.group(1).strip()})"
        methods = re.findall(r"\b(GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS|TRACE|CONNECT)\b", cond_expr, re.IGNORECASE)
        findings.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "context": "unknown",
            "mechanism": "if_request_method",
            "condition": cond_expr,
            "referenced_methods": sorted({x.upper() for x in methods}),
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("mechanism"),
            json.dumps(item, sort_keys=True),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_5_1_2_approved_http_methods(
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

    if not files:
        detail = "No NGINX configuration files found; verify allowed HTTP methods manually."
    elif not findings:
        detail = (
            "No explicit 'limit_except' or '$request_method' restriction found (all methods allowed by default); "
            "manually verify which HTTP verbs are required and test disallowed methods (e.g., DELETE vs. GET) on the target endpoint."
        )
    else:
        detail = (
            f"Found {len(findings)} HTTP method restriction directive(s) ('limit_except' / '$request_method'); "
            "manually verify that only approved HTTP methods per application/endpoint are permitted and test unsupported verbs."
        )

    return {
        "rule_id": "CIS-5.1.2",
        "title": "Ensure only approved HTTP methods are allowed",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.1 Request Filtering",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Non-Config-Scannable (Manual Verification)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_steps": [
            "Test disallowed HTTP methods (e.g., curl -X DELETE) against allowed methods (e.g., curl -X GET) on target paths",
            "Verify 'limit_except' or '$request_method' rules in server/location blocks match required application verbs",
        ],
        "scanned_files": files,
        "method_restriction_directives": findings,
        "references": [
            "https://www.acunetix.com/blog/articles/nginx-server-security-hardening-configuration-1/",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_1_2_approved_http_methods(), indent=2, ensure_ascii=False))