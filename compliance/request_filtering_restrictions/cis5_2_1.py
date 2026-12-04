import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


MAX_RECOMMENDED_TIMEOUT_SECONDS = 10  # Contoh standar remediasi CIS 5.2.1 (default NGINX: 60s)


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


def _parse_seconds(raw_val):
    s = str(raw_val or "").strip().strip('"').strip("'").lower()
    if not s:
        return None
    multipliers = {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h|d)?", s)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2) or "s"
    sec = num * multipliers[unit]
    return int(sec) if sec.is_integer() else sec


def _scan_ast(stmt_list, file_path, ctx_stack, findings, max_seconds):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack
        ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

        if d in {"client_header_timeout", "client_body_timeout"} and args:
            raw_val = args[0]
            sec = _parse_seconds(raw_val)
            is_valid = sec is not None and sec > 0 and sec <= max_seconds
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                "raw_value": raw_val,
                "seconds": sec,
                "max_allowed_seconds": max_seconds,
                "compliant": is_valid,
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, findings, max_seconds)


def _scan_fallback(fpath, max_seconds):
    findings = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return findings

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(
        r"\b(client_header_timeout|client_body_timeout)\s+([^;]+);",
        clean,
        re.IGNORECASE,
    ):
        d_name = m.group(1).lower()
        raw_val = m.group(2).strip().strip('"').strip("'")
        sec = _parse_seconds(raw_val)
        is_valid = sec is not None and sec > 0 and sec <= max_seconds
        line_no = clean.count("\n", 0, m.start()) + 1
        findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": d_name,
            "raw_value": raw_val,
            "seconds": sec,
            "max_allowed_seconds": max_seconds,
            "compliant": is_valid,
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("directive"),
            item.get("raw_value"),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_5_2_1_client_header_body_timeouts(
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
    max_seconds=MAX_RECOMMENDED_TIMEOUT_SECONDS,
):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    findings = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), [], findings, max_seconds)
        else:
            findings.extend(_scan_fallback(fp, max_seconds))

    findings = _dedup_findings(findings)
    header_ok = [
        f for f in findings if f["directive"] == "client_header_timeout" and f.get("compliant")
    ]
    body_ok = [
        f for f in findings if f["directive"] == "client_body_timeout" and f.get("compliant")
    ]
    non_compliant = [f for f in findings if not f.get("compliant")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = (
            "No NGINX configuration files found; verify 'client_header_timeout' "
            "and 'client_body_timeout' manually."
        )
    elif header_ok and body_ok and not non_compliant:
        status = "PASS"
        detail = (
            f"Client header and body timeouts are configured within <= {max_seconds}s "
            f"({len(header_ok)} 'client_header_timeout' and {len(body_ok)} 'client_body_timeout' directive(s))."
        )
    else:
        issues = []
        if not header_ok:
            issues.append(f"'client_header_timeout' (<= {max_seconds}s) not found")
        if not body_ok:
            issues.append(f"'client_body_timeout' (<= {max_seconds}s) not found")
        if non_compliant:
            issues.append(
                f"{len(non_compliant)} timeout directive(s) exceed {max_seconds}s or have invalid values"
            )
        status = "FAIL"
        detail = (
            "Client timeout check failed (" + "; ".join(issues) + "); "
            f"configure 'client_header_timeout {max_seconds};' and 'client_body_timeout {max_seconds};'."
        )

    return {
        "rule_id": "CIS-5.2.1",
        "title": "Ensure timeout values for reading the client header and body are set correctly",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.2 Request Timeouts",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir timeout /etc/nginx",
        "scanned_files": files,
        "timeout_directives": findings,
        "compliant_header_timeouts": header_ok,
        "compliant_body_timeouts": body_ok,
        "non_compliant_directives": non_compliant,
        "references": [
            "https://www.owasp.org/index.php/SCG_WS_nginx",
            "https://blog.qualys.com/securitylabs/2011/11/02/how-to-protect-against-slow-http-attacks",
            "http://nginx.org/en/docs/http/ngx_http_core_module.html#client_header_timeout",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_2_1_client_header_body_timeouts(), indent=2, ensure_ascii=False))