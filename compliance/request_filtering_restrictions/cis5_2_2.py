import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


MAX_RECOMMENDED_BODY_BYTES = 100 * 1024  # 102400 bytes (100K sesuai contoh remediasi CIS 5.2.2; default NGINX: 1m)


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


def _parse_size_bytes(raw_val):
    s = str(raw_val or "").strip().strip('"').strip("'")
    if not s:
        return None
    multipliers = {
        "": 1,
        "k": 1024,
        "m": 1024 ** 2,
        "g": 1024 ** 3,
    }
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([kmg])?", s, re.IGNORECASE)
    if not m:
        return None
    num = float(m.group(1))
    unit = (m.group(2) or "").lower()
    val_bytes = num * multipliers[unit]
    return int(val_bytes) if val_bytes.is_integer() else val_bytes


def _scan_ast(stmt_list, file_path, ctx_stack, findings, max_bytes):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack
        ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

        if d == "client_max_body_size" and args:
            raw_val = args[0]
            size_bytes = _parse_size_bytes(raw_val)
            # 0 pada NGINX berarti menonaktifkan pengecekan ukuran body (tidak aman untuk mitigasi overflow/abuse)
            is_valid = size_bytes is not None and size_bytes > 0 and size_bytes <= max_bytes
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                "raw_value": raw_val,
                "size_bytes": size_bytes,
                "max_allowed_bytes": max_bytes,
                "unlimited_disabled": size_bytes == 0,
                "compliant": is_valid,
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, findings, max_bytes)


def _scan_fallback(fpath, max_bytes):
    findings = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return findings

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\bclient_max_body_size\s+([^;]+);", clean, re.IGNORECASE):
        raw_val = m.group(1).strip().strip('"').strip("'")
        size_bytes = _parse_size_bytes(raw_val)
        is_valid = size_bytes is not None and size_bytes > 0 and size_bytes <= max_bytes
        line_no = clean.count("\n", 0, m.start()) + 1
        findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": "client_max_body_size",
            "raw_value": raw_val,
            "size_bytes": size_bytes,
            "max_allowed_bytes": max_bytes,
            "unlimited_disabled": size_bytes == 0,
            "compliant": is_valid,
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("raw_value"),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_5_2_2_max_request_body_size(
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
    max_bytes=MAX_RECOMMENDED_BODY_BYTES,
):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    findings = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), [], findings, max_bytes)
        else:
            findings.extend(_scan_fallback(fp, max_bytes))

    findings = _dedup_findings(findings)
    compliant_items = [f for f in findings if f.get("compliant")]
    non_compliant_items = [f for f in findings if not f.get("compliant")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify 'client_max_body_size' manually."
    elif compliant_items and not non_compliant_items:
        status = "PASS"
        detail = (
            f"Maximum request body size is configured within <= {max_bytes} bytes "
            f"({len(compliant_items)} compliant 'client_max_body_size' directive(s) found)."
        )
    elif not findings:
        status = "FAIL"
        detail = (
            "No explicit 'client_max_body_size' directive found (NGINX default is '1m'); "
            "configure 'client_max_body_size 100K;' (or an appropriate limit) in http or server block."
        )
    else:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant_items)} of {len(findings)} 'client_max_body_size' directive(s) "
            f"exceeding {max_bytes} bytes, set to unlimited (0), or invalid; "
            "configure 'client_max_body_size 100K;' (or a suitable application-specific limit)."
        )

    return {
        "rule_id": "CIS-5.2.2",
        "title": "Ensure the maximum request body size is set correctly",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.2 Request Limits",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir client_max_body_size /etc/nginx",
        "scanned_files": files,
        "client_max_body_size_directives": findings,
        "compliant_directives": compliant_items,
        "non_compliant_directives": non_compliant_items,
        "references": [
            "https://www.cyberciti.biz/tips/linux-unix-bsd-nginx-webserver-security.html",
            "http://nginx.org/en/docs/http/ngx_http_core_module.html#client_body_temp_path",
            "https://www.acunetix.com/blog/articles/nginx-server-security-hardening-configuration-1/",
            "https://www.tecmint.com/nginx-web-server-security-hardening-and-performance-tips/",
            "http://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_2_2_max_request_body_size(), indent=2, ensure_ascii=False))