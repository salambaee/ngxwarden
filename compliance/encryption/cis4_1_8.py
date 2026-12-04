import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


MIN_HSTS_MAX_AGE = 15768000  # 6 bulan dalam detik sesuai CIS 4.1.8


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


def _parse_hsts_value(val_str):
    raw = str(val_str or "").strip().strip('"').strip("'")
    m = re.search(r"\bmax-age\s*=\s*(\d+)", raw, re.IGNORECASE)
    max_age = int(m.group(1)) if m else None
    has_subdomains = bool(re.search(r"\bincludesubdomains\b", raw, re.IGNORECASE))
    has_preload = bool(re.search(r"\bpreload\b", raw, re.IGNORECASE))
    max_age_ok = max_age is not None and max_age >= MIN_HSTS_MAX_AGE

    return {
        "header_value": raw,
        "max_age_seconds": max_age,
        "min_required_max_age_seconds": MIN_HSTS_MAX_AGE,
        "max_age_sufficient": max_age_ok,
        "include_subdomains": has_subdomains,
        "preload": has_preload,
        "compliant": max_age_ok,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack
        ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

        if d == "add_header" and len(args) >= 2:
            hdr_name = str(args[0]).strip('"').strip("'").lower()
            if hdr_name == "strict-transport-security":
                val_str = str(args[1]).strip('"').strip("'")
                has_always = any(str(a).strip('"').strip("'").lower() == "always" for a in args[2:])
                parsed = _parse_hsts_value(val_str)
                findings.append({
                    "file": file_path,
                    "line": stmt.get("line"),
                    "context": ctx_label,
                    "header_name": args[0].strip('"').strip("'"),
                    "always_flag": has_always,
                    **parsed,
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
        if len(tokens) >= 2 and tokens[0].strip('"').strip("'").lower() == "strict-transport-security":
            # Gabungkan nilai header bila terpecah kutip/spasi sebelum flag 'always'
            rest = m.group(1).strip()[len(tokens[0]) :].strip()
            has_always = bool(re.search(r"\balways\s*$", rest, re.IGNORECASE))
            val_part = re.sub(r"\s+always\s*$", "", rest, flags=re.IGNORECASE).strip()
            line_no = clean.count("\n", 0, m.start()) + 1
            parsed = _parse_hsts_value(val_part)
            findings.append({
                "file": fpath,
                "line": line_no,
                "context": "unknown",
                "header_name": tokens[0].strip('"').strip("'"),
                "always_flag": has_always,
                **parsed,
            })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("header_value"),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_8_hsts_enabled(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
    compliant_headers = [f for f in findings if f.get("compliant")]
    non_compliant_headers = [f for f in findings if not f.get("compliant")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify Strict-Transport-Security header manually."
    elif compliant_headers and not non_compliant_headers:
        status = "PASS"
        detail = (
            f"HSTS is enabled with max-age >= {MIN_HSTS_MAX_AGE}s "
            f"({len(compliant_headers)} compliant 'Strict-Transport-Security' header(s) found)."
        )
    elif not findings:
        status = "FAIL"
        detail = (
            "No 'Strict-Transport-Security' header found; configure "
            "'add_header Strict-Transport-Security \"max-age=15768000;\" always;'."
        )
    else:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant_headers)} of {len(findings)} 'Strict-Transport-Security' header(s) "
            f"with max-age below {MIN_HSTS_MAX_AGE}s or missing valid max-age."
        )

    return {
        "rule_id": "CIS-4.1.8",
        "title": "Ensure HTTP Strict Transport Security (HSTS) is enabled",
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
        "audit_command": "grep -ir Strict-Transport-Security /etc/nginx",
        "scanned_files": files,
        "hsts_headers": findings,
        "compliant_hsts_headers": compliant_headers,
        "non_compliant_hsts_headers": non_compliant_headers,
        "references": [
            "https://www.globalsign.com/en/blog/what-is-hsts-and-how-do-i-use-it/",
            "https://mozilla.github.io/server-side-tls/ssl-config-generator/",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security#Preloading_Strict_Transport_Security",
            "https://hstspreload.org",
            "https://tools.ietf.org/html/rfc6797",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_8_hsts_enabled(), indent=2, ensure_ascii=False))