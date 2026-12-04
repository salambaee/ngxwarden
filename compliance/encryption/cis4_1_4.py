import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


ALLOWED_PROTOCOLS = {"tlsv1.2", "tlsv1.3"}
LEGACY_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}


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


def _normalize_proto_name(p):
    low = str(p).strip().strip('"').strip("'").lower()
    if low == "tls1":
        return "tlsv1"
    if low == "tls1_1":
        return "tlsv1.1"
    if low == "tls1_2":
        return "tlsv1.2"
    if low == "tls1_3":
        return "tlsv1.3"
    return low


def _evaluate_protocol_directive(directive_name, args, file_path, line_no, ctx_stack):
    protocols = [_normalize_proto_name(a) for a in (args or []) if str(a).strip()]
    legacy_found = [p for p in protocols if p in LEGACY_PROTOCOLS]
    unknown_found = [p for p in protocols if p not in ALLOWED_PROTOCOLS and p not in LEGACY_PROTOCOLS]
    modern_found = [p for p in protocols if p in ALLOWED_PROTOCOLS]
    compliant = bool(protocols) and not legacy_found and not unknown_found

    return {
        "file": file_path,
        "line": line_no,
        "context": " -> ".join(ctx_stack) if ctx_stack else "root",
        "directive": directive_name,
        "protocols": protocols,
        "modern_protocols": modern_found,
        "legacy_protocols": legacy_found,
        "unknown_protocols": unknown_found,
        "compliant": compliant,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d in {"ssl_protocols", "proxy_ssl_protocols"} and args:
            findings.append(
                _evaluate_protocol_directive(d, args, file_path, stmt.get("line"), ctx_stack)
            )

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, findings)


def _scan_fallback(fpath):
    findings = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return findings

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\b(proxy_ssl_protocols|ssl_protocols)\s+([^;]+);", clean, re.IGNORECASE):
        d_name = m.group(1).lower()
        args = m.group(2).strip().split()
        line_no = clean.count("\n", 0, m.start()) + 1
        findings.append(
            _evaluate_protocol_directive(d_name, args, fpath, line_no, [])
        )
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("directive"),
            tuple(item.get("protocols") or []),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_4_modern_tls_protocols(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
    ssl_proto_entries = [f for f in findings if f["directive"] == "ssl_protocols"]
    proxy_ssl_proto_entries = [f for f in findings if f["directive"] == "proxy_ssl_protocols"]
    non_compliant = [f for f in findings if not f["compliant"]]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify TLS protocol directives manually."
    elif not findings:
        status = "FAIL"
        detail = (
            "No 'ssl_protocols' or 'proxy_ssl_protocols' directive found; "
            "configure 'ssl_protocols TLSv1.2 TLSv1.3;' (and 'proxy_ssl_protocols TLSv1.2 TLSv1.3;' if proxying TLS upstreams)."
        )
    elif non_compliant:
        detail = (
            f"Found {len(non_compliant)} of {len(findings)} TLS protocol directive(s) that are not strictly modern "
            "(TLSv1.2 / TLSv1.3)."
        )
    else:
        status = "PASS"
        detail = f"All {len(findings)} TLS protocol directive(s) use only modern TLS protocols (TLSv1.2 / TLSv1.3)."

    return {
        "rule_id": "CIS-4.1.4",
        "title": "Ensure only modern TLS protocols are used",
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
        "audit_command": "grep -ir ssl_protocol /etc/nginx",
        "scanned_files": files,
        "ssl_protocols_found": ssl_proto_entries,
        "proxy_ssl_protocols_found": proxy_ssl_proto_entries,
        "non_compliant_directives": non_compliant,
        "references": [
            "https://webkit.org/blog/8462/deprecation-of-legacy-tls-1-0-and-1-1-versions/",
            "https://www.cloudflare.com/learning/ssl/why-use-tls-1.3/",
            "https://tools.ietf.org/html/rfc8446",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_4_modern_tls_protocols(), indent=2, ensure_ascii=False))