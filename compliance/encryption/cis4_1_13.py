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


def _block_has_redirect(stmts):
    for s in stmts or []:
        d = (s.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (s.get("args") or [])]
        if d == "return" and args and args[0] in {"301", "302", "307", "308"}:
            return True
        if d == "rewrite" and any(str(a).lower() in {"redirect", "permanent"} for a in args):
            return True
        if isinstance(s.get("block"), list) and _block_has_redirect(s["block"]):
            return True
    return False


def _block_has_http2_directive(stmts):
    for s in stmts or []:
        d = (s.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'").lower() for a in (s.get("args") or [])]
        if d == "http2" and args and args[0] == "on":
            return True
        if isinstance(s.get("block"), list) and _block_has_http2_directive(s["block"]):
            return True
    return False


def _scan_ast(stmt_list, file_path, ctx_stack, findings, global_http2_on):
    local_http2_on = global_http2_on or _block_has_http2_directive(stmt_list)

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack
        ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

        if d == "listen" and args:
            lower_args = [a.lower() for a in args]
            has_ssl = "ssl" in lower_args
            has_http2_param = "http2" in lower_args
            is_redirect_server = (ctx_stack and ctx_stack[-1] == "server") and _block_has_redirect(
                [s for s in stmt_list if s is not stmt]
            )
            http2_enabled = has_http2_param or local_http2_on
            # Sesuai CIS 4.1.13: port/server yang bukan sekadar redirect ke port lain perlu http2
            requires_http2 = not is_redirect_server
            compliant = (not requires_http2) or http2_enabled

            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "listen_args": args,
                "has_ssl": has_ssl,
                "has_http2_param": has_http2_param,
                "http2_enabled": http2_enabled,
                "is_redirect_server": is_redirect_server,
                "requires_http2": requires_http2,
                "compliant": compliant,
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, findings, local_http2_on)


def _scan_fallback(fpath):
    findings = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return findings

    clean = re.sub(r"#.*", "", text)
    global_http2 = bool(re.search(r"\bhttp2\s+on\s*;", clean, re.IGNORECASE))
    for m in re.finditer(r"\blisten\s+([^;]+);", clean, re.IGNORECASE):
        args = m.group(1).strip().split()
        lower_args = [a.lower() for a in args]
        has_ssl = "ssl" in lower_args
        has_http2_param = "http2" in lower_args
        http2_enabled = has_http2_param or global_http2
        line_no = clean.count("\n", 0, m.start()) + 1
        findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "listen_args": args,
            "has_ssl": has_ssl,
            "has_http2_param": has_http2_param,
            "http2_enabled": http2_enabled,
            "is_redirect_server": False,
            "requires_http2": True,
            "compliant": http2_enabled,
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            tuple(item.get("listen_args") or []),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_13_http2_enabled(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    findings = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), [], findings, False)
        else:
            findings.extend(_scan_fallback(fp))

    findings = _dedup_findings(findings)
    http2_enabled_entries = [f for f in findings if f.get("http2_enabled")]
    non_compliant = [f for f in findings if not f.get("compliant")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify HTTP/2.0 ('http2') configuration manually."
    elif not findings:
        status = "FAIL"
        detail = (
            "No 'listen' directives or 'http2' configuration found; "
            "configure listening ports with 'http2' (e.g., 'listen 443 ssl http2;')."
        )
    elif non_compliant:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant)} of {len(findings)} non-redirect 'listen' directive(s) "
            "without HTTP/2.0 ('http2') enabled."
        )
    else:
        status = "PASS"
        detail = (
            f"All required listening ports have HTTP/2.0 enabled "
            f"({len(http2_enabled_entries)} 'http2'-enabled directive(s) found)."
        )

    return {
        "rule_id": "CIS-4.1.13",
        "title": "Ensure HTTP/2.0 is used",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 2 - Webserver",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir http2 /etc/nginx",
        "scanned_files": files,
        "listen_directives": findings,
        "http2_enabled_count": len(http2_enabled_entries),
        "non_compliant_directives": non_compliant,
        "references": [
            "https://mozilla.github.io/server-side-tls/ssl-config-generator/",
            "https://http2.github.io/",
            "https://www.nginx.com/blog/nginx-updates-mitigate-august-2019-http-2-vulnerabilities/",
            "http://nginx.org/en/security_advisories.html",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_13_http2_enabled(), indent=2, ensure_ascii=False))