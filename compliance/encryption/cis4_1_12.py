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

        if d == "ssl_session_tickets" and args:
            val = args[0].lower()
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                "value": val,
                "is_off": val == "off",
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
    for m in re.finditer(r"\bssl_session_tickets\s+([^;]+);", clean, re.IGNORECASE):
        val = m.group(1).strip().strip('"').strip("'").lower()
        line_no = clean.count("\n", 0, m.start()) + 1
        findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": "ssl_session_tickets",
            "value": val,
            "is_off": val == "off",
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("value"),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_12_session_resumption_disabled(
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
    tickets_off = [f for f in findings if f.get("is_off")]
    tickets_not_off = [f for f in findings if not f.get("is_off")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify 'ssl_session_tickets off;' manually."
    elif tickets_off and not tickets_not_off:
        status = "PASS"
        detail = (
            f"Session tickets disabled ({len(tickets_off)} 'ssl_session_tickets off' directive(s) found)."
        )
    elif not findings:
        status = "FAIL"
        detail = (
            "No 'ssl_session_tickets off;' directive found; "
            "configure 'ssl_session_tickets off;' in server block(s) to support perfect forward secrecy."
        )
    else:
        status = "FAIL"
        detail = (
            f"Found {len(tickets_not_off)} of {len(findings)} 'ssl_session_tickets' directive(s) "
            "not set to 'off'; configure 'ssl_session_tickets off;'."
        )

    return {
        "rule_id": "CIS-4.1.12",
        "title": "Ensure session resumption is disabled to enable perfect forward security",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 2 - Webserver",
            "Level 2 - Proxy",
            "Level 2 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir ssl_session_tickets /etc/nginx",
        "scanned_files": files,
        "ssl_session_tickets_directives": findings,
        "ssl_session_tickets_off_count": len(tickets_off),
        "non_compliant_directives": tickets_not_off,
        "references": [
            "https://www.imperialviolet.org/2013/06/27/botchingpfs.html",
            "https://scotthelme.co.uk/perfect-forward-secrecy/",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_12_session_resumption_disabled(), indent=2, ensure_ascii=False))