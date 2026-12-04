import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


WEAK_CIPHER_TOKENS = {
    "exp",
    "export",
    "null",
    "anull",
    "enull",
    "adh",
    "aecdh",
    "low",
    "md5",
    "rc4",
    "rc2",
    "idea",
    "seed",
    "des",
    "3des",
    "sslv2",
    "sslv3",
}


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


def _analyze_cipher_expr(expr):
    raw_items = [p.strip().strip('"').strip("'") for p in re.split(r"[:\s]+", str(expr or "").strip()) if p.strip()]
    enabled_tokens = []
    excluded_tokens = []
    flagged_weak = []

    for tok in raw_items:
        low = tok.lower()
        is_negated = low.startswith(("!", "-"))
        clean_tok = low.lstrip("!-!+@")
        if is_negated:
            excluded_tokens.append(tok)
            continue
        enabled_tokens.append(tok)
        for weak in WEAK_CIPHER_TOKENS:
            if clean_tok == weak or re.search(rf"(^|[_-])({re.escape(weak)})([_-]|$)", clean_tok):
                flagged_weak.append(tok)
                break

    return {
        "cipher_string": str(expr or "").strip(),
        "enabled_items": enabled_tokens,
        "excluded_items": excluded_tokens,
        "potentially_weak_items": flagged_weak,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, cipher_findings, prefer_findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack
        ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

        if d in {"ssl_ciphers", "proxy_ssl_ciphers"} and args:
            expr = " ".join(args)
            cipher_findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                **_analyze_cipher_expr(expr),
            })
        elif d == "ssl_prefer_server_ciphers" and args:
            val = str(args[0]).strip('"').strip("'").lower()
            prefer_findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                "value": val,
                "enabled": val == "on",
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, cipher_findings, prefer_findings)


def _scan_fallback(fpath):
    cipher_findings, prefer_findings = [], []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return cipher_findings, prefer_findings

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\b(proxy_ssl_ciphers|ssl_ciphers)\s+([^;]+);", clean, re.IGNORECASE):
        d_name = m.group(1).lower()
        expr = m.group(2).strip()
        line_no = clean.count("\n", 0, m.start()) + 1
        cipher_findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": d_name,
            **_analyze_cipher_expr(expr),
        })

    for pm in re.finditer(r"\bssl_prefer_server_ciphers\s+([^;]+);", clean, re.IGNORECASE):
        val = pm.group(1).strip().strip('"').strip("'").lower()
        line_no = clean.count("\n", 0, pm.start()) + 1
        prefer_findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": "ssl_prefer_server_ciphers",
            "value": val,
            "enabled": val == "on",
        })

    return cipher_findings, prefer_findings


def _dedup(items, key_fields):
    out, seen = [], set()
    for item in items:
        key = tuple(item.get(k) for k in key_fields)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_5_disable_weak_ciphers(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    cipher_findings, prefer_findings = [], []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(
                    cfg.get("parsed", []),
                    cfg.get("file", fp),
                    [],
                    cipher_findings,
                    prefer_findings,
                )
        else:
            cf, pf = _scan_fallback(fp)
            cipher_findings.extend(cf)
            prefer_findings.extend(pf)

    cipher_findings = _dedup(cipher_findings, ("file", "line", "directive", "cipher_string"))
    prefer_findings = _dedup(prefer_findings, ("file", "line", "directive", "value"))

    ssl_ciphers = [c for c in cipher_findings if c["directive"] == "ssl_ciphers"]
    proxy_ssl_ciphers = [c for c in cipher_findings if c["directive"] == "proxy_ssl_ciphers"]
    weak_entries = [c for c in cipher_findings if c["potentially_weak_items"]]

    if not files:
        detail = "No NGINX configuration files found; verify TLS cipher configuration manually."
    elif not cipher_findings:
        detail = (
            "No explicit 'ssl_ciphers' or 'proxy_ssl_ciphers' directive found (NGINX/OpenSSL default applies); "
            "manually verify cipher suites and 'ssl_prefer_server_ciphers' against organizational policy."
        )
    else:
        detail = (
            f"Found {len(cipher_findings)} cipher directive(s) ({len(weak_entries)} with potentially weak cipher token(s)) "
            f"and {len(prefer_findings)} 'ssl_prefer_server_ciphers' directive(s); "
            "manually verify cipher suites and upstream/client compatibility against organizational policy."
        )

    return {
        "rule_id": "CIS-4.1.5",
        "title": "Disable weak ciphers",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (None / OS & Policy Context)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_commands": [
            "grep -ir ssl_ciphers /etc/nginx/",
            "grep -ir proxy_ssl_ciphers /etc/nginx",
        ],
        "scanned_files": files,
        "ssl_ciphers_found": ssl_ciphers,
        "proxy_ssl_ciphers_found": proxy_ssl_ciphers,
        "ssl_prefer_server_ciphers_found": prefer_findings,
        "directives_with_potentially_weak_ciphers": weak_entries,
        "references": [
            "https://ssllabs.com",
            "https://mozilla.github.io/server-side-tls/ssl-config-generator/",
            "http://nginx.org/en/docs/http/ngx_http_ssl_module.html",
            "https://www.acunetix.com/blog/articles/tls-vulnerabilities-attacks-final-part/",
            "https://www.gracefulsecurity.com/tls-ssl-vulnerabilities/",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_5_disable_weak_ciphers(), indent=2, ensure_ascii=False))