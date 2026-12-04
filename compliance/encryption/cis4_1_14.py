import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


PFS_KEYWORDS = ("ecdhe", "eecdh", "dhe", "edh")
NON_PFS_OR_WEAK_TOKENS = {
    "null",
    "anull",
    "enull",
    "exp",
    "export",
    "sslv2",
    "sslv3",
    "rc4",
    "rc2",
    "3des",
    "des",
    "idea",
    "seed",
    "md5",
    "anon",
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


def _analyze_pfs_ciphers(expr):
    tokens = [t.strip().strip('"').strip("'") for t in re.split(r"[:\s]+", str(expr or "").strip()) if t.strip()]
    pfs_items = []
    excluded_items = []
    non_pfs_or_flagged = []

    for tok in tokens:
        low = tok.lower()
        if low.startswith(("!", "-")):
            excluded_items.append(tok)
            continue

        clean = low.lstrip("!+@")
        if any(kw in clean for kw in PFS_KEYWORDS):
            pfs_items.append(tok)
            continue

        if clean in NON_PFS_OR_WEAK_TOKENS or any(
            re.search(rf"(^|[_-])({re.escape(w)})([_-]|$)", clean) for w in NON_PFS_OR_WEAK_TOKENS
        ):
            non_pfs_or_flagged.append(tok)
        else:
            # Misalnya 'ALL', 'HIGH', atau cipher non-ECDHE/DHE lain yang perlu ditinjau
            non_pfs_or_flagged.append(tok)

    return {
        "cipher_string": str(expr or "").strip(),
        "pfs_ciphers": pfs_items,
        "excluded_ciphers": excluded_items,
        "non_pfs_or_unverified_ciphers": non_pfs_or_flagged,
        "has_pfs_cipher": bool(pfs_items),
        "only_pfs_tokens_enabled": bool(pfs_items) and not non_pfs_or_flagged,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack
        ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

        if d in {"ssl_ciphers", "proxy_ssl_ciphers"} and args:
            expr = " ".join(args)
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                **_analyze_pfs_ciphers(expr),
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
    for m in re.finditer(r"\b(proxy_ssl_ciphers|ssl_ciphers)\s+([^;]+);", clean, re.IGNORECASE):
        d_name = m.group(1).lower()
        expr = m.group(2).strip()
        line_no = clean.count("\n", 0, m.start()) + 1
        findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": d_name,
            **_analyze_pfs_ciphers(expr),
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("directive"),
            item.get("cipher_string"),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_14_pfs_ciphers_only(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
    ssl_ciphers = [f for f in findings if f["directive"] == "ssl_ciphers"]
    proxy_ssl_ciphers = [f for f in findings if f["directive"] == "proxy_ssl_ciphers"]
    non_pfs_entries = [f for f in findings if not f.get("only_pfs_tokens_enabled")]

    if not files:
        detail = "No NGINX configuration files found; verify PFS cipher configuration manually."
    elif not findings:
        detail = (
            "No explicit 'ssl_ciphers' or 'proxy_ssl_ciphers' directive found; "
            "manually verify that only PFS ciphers (e.g., 'EECDH:EDH:!NULL:!SSLv2:!RC4:!aNULL:!3DES:!IDEA') are leveraged."
        )
    else:
        detail = (
            f"Found {len(findings)} cipher directive(s) ({len(non_pfs_entries)} with non-PFS/unverified tokens); "
            "manually verify that only ECDHE/EECDH and DHE/EDH PFS ciphers are enabled."
        )

    return {
        "rule_id": "CIS-4.1.14",
        "title": "Ensure only Perfect Forward Secrecy Ciphers are Leveraged",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 2 - Webserver",
            "Level 2 - Proxy",
            "Level 2 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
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
        "directives_needing_pfs_review": non_pfs_entries,
        "reference": "https://scotthelme.co.uk/perfect-forward-secrecy/",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_14_pfs_ciphers_only(), indent=2, ensure_ascii=False))