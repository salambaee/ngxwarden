import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


REQUIRED_HEADERS = ("x-powered-by", "server")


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


def _inspect_location_block(block_stmts):
    has_proxy_pass = False
    hidden_headers = []

    def _walk(stmts):
        nonlocal has_proxy_pass
        for s in stmts:
            d = (s.get("directive") or "").lower()
            args = [str(a).strip('"').strip("'").lower() for a in (s.get("args") or [])]
            if d == "proxy_pass":
                has_proxy_pass = True
            elif d == "proxy_hide_header" and args:
                hdr = args[0]
                if hdr not in hidden_headers:
                    hidden_headers.append(hdr)
            if isinstance(s.get("block"), list):
                _walk(s["block"])

    _walk(block_stmts or [])
    missing = [h for h in REQUIRED_HEADERS if h not in hidden_headers]
    return has_proxy_pass, hidden_headers, missing


def _scan_ast(stmt_list, file_path, location_findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        if d == "location":
            has_proxy, hidden, missing = _inspect_location_block(stmt.get("block"))
            location_findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "location_args": args,
                "has_proxy_pass": has_proxy,
                "hidden_headers": hidden,
                "missing_headers": missing,
                "compliant": len(missing) == 0,
            })
        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, location_findings)


def _scan_fallback(fpath):
    findings = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return findings

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\blocation\s+([^{]+)\{", clean):
        loc_args = m.group(1).strip().split()
        start = m.end()
        depth, i = 1, start
        while i < len(clean) and depth > 0:
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
            i += 1
        body = clean[start:i - 1]
        has_proxy = bool(re.search(r"\bproxy_pass\b", body, re.IGNORECASE))
        hidden = []
        for hm in re.finditer(r"\bproxy_hide_header\s+([^;]+);", body, re.IGNORECASE):
            hdr = hm.group(1).strip().strip('"').strip("'").lower()
            if hdr and hdr not in hidden:
                hidden.append(hdr)
        missing = [h for h in REQUIRED_HEADERS if h not in hidden]
        findings.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "location_args": loc_args,
            "has_proxy_pass": has_proxy,
            "hidden_headers": hidden,
            "missing_headers": missing,
            "compliant": len(missing) == 0,
        })
    return findings


def _dedup_findings(items):
    unique = []
    seen = set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            tuple(item.get("location_args") or []),
        )
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def cis2_5_4(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    findings = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), findings)
        else:
            findings.extend(_scan_fallback(fp))

    findings = _dedup_findings(findings)
    proxy_locations = [f for f in findings if f["has_proxy_pass"]]
    non_compliant_proxy = [f for f in proxy_locations if not f["compliant"]]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not proxy_locations:
        status = "FAIL"
        detail = (
            "No reverse proxy location block ('proxy_pass') with 'proxy_hide_header X-Powered-By;' "
            "and 'proxy_hide_header Server;' found."
        )
    elif not non_compliant_proxy:
        status = "PASS"
        detail = (
            f"All {len(proxy_locations)} reverse proxy location block(s) hide both "
            "X-Powered-By and Server headers."
        )
    else:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant_proxy)} reverse proxy location block(s) missing "
            "'proxy_hide_header X-Powered-By;' and/or 'proxy_hide_header Server;'."
        )

    return {
        "rule_id": "CIS-2.5.4",
        "title": "Ensure the NGINX reverse proxy does not enable information disclosure",
        "category": "Basic Configuration",
        "profile_applicability": [
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep proxy_hide_header /etc/nginx/nginx.conf",
        "scanned_files": files,
        "proxy_location_count": len(proxy_locations),
        "non_compliant_proxy_locations": non_compliant_proxy,
        "all_location_findings": findings,
        "reference": "http://nginx.org/en/docs/http/ngx_http_proxy_module.html",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis2_5_4(), indent=2, ensure_ascii=False))