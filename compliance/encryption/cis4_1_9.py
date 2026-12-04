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


def _resolve_path(raw_path, base_dir):
    if not raw_path:
        return None
    if os.path.isabs(raw_path):
        return os.path.abspath(raw_path)
    cand_nginx = os.path.abspath(os.path.join("/etc/nginx", raw_path))
    if os.path.exists(cand_nginx):
        return cand_nginx
    return os.path.abspath(os.path.join(base_dir, raw_path))


def _inspect_proxy_location(block_stmts, base_dir):
    has_proxy_pass = False
    proxy_pass_targets = []
    proxy_ssl_certs = []
    proxy_ssl_keys = []

    def _walk(stmts):
        nonlocal has_proxy_pass
        for s in stmts:
            d = (s.get("directive") or "").lower()
            args = [str(a).strip('"').strip("'") for a in (s.get("args") or [])]

            if d == "proxy_pass":
                has_proxy_pass = True
                if args:
                    proxy_pass_targets.append(args[0])
            elif d == "proxy_ssl_certificate" and args:
                res = _resolve_path(args[0], base_dir)
                proxy_ssl_certs.append({
                    "configured_path": args[0],
                    "resolved_path": res,
                    "exists": bool(res and os.path.isfile(res)),
                })
            elif d == "proxy_ssl_certificate_key" and args:
                res = _resolve_path(args[0], base_dir)
                proxy_ssl_keys.append({
                    "configured_path": args[0],
                    "resolved_path": res,
                    "exists": bool(res and os.path.isfile(res)),
                })

            if isinstance(s.get("block"), list):
                _walk(s["block"])

    _walk(block_stmts or [])
    certs_ok = bool(proxy_ssl_certs) and all(c["exists"] for c in proxy_ssl_certs)
    keys_ok = bool(proxy_ssl_keys) and all(k["exists"] for k in proxy_ssl_keys)
    compliant = has_proxy_pass and certs_ok and keys_ok

    return {
        "has_proxy_pass": has_proxy_pass,
        "proxy_pass_targets": proxy_pass_targets,
        "proxy_ssl_certificates": proxy_ssl_certs,
        "proxy_ssl_certificate_keys": proxy_ssl_keys,
        "has_client_cert": bool(proxy_ssl_certs),
        "has_client_key": bool(proxy_ssl_keys),
        "compliant": compliant,
    }


def _scan_ast(stmt_list, file_path, findings):
    base_dir = os.path.dirname(os.path.abspath(file_path))
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        if d == "location":
            info = _inspect_proxy_location(stmt.get("block"), base_dir)
            if info["has_proxy_pass"]:
                findings.append({
                    "file": file_path,
                    "line": stmt.get("line"),
                    "location_args": args,
                    **info,
                })
        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, findings)


def _scan_fallback(fpath):
    findings = []
    base_dir = os.path.dirname(os.path.abspath(fpath))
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
        if not re.search(r"\bproxy_pass\b", body, re.IGNORECASE):
            continue

        targets = [
            tm.group(1).strip().strip('"').strip("'")
            for tm in re.finditer(r"\bproxy_pass\s+([^;]+);", body, re.IGNORECASE)
        ]
        certs = []
        for cm in re.finditer(r"\bproxy_ssl_certificate\s+([^;]+);", body, re.IGNORECASE):
            raw_c = cm.group(1).strip().strip('"').strip("'")
            res_c = _resolve_path(raw_c, base_dir)
            certs.append({
                "configured_path": raw_c,
                "resolved_path": res_c,
                "exists": bool(res_c and os.path.isfile(res_c)),
            })
        keys = []
        for km in re.finditer(r"\bproxy_ssl_certificate_key\s+([^;]+);", body, re.IGNORECASE):
            raw_k = km.group(1).strip().strip('"').strip("'")
            res_k = _resolve_path(raw_k, base_dir)
            keys.append({
                "configured_path": raw_k,
                "resolved_path": res_k,
                "exists": bool(res_k and os.path.isfile(res_k)),
            })

        certs_ok = bool(certs) and all(c["exists"] for c in certs)
        keys_ok = bool(keys) and all(k["exists"] for k in keys)

        findings.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "location_args": loc_args,
            "has_proxy_pass": True,
            "proxy_pass_targets": targets,
            "proxy_ssl_certificates": certs,
            "proxy_ssl_certificate_keys": keys,
            "has_client_cert": bool(certs),
            "has_client_key": bool(keys),
            "compliant": certs_ok and keys_ok,
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            tuple(item.get("location_args") or []),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_9_upstream_client_certificate_auth(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    proxy_locations = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), proxy_locations)
        else:
            proxy_locations.extend(_scan_fallback(fp))

    proxy_locations = _dedup_findings(proxy_locations)
    compliant_locs = [p for p in proxy_locations if p.get("compliant")]
    non_compliant_locs = [p for p in proxy_locations if not p.get("compliant")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify upstream client certificate authentication manually."
    elif not proxy_locations:
        status = "MANUAL_REVIEW"
        detail = (
            "No 'location' block with 'proxy_pass' found; "
            "verify upstream proxy/load balancer configurations manually if applicable."
        )
    elif not non_compliant_locs:
        status = "PASS"
        detail = (
            f"All {len(compliant_locs)} 'proxy_pass' location block(s) configure "
            "'proxy_ssl_certificate' and 'proxy_ssl_certificate_key'."
        )
    else:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant_locs)} of {len(proxy_locations)} 'proxy_pass' location block(s) "
            "missing 'proxy_ssl_certificate' / 'proxy_ssl_certificate_key' or valid files."
        )

    return {
        "rule_id": "CIS-4.1.9",
        "title": "Ensure upstream server traffic is authenticated with a client certificate",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir proxy_ssl_certificate /etc/nginx",
        "scanned_files": files,
        "proxy_location_count": len(proxy_locations),
        "compliant_proxy_locations": compliant_locs,
        "non_compliant_proxy_locations": non_compliant_locs,
        "references": [
            "https://docs.nginx.com/nginx/admin-guide/security-controls/securing-http-traffic-upstream/",
            "http://www.staticshin.com/programming/proxy-ssl-cert-in-nginx.html",
            "http://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_certificate",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_9_upstream_client_certificate_auth(), indent=2, ensure_ascii=False))