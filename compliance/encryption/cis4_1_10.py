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


def _inspect_ca_file(resolved_path):
    if not resolved_path:
        return {"exists": False, "readable": False, "pem_certificate_count": 0, "error": "Empty path"}
    if not os.path.exists(resolved_path):
        return {"exists": False, "readable": False, "pem_certificate_count": 0, "error": "File not found"}
    if not os.path.isfile(resolved_path):
        return {"exists": True, "readable": False, "pem_certificate_count": 0, "error": "Not a regular file"}
    try:
        with open(resolved_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        begins = len(re.findall(r"-----BEGIN CERTIFICATE-----", content))
        ends = len(re.findall(r"-----END CERTIFICATE-----", content))
        return {
            "exists": True,
            "readable": os.access(resolved_path, os.R_OK),
            "pem_certificate_count": begins,
            "pem_end_count": ends,
            "looks_chained": begins >= 2 and begins == ends,
        }
    except OSError as exc:
        return {"exists": True, "readable": False, "pem_certificate_count": 0, "error": str(exc)}


def _inspect_proxy_location(block_stmts, base_dir):
    has_proxy_pass = False
    proxy_pass_targets = []
    trusted_certs = []
    verify_directives = []

    def _walk(stmts):
        nonlocal has_proxy_pass
        for s in stmts:
            d = (s.get("directive") or "").lower()
            args = [str(a).strip('"').strip("'") for a in (s.get("args") or [])]

            if d == "proxy_pass":
                has_proxy_pass = True
                if args:
                    proxy_pass_targets.append(args[0])
            elif d == "proxy_ssl_trusted_certificate" and args:
                res = _resolve_path(args[0], base_dir)
                trusted_certs.append({
                    "line": s.get("line"),
                    "configured_path": args[0],
                    "resolved_path": res,
                    **_inspect_ca_file(res),
                })
            elif d == "proxy_ssl_verify" and args:
                val = args[0].lower()
                verify_directives.append({
                    "line": s.get("line"),
                    "value": val,
                    "is_on": val == "on",
                })

            if isinstance(s.get("block"), list):
                _walk(s["block"])

    _walk(block_stmts or [])
    has_trusted_cert = bool(trusted_certs)
    has_verify_on = any(v["is_on"] for v in verify_directives)
    all_certs_exist = bool(trusted_certs) and all(c.get("exists") for c in trusted_certs)

    return {
        "has_proxy_pass": has_proxy_pass,
        "proxy_pass_targets": proxy_pass_targets,
        "proxy_ssl_trusted_certificates": trusted_certs,
        "proxy_ssl_verify_directives": verify_directives,
        "has_trusted_certificate": has_trusted_cert,
        "all_trusted_certs_exist": all_certs_exist,
        "has_proxy_ssl_verify_on": has_verify_on,
        "config_directives_present": has_trusted_cert and has_verify_on and all_certs_exist,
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

        line_no = clean.count("\n", 0, m.start()) + 1
        targets = [
            tm.group(1).strip().strip('"').strip("'")
            for tm in re.finditer(r"\bproxy_pass\s+([^;]+);", body, re.IGNORECASE)
        ]
        trusted_certs = []
        for cm in re.finditer(r"\bproxy_ssl_trusted_certificate\s+([^;]+);", body, re.IGNORECASE):
            raw_c = cm.group(1).strip().strip('"').strip("'")
            res_c = _resolve_path(raw_c, base_dir)
            trusted_certs.append({
                "line": line_no + body[: cm.start()].count("\n"),
                "configured_path": raw_c,
                "resolved_path": res_c,
                **_inspect_ca_file(res_c),
            })

        verify_directives = []
        for vm in re.finditer(r"\bproxy_ssl_verify\s+([^;]+);", body, re.IGNORECASE):
            val = vm.group(1).strip().strip('"').strip("'").lower()
            verify_directives.append({
                "line": line_no + body[: vm.start()].count("\n"),
                "value": val,
                "is_on": val == "on",
            })

        has_trusted_cert = bool(trusted_certs)
        has_verify_on = any(v["is_on"] for v in verify_directives)
        all_certs_exist = bool(trusted_certs) and all(c.get("exists") for c in trusted_certs)

        findings.append({
            "file": fpath,
            "line": line_no,
            "location_args": loc_args,
            "has_proxy_pass": True,
            "proxy_pass_targets": targets,
            "proxy_ssl_trusted_certificates": trusted_certs,
            "proxy_ssl_verify_directives": verify_directives,
            "has_trusted_certificate": has_trusted_cert,
            "all_trusted_certs_exist": all_certs_exist,
            "has_proxy_ssl_verify_on": has_verify_on,
            "config_directives_present": has_trusted_cert and has_verify_on and all_certs_exist,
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


def check_cis_4_1_10_upstream_server_certificate_trusted(
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
):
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
    configured_locs = [p for p in proxy_locations if p.get("config_directives_present")]
    unconfigured_locs = [p for p in proxy_locations if not p.get("config_directives_present")]

    if not files:
        detail = "No NGINX configuration files found; verify upstream server certificate trust manually."
    elif not proxy_locations:
        detail = (
            "No 'location' block with 'proxy_pass' found; "
            "manually verify upstream proxy/load balancer TLS server certificate trust if applicable."
        )
    else:
        detail = (
            f"Found {len(proxy_locations)} 'proxy_pass' location block(s) "
            f"({len(configured_locs)} with 'proxy_ssl_trusted_certificate' & 'proxy_ssl_verify on', "
            f"{len(unconfigured_locs)} incomplete/missing); "
            "manually verify upstream CA certificate trust chain validity."
        )

    return {
        "rule_id": "CIS-4.1.10",
        "title": "Ensure the upstream traffic server certificate is trusted",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 2 - Proxy",
            "Level 2 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Partial)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_commands": [
            "grep -ir proxy_ssl_trusted_certificate /etc/nginx",
            "grep -ir proxy_ssl_verify /etc/nginx",
        ],
        "scanned_files": files,
        "proxy_location_count": len(proxy_locations),
        "proxy_locations_with_upstream_trust": configured_locs,
        "proxy_locations_missing_upstream_trust": unconfigured_locs,
        "references": [
            "https://docs.nginx.com/nginx/admin-guide/security-controls/securing-http-traffic-upstream/",
            "http://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_trusted_certificate",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_10_upstream_server_certificate_trusted(), indent=2, ensure_ascii=False))