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


def _inspect_proxy_location(block_stmts):
    has_proxy_pass = False
    proxy_pass_targets = []
    has_x_real_ip = False
    has_x_forwarded_for = False
    matched_headers = []

    def _walk(stmts):
        nonlocal has_proxy_pass, has_x_real_ip, has_x_forwarded_for
        for s in stmts:
            d = (s.get("directive") or "").lower()
            args = [str(a).strip('"').strip("'") for a in (s.get("args") or [])]

            if d == "proxy_pass":
                has_proxy_pass = True
                if args:
                    proxy_pass_targets.append(args[0])

            elif d == "proxy_set_header" and len(args) >= 2:
                hdr_name = args[0].lower()
                hdr_val = args[1].lower()
                if hdr_name == "x-real-ip" and "$remote_addr" in hdr_val:
                    has_x_real_ip = True
                    matched_headers.append(f"proxy_set_header {args[0]} {args[1]};")
                elif hdr_name == "x-forwarded-for" and "$proxy_add_x_forwarded_for" in hdr_val:
                    has_x_forwarded_for = True
                    matched_headers.append(f"proxy_set_header {args[0]} {args[1]};")

            if isinstance(s.get("block"), list):
                _walk(s["block"])

    _walk(block_stmts or [])
    has_source_ip_header = has_x_real_ip or has_x_forwarded_for
    return {
        "has_proxy_pass": has_proxy_pass,
        "proxy_pass_targets": proxy_pass_targets,
        "has_x_real_ip": has_x_real_ip,
        "has_x_forwarded_for": has_x_forwarded_for,
        "has_source_ip_header": has_source_ip_header,
        "matched_headers": matched_headers,
    }


def _scan_ast(stmt_list, file_path, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        if d == "location":
            info = _inspect_proxy_location(stmt.get("block"))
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
        if not has_proxy:
            continue

        targets = [
            tm.group(1).strip().strip('"').strip("'")
            for tm in re.finditer(r"\bproxy_pass\s+([^;]+);", body, re.IGNORECASE)
        ]
        has_real = bool(
            re.search(r"\bproxy_set_header\s+X-Real-IP\s+\$remote_addr\s*;", body, re.IGNORECASE)
        )
        has_xff = bool(
            re.search(
                r"\bproxy_set_header\s+X-Forwarded-For\s+\$proxy_add_x_forwarded_for\s*;",
                body,
                re.IGNORECASE,
            )
        )
        matched = []
        if has_real:
            matched.append("proxy_set_header X-Real-IP $remote_addr;")
        if has_xff:
            matched.append("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")

        findings.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "location_args": loc_args,
            "has_proxy_pass": True,
            "proxy_pass_targets": targets,
            "has_x_real_ip": has_real,
            "has_x_forwarded_for": has_xff,
            "has_source_ip_header": has_real or has_xff,
            "matched_headers": matched,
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


def check_cis_3_7_proxies_pass_source_ip(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
    with_header = [p for p in proxy_locations if p["has_source_ip_header"]]
    without_header = [p for p in proxy_locations if not p["has_source_ip_header"]]

    if not files:
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not proxy_locations:
        detail = (
            "No 'location' block containing 'proxy_pass' found; "
            "manually verify proxy/load balancer configurations and source IP forwarding headers."
        )
    else:
        detail = (
            f"Found {len(proxy_locations)} 'proxy_pass' location block(s) "
            f"({len(with_header)} with X-Real-IP/X-Forwarded-For, {len(without_header)} without); "
            "manually verify source IP forwarding headers and user privacy policy alignment."
        )

    return {
        "rule_id": "CIS-3.7",
        "title": "Ensure proxies pass source IP information",
        "category": "Logging",
        "profile_applicability": [
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "scanned_files": files,
        "proxy_location_count": len(proxy_locations),
        "proxy_locations_with_source_ip": with_header,
        "proxy_locations_missing_source_ip": without_header,
        "references": [
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Forwarded-For",
            "http://nginx.org/en/docs/http/ngx_http_proxy_module.html",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_3_7_proxies_pass_source_ip(), indent=2, ensure_ascii=False))