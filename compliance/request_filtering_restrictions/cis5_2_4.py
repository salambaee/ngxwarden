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


def _parse_zone_arg(raw_args):
    zone_name = None
    zone_size = None
    for a in raw_args:
        m = re.match(r"^zone=([^:]+):(.+)$", a, re.IGNORECASE)
        if m:
            zone_name = m.group(1)
            zone_size = m.group(2)
            break
    return zone_name, zone_size


def _scan_ast(stmt_list, file_path, ctx_stack, zones, limits):
    ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "limit_conn_zone" and args:
            key_expr = args[0]
            z_name, z_size = _parse_zone_arg(args[1:])
            zones.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "key": key_expr,
                "zone_name": z_name,
                "zone_size": z_size,
                "raw_args": args,
            })
        elif d == "limit_conn" and args:
            zone_ref = args[0]
            conn_limit = None
            if len(args) >= 2 and re.fullmatch(r"\d+", args[1]):
                conn_limit = int(args[1])
            limits.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "zone_name": zone_ref,
                "max_connections": conn_limit,
                "raw_args": args,
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, zones, limits)


def _scan_fallback(fpath, zones, limits):
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\blimit_conn_zone\s+([^;]+);", clean, re.IGNORECASE):
        args = m.group(1).strip().split()
        key_expr = args[0] if args else None
        z_name, z_size = _parse_zone_arg(args[1:] if len(args) > 1 else [])
        zones.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "context": "unknown",
            "key": key_expr,
            "zone_name": z_name,
            "zone_size": z_size,
            "raw_args": args,
        })

    for m in re.finditer(r"\blimit_conn\s+([^;]+);", clean, re.IGNORECASE):
        args = m.group(1).strip().split()
        zone_ref = args[0] if args else None
        conn_limit = int(args[1]) if len(args) >= 2 and re.fullmatch(r"\d+", args[1]) else None
        limits.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "context": "unknown",
            "zone_name": zone_ref,
            "max_connections": conn_limit,
            "raw_args": args,
        })


def _dedup_items(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            tuple(item.get("raw_args") or []),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_5_2_4_connections_per_ip_limited(
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    zones = []
    limits = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), [], zones, limits)
        else:
            _scan_fallback(fp, zones, limits)

    zones = _dedup_items(zones)
    limits = _dedup_items(limits)

    if not files:
        detail = (
            "No NGINX configuration files found; manually verify 'limit_conn_zone' "
            "and 'limit_conn' connection limits per IP."
        )
    elif not zones and not limits:
        detail = (
            "No 'limit_conn_zone' or 'limit_conn' directives found (not set by default); "
            "manually verify whether per-IP connection limiting (e.g., 'limit_conn_zone $binary_remote_addr zone=limitperip:10m;' "
            "and 'limit_conn limitperip 10;') fits your organization's policy and user/proxy traffic profile."
        )
    else:
        detail = (
            f"Found {len(zones)} 'limit_conn_zone' and {len(limits)} 'limit_conn' directive(s); "
            "manually verify that zone definitions, connection thresholds, and proxy/NAT user impact align with organizational policy."
        )

    return {
        "rule_id": "CIS-5.2.4",
        "title": "Ensure the number of connections per IP address is limited",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.2 Request Limits",
        "profile_applicability": [
            "Level 2 - Webserver",
            "Level 2 - Proxy",
            "Level 2 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Partial)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_steps": [
            "Verify 'limit_conn_zone' in http block and 'limit_conn' in server/location block (including included files)",
            "Verify connection limit value matches organizational policy while accounting for shared IPs (NAT/corporate proxies)",
        ],
        "scanned_files": files,
        "limit_conn_zone_directives": zones,
        "limit_conn_directives": limits,
        "references": [
            "https://www.nginx.com/resources/library/complete-nginx-cookbook/",
            "http://nginx.org/en/docs/http/ngx_http_limit_conn_module.html",
            "https://scotthelme.co.uk/mitigating-http-get-dos-attack/",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_2_4_connections_per_ip_limited(), indent=2, ensure_ascii=False))