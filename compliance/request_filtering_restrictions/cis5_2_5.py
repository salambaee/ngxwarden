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


def _parse_zone_and_rate(raw_args):
    zone_name = None
    zone_size = None
    rate_val = None
    for a in raw_args:
        m_zone = re.match(r"^zone=([^:]+):(.+)$", a, re.IGNORECASE)
        if m_zone:
            zone_name = m_zone.group(1)
            zone_size = m_zone.group(2)
            continue
        m_rate = re.match(r"^rate=(.+)$", a, re.IGNORECASE)
        if m_rate:
            rate_val = m_rate.group(1)
    return zone_name, zone_size, rate_val


def _parse_limit_req_args(raw_args):
    zone_name = raw_args[0] if len(raw_args) >= 1 else None
    burst = None
    nodelay = False
    delay = None

    for a in raw_args[1:]:
        low = a.lower()
        m_burst = re.match(r"^burst=(\d+)$", low)
        if m_burst:
            burst = int(m_burst.group(1))
            continue
        if low == "nodelay":
            nodelay = True
            continue
        m_delay = re.match(r"^delay=(\d+)$", low)
        if m_delay:
            delay = int(m_delay.group(1))

    return zone_name, burst, nodelay, delay


def _scan_ast(stmt_list, file_path, ctx_stack, zones, limits):
    ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "limit_req_zone" and args:
            key_expr = args[0]
            z_name, z_size, rate_val = _parse_zone_and_rate(args[1:])
            zones.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "key": key_expr,
                "zone_name": z_name,
                "zone_size": z_size,
                "rate": rate_val,
                "raw_args": args,
            })
        elif d == "limit_req" and args:
            z_name, burst, nodelay, delay = _parse_limit_req_args(args)
            limits.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "zone_name": z_name,
                "burst": burst,
                "nodelay": nodelay,
                "delay": delay,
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
    for m in re.finditer(r"\blimit_req_zone\s+([^;]+);", clean, re.IGNORECASE):
        args = m.group(1).strip().split()
        key_expr = args[0] if args else None
        z_name, z_size, rate_val = _parse_zone_and_rate(args[1:] if len(args) > 1 else [])
        zones.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "context": "unknown",
            "key": key_expr,
            "zone_name": z_name,
            "zone_size": z_size,
            "rate": rate_val,
            "raw_args": args,
        })

    for m in re.finditer(r"\blimit_req\s+([^;]+);", clean, re.IGNORECASE):
        args = m.group(1).strip().split()
        z_name, burst, nodelay, delay = _parse_limit_req_args(args)
        limits.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "context": "unknown",
            "zone_name": z_name,
            "burst": burst,
            "nodelay": nodelay,
            "delay": delay,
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


def check_cis_5_2_5_rate_limits_by_ip(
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
            "No NGINX configuration files found; manually verify 'limit_req_zone' "
            "and 'limit_req' rate limiting by IP."
        )
    elif not zones and not limits:
        detail = (
            "No 'limit_req_zone' or 'limit_req' directives found (not set by default); "
            "manually verify whether per-IP rate limiting (e.g., 'limit_req_zone $binary_remote_addr zone=ratelimit:10m rate=5r/s;' "
            "and 'limit_req zone=ratelimit burst=10 nodelay;') fits your application's traffic and policy."
        )
    else:
        detail = (
            f"Found {len(zones)} 'limit_req_zone' and {len(limits)} 'limit_req' directive(s); "
            "manually verify that rate/burst/nodelay settings match application needs without unduly impacting legitimate high-traffic or proxy/Tor users."
        )

    return {
        "rule_id": "CIS-5.2.5",
        "title": "Ensure rate limits by IP address are set",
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
            "Verify 'limit_req_zone' in http block and 'limit_req' in server/location block (including included files)",
            "Verify rate and burst thresholds fit application requirements and account for high-traffic APIs or shared proxies/NAT",
        ],
        "scanned_files": files,
        "limit_req_zone_directives": zones,
        "limit_req_directives": limits,
        "references": [
            "https://scotthelme.co.uk/mitigating-http-get-dos-attack/",
            "https://www.nginx.com/blog/rate-limiting-nginx/",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_2_5_rate_limits_by_ip(), indent=2, ensure_ascii=False))