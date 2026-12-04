import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


RECOMMENDED_CIS_VARS = [
    "$server_name",
    "$server_protocol",
    "$hostname",
    "$host",
    "$time_local",
    "$time_iso8601",
    "$remote_user",
    "$remote_addr",
    "$remote_port",
    "$server_addr",
    "$server_port",
    "$request",
    "$status",
    "$http_referer",
    "$content_type",
    "$body_bytes_sent",
    "$http_user_agent",
    "$pid",
    "$http_x_forwarded_for",
]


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


def _analyze_log_format(name, format_parts, file_path, line_no, ctx_stack):
    joined_fmt = " ".join(format_parts)
    found_vars = sorted(set(re.findall(r"\$[a-zA-Z0-9_]+", joined_fmt)))
    present_cis = [v for v in RECOMMENDED_CIS_VARS if v in found_vars]
    missing_cis = [v for v in RECOMMENDED_CIS_VARS if v not in found_vars]
    return {
        "file": file_path,
        "line": line_no,
        "context": " -> ".join(ctx_stack) if ctx_stack else "root",
        "format_name": name,
        "raw_format": joined_fmt,
        "variables_found": found_vars,
        "recommended_cis_vars_present": present_cis,
        "recommended_cis_vars_missing": missing_cis,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, log_formats, access_logs):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "log_format" and args:
            fmt_name = args[0]
            fmt_parts = args[1:]
            log_formats.append(
                _analyze_log_format(fmt_name, fmt_parts, file_path, stmt.get("line"), ctx_stack)
            )
        elif d == "access_log" and args:
            access_logs.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": " -> ".join(ctx_stack) if ctx_stack else "root",
                "destination": args[0],
                "format_used": args[1] if len(args) > 1 and not args[1].startswith(("buffer=", "gzip", "flush=", "if=")) else "combined (default)",
                "arguments": args,
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, log_formats, access_logs)


def _scan_fallback(fpath):
    log_formats, access_logs = [], []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return log_formats, access_logs

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\blog_format\s+([^\s;]+)\s+([^;]+);", clean, re.IGNORECASE):
        line_no = clean.count("\n", 0, m.start()) + 1
        fmt_name = m.group(1).strip()
        fmt_body = m.group(2).strip()
        log_formats.append(
            _analyze_log_format(fmt_name, [fmt_body], fpath, line_no, [])
        )

    for m in re.finditer(r"\baccess_log\s+([^;]+);", clean, re.IGNORECASE):
        line_no = clean.count("\n", 0, m.start()) + 1
        args = m.group(1).strip().split()
        if args:
            access_logs.append({
                "file": fpath,
                "line": line_no,
                "context": "unknown",
                "destination": args[0],
                "format_used": args[1] if len(args) > 1 and not args[1].startswith(("buffer=", "gzip", "flush=", "if=")) else "combined (default)",
                "arguments": args,
            })

    return log_formats, access_logs


def _dedup(items, key_fields):
    out, seen = [], set()
    for item in items:
        key = tuple(item.get(k) for k in key_fields)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_3_1_detailed_logging(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    log_formats, access_logs = [], []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), [], log_formats, access_logs)
        else:
            lf, al = _scan_fallback(fp)
            log_formats.extend(lf)
            access_logs.extend(al)

    log_formats = _dedup(log_formats, ("file", "line", "format_name"))
    access_logs = _dedup(access_logs, ("file", "line", "destination"))

    if not files:
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not log_formats:
        detail = (
            "No custom 'log_format' directive found (NGINX uses default 'combined' format); "
            "manually verify that detailed logging variables meet organizational security and privacy policies."
        )
    else:
        detail = (
            f"Found {len(log_formats)} 'log_format' definition(s) and {len(access_logs)} 'access_log' directive(s); "
            "manually verify forensic variables and ensure sensitive data (such as query strings/tokens) is excluded."
        )

    return {
        "rule_id": "CIS-3.1",
        "title": "Ensure detailed logging is enabled",
        "category": "Logging",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "scanned_files": files,
        "log_formats": log_formats,
        "access_logs": access_logs,
        "references": [
            "http://nginx.org/en/docs/http/ngx_http_log_module.html#log_format",
            "http://nginx.org/en/docs/varindex.html",
            "https://workbench.cisecurity.org/sections/698300/recommendations/1142990",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_3_1_detailed_logging(), indent=2, ensure_ascii=False))