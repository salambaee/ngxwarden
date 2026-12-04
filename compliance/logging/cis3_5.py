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


def _parse_error_log_entry(args):
    first = str(args[0]).strip() if args else ""
    is_syslog = first.lower().startswith("syslog:")
    syslog_server = None
    syslog_params = []

    if is_syslog:
        raw_syslog = first[len("syslog:") :]
        for part in raw_syslog.split():
            if part.lower().startswith("server="):
                syslog_server = part.split("=", 1)[1]
            else:
                syslog_params.append(part)

    # Pada sintaks NGINX: error_log syslog:server=... [facility=...] [tag=...] [severity] | error_log file [level];
    known_levels = {"debug", "info", "notice", "warn", "error", "crit", "alert", "emerg"}
    level = None
    for a in reversed(args[1:] if is_syslog else args[1:]):
        al = str(a).lower()
        if al in known_levels:
            level = al
            break
    if level is None and not is_syslog and len(args) >= 1:
        level = "error (default)"

    return {
        "is_syslog": is_syslog,
        "target": first,
        "syslog_server": syslog_server,
        "syslog_params": syslog_params,
        "level": level,
        "level_is_info": level == "info",
        "arguments": [str(a) for a in args],
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "error_log" and args:
            parsed = _parse_error_log_entry(args)
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": " -> ".join(ctx_stack) if ctx_stack else "root",
                **parsed,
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
    for m in re.finditer(r"\berror_log\s+([^;]+);", clean, re.IGNORECASE):
        line_no = clean.count("\n", 0, m.start()) + 1
        args = m.group(1).strip().split()
        if args:
            parsed = _parse_error_log_entry(args)
            findings.append({
                "file": fpath,
                "line": line_no,
                "context": "unknown",
                **parsed,
            })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            tuple(item.get("arguments") or []),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def cis3_5(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
    syslog_logs = [f for f in findings if f["is_syslog"]]
    non_syslog_logs = [f for f in findings if not f["is_syslog"]]

    if not files:
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not syslog_logs:
        detail = (
            f"No 'error_log syslog:...' directive found among {len(findings)} error_log entry(ies); "
            "manually verify central syslog server configuration (e.g., 'error_log syslog:server=<ip> info;')."
        )
    else:
        info_syslog = [s for s in syslog_logs if s["level_is_info"]]
        detail = (
            f"Found {len(syslog_logs)} 'error_log syslog:...' directive(s) ({len(info_syslog)} set to 'info'); "
            "manually verify remote syslog server target and log severity."
        )

    return {
        "rule_id": "CIS-3.5",
        "title": "Ensure error logs are sent to a remote syslog server",
        "category": "Logging",
        "profile_applicability": [
            "Level 2 - Webserver",
            "Level 2 - Proxy",
            "Level 2 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Partial)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_command": "grep -ir syslog /etc/nginx",
        "scanned_files": files,
        "syslog_error_logs": syslog_logs,
        "other_error_logs": non_syslog_logs,
        "reference": "http://nginx.org/en/docs/syslog.html",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis3_5(), indent=2, ensure_ascii=False))