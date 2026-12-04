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


def _parse_access_log_entry(args):
    first = str(args[0]).strip() if args else ""
    is_off = first.lower() == "off"
    is_syslog = first.lower().startswith("syslog:")

    syslog_server = None
    facility = None
    tag = None
    severity = None
    syslog_params = []

    if is_syslog:
        raw_syslog = first[len("syslog:") :]
        # Parameter pada syslog NGINX dipisah koma (misal: server=192.168.2.1,facility=local7,tag=nginx,severity=info)
        for part in re.split(r"[,\s]+", raw_syslog.strip()):
            if not part:
                continue
            low = part.lower()
            if low.startswith("server="):
                syslog_server = part.split("=", 1)[1]
            elif low.startswith("facility="):
                facility = part.split("=", 1)[1]
            elif low.startswith("tag="):
                tag = part.split("=", 1)[1]
            elif low.startswith("severity="):
                severity = part.split("=", 1)[1].lower()
            else:
                syslog_params.append(part)

    format_used = None
    if not is_off and len(args) > 1:
        second = str(args[1]).strip()
        if not second.startswith(("buffer=", "gzip", "flush=", "if=")):
            format_used = second
    elif not is_off and len(args) == 1:
        format_used = "combined (default)"

    return {
        "enabled": not is_off,
        "is_syslog": is_syslog,
        "target": None if is_off else first,
        "syslog_server": syslog_server,
        "facility": facility,
        "tag": tag,
        "severity": severity,
        "severity_is_info": severity == "info",
        "syslog_params": syslog_params,
        "format_used": format_used,
        "arguments": [str(a) for a in args],
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "access_log" and args:
            parsed = _parse_access_log_entry(args)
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
    for m in re.finditer(r"\baccess_log\s+([^;]+);", clean, re.IGNORECASE):
        line_no = clean.count("\n", 0, m.start()) + 1
        args = m.group(1).strip().split()
        if args:
            parsed = _parse_access_log_entry(args)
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


def check_cis_3_6_remote_syslog_access_logs(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
    other_logs = [f for f in findings if not f["is_syslog"]]

    if not files:
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not syslog_logs:
        detail = (
            f"No 'access_log syslog:...' directive found among {len(findings)} access_log entry(ies); "
            "manually verify central syslog server configuration (e.g., 'access_log syslog:server=<ip>,facility=local7,tag=nginx,severity=info combined;')."
        )
    else:
        info_syslog = [s for s in syslog_logs if s["severity_is_info"]]
        detail = (
            f"Found {len(syslog_logs)} 'access_log syslog:...' directive(s) ({len(info_syslog)} with severity=info); "
            "manually verify remote syslog server target, facility, tag, severity, and format."
        )

    return {
        "rule_id": "CIS-3.6",
        "title": "Ensure access logs are sent to a remote syslog server",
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
        "syslog_access_logs": syslog_logs,
        "other_access_logs": other_logs,
        "reference": "http://nginx.org/en/docs/syslog.html",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_3_6_remote_syslog_access_logs(), indent=2, ensure_ascii=False))