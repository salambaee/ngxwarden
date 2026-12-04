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


def _parse_access_log_args(args):
    if not args:
        return {
            "enabled": False,
            "destination": None,
            "format_used": None,
            "arguments": args,
        }
    first = str(args[0]).strip()
    is_off = first.lower() == "off"
    fmt = None
    if not is_off and len(args) > 1:
        second = str(args[1]).strip()
        if not second.startswith(("buffer=", "gzip", "flush=", "if=")):
            fmt = second
    return {
        "enabled": not is_off,
        "destination": None if is_off else first,
        "format_used": None if is_off else (fmt or "combined (default)"),
        "arguments": [str(a) for a in args],
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "access_log":
            parsed = _parse_access_log_args(args)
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
        parsed = _parse_access_log_args(args)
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


def cis3_2(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
    enabled_logs = [f for f in findings if f["enabled"]]
    disabled_logs = [f for f in findings if not f["enabled"]]

    if not files:
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not findings:
        detail = (
            "No explicit 'access_log' directive found (NGINX enables access_log by default); "
            "manually verify that access logging is active for every core site and proxy."
        )
    elif disabled_logs:
        detail = (
            f"Found {len(enabled_logs)} enabled and {len(disabled_logs)} disabled ('access_log off') directive(s); "
            "manually inspect disabled contexts to ensure all core sites and proxies log access."
        )
    else:
        detail = (
            f"Found {len(enabled_logs)} enabled 'access_log' directive(s) with no 'access_log off' found; "
            "manually verify coverage across all core sites and proxies."
        )

    return {
        "rule_id": "CIS-3.2",
        "title": "Ensure access logging is enabled",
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
        "audit_command": "grep -ir access_log /etc/nginx",
        "scanned_files": files,
        "enabled_access_logs": enabled_logs,
        "disabled_access_logs": disabled_logs,
        "all_access_logs": findings,
        "reference": "http://nginx.org/en/docs/http/ngx_http_log_module.html#log_format",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis3_2(), indent=2, ensure_ascii=False))