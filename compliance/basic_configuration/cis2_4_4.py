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


def _parse_seconds(raw_val):
    s = raw_val.strip().lower()
    m = re.match(r"^(\d+(?:\.\d+)?)(ms|s|m|h|d)?$", s)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2) or "s"
    factors = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
    return num * factors[unit]


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "send_timeout" and args:
            raw_timeout = args[0]
            seconds = _parse_seconds(raw_timeout)
            compliant = (seconds is not None) and (0 < seconds <= 10)
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": " -> ".join(ctx_stack) if ctx_stack else "root",
                "raw_value": raw_timeout,
                "seconds": seconds,
                "arguments": args,
                "compliant": compliant,
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, findings)


def _scan_fallback(fpath):
    findings = []
    try:
        lines = open(fpath, "r", encoding="utf-8", errors="ignore").readlines()
    except OSError:
        return findings

    for idx, raw in enumerate(lines, start=1):
        code = raw.split("#", 1)[0].strip()
        m = re.match(r"^send_timeout\s+([^;]+);$", code, re.IGNORECASE)
        if m:
            args = m.group(1).strip().split()
            raw_timeout = args[0]
            seconds = _parse_seconds(raw_timeout)
            compliant = (seconds is not None) and (0 < seconds <= 10)
            findings.append({
                "file": fpath,
                "line": idx,
                "context": "unknown",
                "raw_value": raw_timeout,
                "seconds": seconds,
                "arguments": args,
                "compliant": compliant,
            })
    return findings


def cis2_4_4(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not findings:
        status = "FAIL"
        detail = "No 'send_timeout' directive found; set it to 10 seconds or less, but not 0."
    else:
        non_compliant = [f for f in findings if not f["compliant"]]
        if not non_compliant:
            status = "PASS"
            detail = f"All {len(findings)} 'send_timeout' directive(s) are within (0, 10] seconds."
        else:
            status = "FAIL"
            detail = (
                f"Found {len(non_compliant)} non-compliant 'send_timeout' directive(s) "
                f"(must be > 0 and <= 10 seconds)."
            )

    return {
        "rule_id": "CIS-2.4.4",
        "title": "Ensure send_timeout is set to 10 seconds or less, but not 0",
        "category": "Basic Configuration - Network Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir send_timeout /etc/nginx",
        "scanned_files": files,
        "directives_found": findings,
        "references": [
            "https://www.owasp.org/index.php/SCG_WS_nginx",
            "http://nginx.org/en/docs/http/ngx_http_core_module.html#send_timeout",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis2_4_4(), indent=2, ensure_ascii=False))