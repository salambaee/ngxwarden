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


def _parse_error_log_args(args):
    # Sintaks NGINX: error_log file [level]; (default level bila tidak disebut adalah error)
    log_path = args[0] if len(args) >= 1 else None
    level = args[1].lower() if len(args) >= 2 else "error (default)"
    compliant = level == "info"
    return {
        "log_path": log_path,
        "level": level,
        "arguments": [str(a) for a in args],
        "compliant": compliant,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "error_log" and args:
            parsed = _parse_error_log_args(args)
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
            parsed = _parse_error_log_args(args)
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


def cis3_3(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not findings:
        status = "FAIL"
        detail = "No active 'error_log' directive found; set 'error_log <path> info;'."
    else:
        non_compliant = [f for f in findings if not f["compliant"]]
        if not non_compliant:
            status = "PASS"
            detail = f"All {len(findings)} 'error_log' directive(s) are set to 'info' level."
        else:
            status = "FAIL"
            detail = (
                f"Found {len(non_compliant)} 'error_log' directive(s) not set to 'info' level."
            )

    return {
        "rule_id": "CIS-3.3",
        "title": "Ensure error logging is enabled and set to the info logging level",
        "category": "Logging",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep error_log /etc/nginx/nginx.conf",
        "scanned_files": files,
        "directives_found": findings,
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis3_3(), indent=2, ensure_ascii=False))