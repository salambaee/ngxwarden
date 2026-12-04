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


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).lower() for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "server_tokens" and args:
            val = args[0]
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": " -> ".join(ctx_stack) if ctx_stack else "root",
                "value": val,
                "arguments": args,
                "compliant": val == "off",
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
        m = re.match(r"^server_tokens\s+([^;]+);$", code, re.IGNORECASE)
        if m:
            args = [a.lower() for a in m.group(1).strip().split()]
            val = args[0] if args else ""
            findings.append({
                "file": fpath,
                "line": idx,
                "context": "unknown",
                "value": val,
                "arguments": args,
                "compliant": val == "off",
            })
    return findings


def cis2_5_1(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
        detail = "No 'server_tokens off;' directive found; default value is 'on'."
    else:
        non_compliant = [f for f in findings if not f["compliant"]]
        if not non_compliant:
            status = "PASS"
            detail = f"All {len(findings)} 'server_tokens' directive(s) are set to 'off'."
        else:
            status = "FAIL"
            detail = (
                f"Found {len(non_compliant)} 'server_tokens' directive(s) not set to 'off'."
            )

    return {
        "rule_id": "CIS-2.5.1",
        "title": "Ensure server_tokens directive is set to off",
        "category": "Basic Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
        ],
        "scope": "Config-Scannable",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "curl -I 127.0.0.1 | grep -i server",
        "scanned_files": files,
        "directives_found": findings,
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis2_5_1(), indent=2, ensure_ascii=False))