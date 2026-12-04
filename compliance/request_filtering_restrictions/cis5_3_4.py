import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


KNOWN_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}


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


def _evaluate_referrer_policy_args(args):
    cleaned = [str(a).strip('"').strip("'") for a in (args or [])]
    if len(cleaned) < 2:
        return {
            "raw_args": cleaned,
            "policy_value": None,
            "tokens": [],
            "recognized_policy": False,
            "has_always": False,
            "has_policy": False,
        }

    policy_val = cleaned[1].strip()
    tokens = [t.strip().lower() for t in re.split(r"[,\s]+", policy_val) if t.strip()]
    extra_params = [p.lower() for p in cleaned[2:]]
    has_always = "always" in extra_params
    recognized = bool(tokens) and any(t in KNOWN_REFERRER_POLICIES for t in tokens)

    return {
        "raw_args": cleaned,
        "policy_value": policy_val,
        "tokens": tokens,
        "recognized_policy": recognized,
        "has_always": has_always,
        "has_policy": bool(policy_val),
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "add_header" and len(args) >= 1:
            header_name = str(args[0]).strip('"').strip("'")
            if header_name.lower() == "referrer-policy":
                findings.append({
                    "file": file_path,
                    "line": stmt.get("line"),
                    "context": ctx_label,
                    "directive": d,
                    "header_name": header_name,
                    **_evaluate_referrer_policy_args(args),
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
    for m in re.finditer(r"\badd_header\s+([^;]+);", clean, re.IGNORECASE):
        tokens = m.group(1).strip().split()
        if not tokens:
            continue
        header_name = tokens[0].strip('"').strip("'")
        if header_name.lower() == "referrer-policy":
            line_no = clean.count("\n", 0, m.start()) + 1
            findings.append({
                "file": fpath,
                "line": line_no,
                "context": "unknown",
                "directive": "add_header",
                "header_name": header_name,
                **_evaluate_referrer_policy_args(tokens),
            })
    return findings


def _dedup_findings(items):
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


def check_cis_5_3_4_referrer_policy_enabled(
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
):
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
    configured_policies = [f for f in findings if f.get("has_policy")]

    if not files:
        detail = (
            "No NGINX configuration files found; manually verify 'add_header Referrer-Policy' across server blocks."
        )
    elif not configured_policies:
        detail = (
            "No 'add_header Referrer-Policy' directive found (not set by default); "
            "manually configure a policy suited to your application (e.g., 'add_header Referrer-Policy \"no-referrer\";' "
            "or another appropriate policy) across server blocks."
        )
    else:
        detail = (
            f"Found {len(configured_policies)} 'Referrer-Policy' directive(s); "
            "manually verify that the chosen policy, 'always' flag, and coverage across all server blocks fit your privacy and application requirements."
        )

    return {
        "rule_id": "CIS-5.3.4",
        "title": "Ensure the Referrer Policy is enabled and configured properly",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.3 HTTP Response Headers",
        "profile_applicability": [
            "Level 2 - Webserver",
        ],
        "scope": "Config-Scannable (Partial)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_command": "grep -r Referrer-Policy /etc/nginx",
        "scanned_files": files,
        "referrer_policy_directives": findings,
        "references": [
            "https://scotthelme.co.uk/a-new-security-header-referrer-policy/",
            "https://www.w3.org/TR/referrer-policy/",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_3_4_referrer_policy_enabled(), indent=2, ensure_ascii=False))