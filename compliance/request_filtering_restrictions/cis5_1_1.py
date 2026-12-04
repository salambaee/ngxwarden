import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


BROAD_ALLOW_VALUES = {"all", "0.0.0.0/0", "::/0"}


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
    ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

    local_allows = [
        str((s.get("args") or [""])[0]).strip('"').strip("'").lower()
        for s in stmt_list
        if (s.get("directive") or "").lower() == "allow" and (s.get("args") or [])
    ]
    local_denies = [
        str((s.get("args") or [""])[0]).strip('"').strip("'").lower()
        for s in stmt_list
        if (s.get("directive") or "").lower() == "deny" and (s.get("args") or [])
    ]
    has_deny_all = "all" in local_denies

    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d in {"allow", "deny"} and args:
            target = args[0]
            low_target = target.lower()
            is_broad_allow = d == "allow" and low_target in BROAD_ALLOW_VALUES
            missing_deny_all_in_block = d == "allow" and not has_deny_all

            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                "target": target,
                "is_broad_allow": is_broad_allow,
                "block_has_deny_all": has_deny_all if d == "allow" else None,
                "needs_policy_review": True,
                "potential_risk_note": (
                    "Broad allow target ('all' / '0.0.0.0/0' / '::/0') detected"
                    if is_broad_allow
                    else (
                        "No 'deny all;' found in same block; verify implicit/explicit default deny"
                        if missing_deny_all_in_block
                        else None
                    )
                ),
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
    has_deny_all = bool(re.search(r"\bdeny\s+all\s*;", clean, re.IGNORECASE))
    for m in re.finditer(r"\b(allow|deny)\s+([^;]+);", clean, re.IGNORECASE):
        d_name = m.group(1).lower()
        target = m.group(2).strip().strip('"').strip("'")
        low_target = target.lower()
        line_no = clean.count("\n", 0, m.start()) + 1
        is_broad_allow = d_name == "allow" and low_target in BROAD_ALLOW_VALUES
        missing_deny_all = d_name == "allow" and not has_deny_all

        findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": d_name,
            "target": target,
            "is_broad_allow": is_broad_allow,
            "block_has_deny_all": has_deny_all if d_name == "allow" else None,
            "needs_policy_review": True,
            "potential_risk_note": (
                "Broad allow target ('all' / '0.0.0.0/0' / '::/0') detected"
                if is_broad_allow
                else (
                    "No 'deny all;' found in configuration; verify default deny policy"
                    if missing_deny_all
                    else None
                )
            ),
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("directive"),
            item.get("target"),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_5_1_1_allow_deny_ip_restrictions(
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
    allow_rules = [f for f in findings if f["directive"] == "allow"]
    deny_rules = [f for f in findings if f["directive"] == "deny"]
    flagged_rules = [f for f in findings if f.get("potential_risk_note")]

    if not files:
        detail = "No NGINX configuration files found; verify 'allow' and 'deny' IP restrictions manually."
    elif not findings:
        detail = (
            "No 'allow' or 'deny' directives found (IP access restrictions not configured by default); "
            "manually verify whether IP allowlisting/denylisting is required for your application or upstream."
        )
    else:
        detail = (
            f"Found {len(allow_rules)} 'allow' and {len(deny_rules)} 'deny' directive(s) "
            f"({len(flagged_rules)} with broad-allow or missing-'deny all' notes); "
            "manually verify that allowed IPs/CIDRs are not overly permissive and 'deny all' is applied where appropriate."
        )

    return {
        "rule_id": "CIS-5.1.1",
        "title": "Ensure allow and deny filters limit access to specific IP addresses",
        "category": "Access Control / IP Restrictions",
        "sub_category": "5.1 IP-Based Access Control",
        "profile_applicability": [
            "Level 2 - Webserver",
            "Level 2 - Proxy",
            "Level 2 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Manual Policy Review)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_steps": [
            "Inspect NGINX config and included files for 'allow' and 'deny' directives in server/location blocks",
            "Verify allowed single IPs or CIDR ranges are restricted to legitimate sources and not overly permissive",
        ],
        "scanned_files": files,
        "allow_directives": allow_rules,
        "deny_directives": deny_rules,
        "rules_with_review_notes": flagged_rules,
        "references": [
            "https://help.dreamhost.com/hc/en-us/articles/222784068-The-most-important-steps-to-take-to-make-an-nginx-server-more-secure",
            "http://nginx.org/en/docs/http/ngx_http_access_module.html",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_1_1_allow_deny_ip_restrictions(), indent=2, ensure_ascii=False))