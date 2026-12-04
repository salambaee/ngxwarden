import glob
import json
import os
import re

try:
    import crossplane
except ImportError:
    crossplane = None


MAX_RECOMMENDED_BUFFER_BYTES = 1024  # 1K sesuai contoh remediasi CIS 5.2.3 ("2 1k"; default NGINX: "4 8k")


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


def _parse_size_bytes(raw_val):
    s = str(raw_val or "").strip().strip('"').strip("'")
    if not s:
        return None
    multipliers = {
        "": 1,
        "k": 1024,
        "m": 1024 ** 2,
        "g": 1024 ** 3,
    }
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([kmg])?", s, re.IGNORECASE)
    if not m:
        return None
    num = float(m.group(1))
    unit = (m.group(2) or "").lower()
    val_bytes = num * multipliers[unit]
    return int(val_bytes) if val_bytes.is_integer() else val_bytes


def _evaluate_buffer_directive(args, max_buffer_bytes):
    cleaned = [str(a).strip('"').strip("'") for a in (args or [])]
    num_buffers = None
    if len(cleaned) >= 1 and re.fullmatch(r"\d+", cleaned[0]):
        num_buffers = int(cleaned[0])

    raw_size = cleaned[1] if len(cleaned) >= 2 else None
    size_bytes = _parse_size_bytes(raw_size) if raw_size is not None else None
    total_bytes = (
        num_buffers * size_bytes
        if (num_buffers is not None and size_bytes is not None)
        else None
    )

    compliant = (
        num_buffers is not None
        and num_buffers > 0
        and size_bytes is not None
        and size_bytes > 0
        and size_bytes <= max_buffer_bytes
    )

    return {
        "raw_args": cleaned,
        "buffer_count": num_buffers,
        "raw_buffer_size": raw_size,
        "buffer_size_bytes": size_bytes,
        "total_buffer_bytes": total_bytes,
        "max_recommended_buffer_bytes": max_buffer_bytes,
        "compliant": compliant,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings, max_buffer_bytes):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack
        ctx_label = " -> ".join(ctx_stack) if ctx_stack else "root"

        if d == "large_client_header_buffers":
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": ctx_label,
                "directive": d,
                **_evaluate_buffer_directive(args, max_buffer_bytes),
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, findings, max_buffer_bytes)


def _scan_fallback(fpath, max_buffer_bytes):
    findings = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return findings

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\blarge_client_header_buffers\s+([^;]+);", clean, re.IGNORECASE):
        args = m.group(1).strip().split()
        line_no = clean.count("\n", 0, m.start()) + 1
        findings.append({
            "file": fpath,
            "line": line_no,
            "context": "unknown",
            "directive": "large_client_header_buffers",
            **_evaluate_buffer_directive(args, max_buffer_bytes),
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


def check_cis_5_2_3_max_uri_buffer_size(
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
    max_buffer_bytes=MAX_RECOMMENDED_BUFFER_BYTES,
):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    findings = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), [], findings, max_buffer_bytes)
        else:
            findings.extend(_scan_fallback(fp, max_buffer_bytes))

    findings = _dedup_findings(findings)
    compliant_items = [f for f in findings if f.get("compliant")]
    non_compliant_items = [f for f in findings if not f.get("compliant")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = (
            "No NGINX configuration files found; verify 'large_client_header_buffers' manually."
        )
    elif compliant_items and not non_compliant_items:
        status = "PASS"
        detail = (
            f"URI buffer size is configured within <= {max_buffer_bytes} bytes per buffer "
            f"({len(compliant_items)} compliant 'large_client_header_buffers' directive(s) found)."
        )
    elif not findings:
        status = "FAIL"
        detail = (
            "No explicit 'large_client_header_buffers' directive found (NGINX default is '4 8k'); "
            "configure 'large_client_header_buffers 2 1k;' (or an application-appropriate size) in http or server block."
        )
    else:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant_items)} of {len(findings)} 'large_client_header_buffers' directive(s) "
            f"exceeding {max_buffer_bytes} bytes per buffer or having invalid arguments; "
            "configure 'large_client_header_buffers 2 1k;' (or a suitable application-specific setting)."
        )

    return {
        "rule_id": "CIS-5.2.3",
        "title": "Ensure the maximum buffer size for URIs is defined",
        "category": "Request Filtering and Restrictions",
        "sub_category": "5.2 Request Limits",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep -ir large_client_header_buffers /etc/nginx/",
        "scanned_files": files,
        "large_client_header_buffers_directives": findings,
        "compliant_directives": compliant_items,
        "non_compliant_directives": non_compliant_items,
        "references": [
            "https://www.cyberciti.biz/tips/linux-unix-bsd-nginx-webserver-security.html",
            "https://www.owasp.org/index.php/Denial_of_Service_Cheat_Sheet",
            "http://nginx.org/en/docs/http/ngx_http_core_module.html#large_client_header_buffers",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_5_2_3_max_uri_buffer_size(), indent=2, ensure_ascii=False))