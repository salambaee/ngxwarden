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


def _resolve_cert_path(cert_arg, base_dir):
    if not cert_arg:
        return None
    if os.path.isabs(cert_arg):
        return os.path.abspath(cert_arg)
    cand_nginx = os.path.abspath(os.path.join("/etc/nginx", cert_arg))
    if os.path.exists(cand_nginx):
        return cand_nginx
    return os.path.abspath(os.path.join(base_dir, cert_arg))


def _inspect_cert_file(resolved_path):
    if not resolved_path:
        return {"exists": False, "readable": False, "pem_certificate_count": 0, "error": "Empty path"}
    if not os.path.exists(resolved_path):
        return {"exists": False, "readable": False, "pem_certificate_count": 0, "error": "File not found"}
    if not os.path.isfile(resolved_path):
        return {"exists": True, "readable": False, "pem_certificate_count": 0, "error": "Not a regular file"}
    try:
        with open(resolved_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        begins = len(re.findall(r"-----BEGIN CERTIFICATE-----", content))
        ends = len(re.findall(r"-----END CERTIFICATE-----", content))
        return {
            "exists": True,
            "readable": True,
            "pem_certificate_count": begins,
            "pem_end_count": ends,
            "looks_chained": begins >= 2 and begins == ends,
        }
    except OSError as exc:
        return {"exists": True, "readable": False, "pem_certificate_count": 0, "error": str(exc)}


def _scan_ast(stmt_list, file_path, ctx_stack, certs, keys):
    base_dir = os.path.dirname(os.path.abspath(file_path))
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "ssl_certificate" and args:
            raw_path = args[0]
            resolved = _resolve_cert_path(raw_path, base_dir)
            cert_info = _inspect_cert_file(resolved)
            certs.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": " -> ".join(ctx_stack) if ctx_stack else "root",
                "configured_path": raw_path,
                "resolved_path": resolved,
                **cert_info,
            })
        elif d == "ssl_certificate_key" and args:
            raw_key = args[0]
            resolved_key = _resolve_cert_path(raw_key, base_dir)
            keys.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": " -> ".join(ctx_stack) if ctx_stack else "root",
                "configured_path": raw_key,
                "resolved_path": resolved_key,
                "exists": bool(resolved_key and os.path.exists(resolved_key)),
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, certs, keys)


def _scan_fallback(fpath):
    certs, keys = [], []
    base_dir = os.path.dirname(os.path.abspath(fpath))
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return certs, keys

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\bssl_certificate\s+([^;]+);", clean, re.IGNORECASE):
        raw_path = m.group(1).strip().strip('"').strip("'")
        resolved = _resolve_cert_path(raw_path, base_dir)
        certs.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "context": "unknown",
            "configured_path": raw_path,
            "resolved_path": resolved,
            **_inspect_cert_file(resolved),
        })

    for km in re.finditer(r"\bssl_certificate_key\s+([^;]+);", clean, re.IGNORECASE):
        raw_key = km.group(1).strip().strip('"').strip("'")
        resolved_key = _resolve_cert_path(raw_key, base_dir)
        keys.append({
            "file": fpath,
            "line": clean.count("\n", 0, km.start()) + 1,
            "context": "unknown",
            "configured_path": raw_key,
            "resolved_path": resolved_key,
            "exists": bool(resolved_key and os.path.exists(resolved_key)),
        })

    return certs, keys


def _dedup(items, key_fields):
    out, seen = [], set()
    for item in items:
        key = tuple(item.get(k) for k in key_fields)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_2_trusted_certificate_and_chain(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    certs, keys = [], []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), [], certs, keys)
        else:
            c, k = _scan_fallback(fp)
            certs.extend(c)
            keys.extend(k)

    certs = _dedup(certs, ("file", "line", "configured_path"))
    keys = _dedup(keys, ("file", "line", "configured_path"))

    if not files:
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not certs:
        detail = (
            "No 'ssl_certificate' directive found in scanned configurations; "
            "manually verify TLS certificate and full trust chain installation."
        )
    else:
        chained_count = sum(1 for c in certs if c.get("looks_chained"))
        missing_files = sum(1 for c in certs if not c.get("exists"))
        detail = (
            f"Found {len(certs)} 'ssl_certificate' directive(s) ({chained_count} with >=2 PEM certificates, "
            f"{missing_files} missing on disk) and {len(keys)} 'ssl_certificate_key' directive(s); "
            "manually verify CA trust chain completeness, validity, and domain match."
        )

    return {
        "rule_id": "CIS-4.1.2",
        "title": "Ensure a trusted certificate and trust chain is installed",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Partial)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_command": "grep -ir ssl_certificate /etc/nginx/",
        "scanned_files": files,
        "ssl_certificates": certs,
        "ssl_certificate_keys": keys,
        "references": [
            "http://nginx.org/en/docs/http/configuring_https_servers.html#chains",
            "https://www.digicert.com/csr-ssl-installation/nginx-openssl.htm",
            "https://support.globalsign.com/customer/portal/articles/1290470-install-certificate---nginx",
        ],
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_2_trusted_certificate_and_chain(), indent=2, ensure_ascii=False))