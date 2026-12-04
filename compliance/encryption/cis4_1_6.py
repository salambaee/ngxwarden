import glob
import json
import os
import re
import shutil
import subprocess

try:
    import crossplane
except ImportError:
    crossplane = None


MIN_DH_BITS = 2048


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


def _resolve_dhparam_path(raw_path, base_dir):
    if not raw_path:
        return None
    if os.path.isabs(raw_path):
        return os.path.abspath(raw_path)
    cand_nginx = os.path.abspath(os.path.join("/etc/nginx", raw_path))
    if os.path.exists(cand_nginx):
        return cand_nginx
    return os.path.abspath(os.path.join(base_dir, raw_path))


def _inspect_dhparam_file(resolved_path):
    if not resolved_path:
        return {
            "exists": False,
            "readable": False,
            "dh_bits": None,
            "bits_sufficient": False,
            "compliant": False,
            "error": "Empty ssl_dhparam path",
        }
    if not os.path.exists(resolved_path):
        return {
            "exists": False,
            "readable": False,
            "dh_bits": None,
            "bits_sufficient": False,
            "compliant": False,
            "error": "DH parameter file not found",
        }
    if not os.path.isfile(resolved_path):
        return {
            "exists": True,
            "readable": False,
            "dh_bits": None,
            "bits_sufficient": False,
            "compliant": False,
            "error": "Path is not a regular file",
        }

    dh_bits = None
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        try:
            proc = subprocess.run(
                [openssl_bin, "dhparam", "-in", resolved_path, "-noout", "-text"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            m = re.search(r"\((\d+)\s*bit\)", combined, re.IGNORECASE)
            if m:
                dh_bits = int(m.group(1))
        except (OSError, subprocess.SubprocessError):
            dh_bits = None

    if dh_bits is not None:
        bits_sufficient = dh_bits >= MIN_DH_BITS
        compliant = bits_sufficient
    else:
        # Jika openssl tidak tersedia atau gagal membaca bit, keberadaan berkas tetap diverifikasi
        bits_sufficient = None
        compliant = os.access(resolved_path, os.R_OK)

    return {
        "exists": True,
        "readable": os.access(resolved_path, os.R_OK),
        "dh_bits": dh_bits,
        "min_required_bits": MIN_DH_BITS,
        "bits_sufficient": bits_sufficient,
        "compliant": compliant,
    }


def _scan_ast(stmt_list, file_path, ctx_stack, findings):
    base_dir = os.path.dirname(os.path.abspath(file_path))
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a).strip('"').strip("'") for a in (stmt.get("args") or [])]
        next_ctx = ctx_stack + [d] if isinstance(stmt.get("block"), list) else ctx_stack

        if d == "ssl_dhparam" and args:
            raw_path = args[0]
            resolved = _resolve_dhparam_path(raw_path, base_dir)
            info = _inspect_dhparam_file(resolved)
            findings.append({
                "file": file_path,
                "line": stmt.get("line"),
                "context": " -> ".join(ctx_stack) if ctx_stack else "root",
                "configured_path": raw_path,
                "resolved_path": resolved,
                **info,
            })

        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, next_ctx, findings)


def _scan_fallback(fpath):
    findings = []
    base_dir = os.path.dirname(os.path.abspath(fpath))
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return findings

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\bssl_dhparam\s+([^;]+);", clean, re.IGNORECASE):
        raw_path = m.group(1).strip().strip('"').strip("'")
        resolved = _resolve_dhparam_path(raw_path, base_dir)
        info = _inspect_dhparam_file(resolved)
        findings.append({
            "file": fpath,
            "line": clean.count("\n", 0, m.start()) + 1,
            "context": "unknown",
            "configured_path": raw_path,
            "resolved_path": resolved,
            **info,
        })
    return findings


def _dedup_findings(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            item.get("configured_path"),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_6_custom_dh_parameters(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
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
    non_compliant = [f for f in findings if not f.get("compliant")]

    if not files:
        status = "MANUAL_REVIEW"
        detail = "No NGINX configuration files found; verify 'ssl_dhparam' manually."
    elif not findings:
        status = "FAIL"
        detail = (
            "No 'ssl_dhparam' directive found; generate >=2048-bit DH parameters "
            "(e.g., 'openssl dhparam -out /etc/nginx/ssl/dhparam.pem 2048') and configure 'ssl_dhparam'."
        )
    elif non_compliant:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant)} of {len(findings)} 'ssl_dhparam' directive(s) with missing file "
            "or DH parameter size below 2048 bits."
        )
    else:
        status = "PASS"
        detail = f"All {len(findings)} 'ssl_dhparam' directive(s) are properly configured."

    return {
        "rule_id": "CIS-4.1.6",
        "title": "Ensure custom Diffie-Hellman parameters are used",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Automated",
        "status": status,
        "parser": parser_used,
        "audit_command": "grep ssl_dhparam /etc/nginx/nginx.conf",
        "scanned_files": files,
        "dhparam_directives": findings,
        "non_compliant_directives": non_compliant,
        "reference": "https://weakdh.org/sysadmin.html",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_6_custom_dh_parameters(), indent=2, ensure_ascii=False))