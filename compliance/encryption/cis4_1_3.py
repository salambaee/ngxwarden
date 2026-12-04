import glob
import json
import os
import re
import stat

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


def _extract_configured_keys(files):
    configured = []

    def _walk_ast(stmts, base_dir):
        for s in stmts:
            d = (s.get("directive") or "").lower()
            args = [str(a).strip('"').strip("'") for a in (s.get("args") or [])]
            if d == "ssl_certificate_key" and args:
                p = args[0]
                if not os.path.isabs(p):
                    cand = os.path.join("/etc/nginx", p)
                    p = cand if os.path.exists(cand) else os.path.join(base_dir, p)
                configured.append(os.path.abspath(p))
            if isinstance(s.get("block"), list):
                _walk_ast(s["block"], base_dir)

    for fp in files:
        base = os.path.dirname(os.path.abspath(fp))
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _walk_ast(cfg.get("parsed", []), base)
        else:
            try:
                text = open(fp, "r", encoding="utf-8", errors="ignore").read()
                clean = re.sub(r"#.*", "", text)
                for m in re.finditer(r"\bssl_certificate_key\s+([^;]+);", clean, re.IGNORECASE):
                    p = m.group(1).strip().strip('"').strip("'")
                    if not os.path.isabs(p):
                        cand = os.path.join("/etc/nginx", p)
                        p = cand if os.path.exists(cand) else os.path.join(base, p)
                    configured.append(os.path.abspath(p))
            except OSError:
                pass

    return configured


def _collect_key_files(key_dir="/etc/nginx", main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    candidates = []
    seen = set()

    def _add(p, source):
        ap = os.path.abspath(p)
        if os.path.isfile(ap) and ap not in seen:
            seen.add(ap)
            candidates.append((ap, source))

    if os.path.isdir(key_dir):
        for root, _, filenames in os.walk(key_dir):
            for fn in sorted(filenames):
                if fn.endswith(".key"):
                    _add(os.path.join(root, fn), "key_dir_scan")

    conf_files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    for kp in _extract_configured_keys(conf_files):
        _add(kp, "ssl_certificate_key")

    return candidates


def _inspect_key_mode(key_path, source):
    try:
        # stat(..., follow_symlinks=False) setara dengan `stat -Lc` pada audit CIS 4.1.3
        st = os.stat(key_path, follow_symlinks=False)
        mode = stat.S_IMODE(st.st_mode)
        octal_str = oct(mode).replace("0o", "")
        # Mode 400 (0o400) atau lebih ketat: tidak ada izin tulis/eksekusi pada owner,
        # dan tidak ada izin baca/tulis/eksekusi pada group maupun other.
        compliant = (mode & 0o377) == 0 and mode <= 0o400
        return {
            "path": key_path,
            "source": source,
            "exists": True,
            "mode_octal": octal_str,
            "expected_max_mode": "400",
            "compliant": compliant,
        }
    except OSError as exc:
        return {
            "path": key_path,
            "source": source,
            "exists": False,
            "mode_octal": None,
            "expected_max_mode": "400",
            "compliant": False,
            "error": str(exc),
        }


def check_cis_4_1_3_private_key_permissions_restricted(
    key_dir="/etc/nginx",
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
):
    key_candidates = _collect_key_files(
        key_dir=key_dir,
        main_conf=main_conf,
        extra_patterns=extra_patterns,
    )
    findings = [_inspect_key_mode(kp, src) for kp, src in key_candidates]
    non_compliant = [f for f in findings if not f.get("compliant")]

    if not findings:
        status = "MANUAL_REVIEW"
        detail = (
            f"No '*.key' files found under '{key_dir}' or via 'ssl_certificate_key'; "
            "verify private key file locations and permissions (400 or more restrictive) manually."
        )
    elif not non_compliant:
        status = "PASS"
        detail = f"All {len(findings)} private key file(s) have mode 400 or more restrictive."
    else:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant)} of {len(findings)} private key file(s) with permissions "
            "looser than mode 400."
        )

    return {
        "rule_id": "CIS-4.1.3",
        "title": "Ensure private key permissions are restricted",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Automated",
        "status": status,
        "audit_command": "find /etc/nginx/ -name '*.key' -exec stat -Lc \"%n %a\" {} +",
        "key_directory": key_dir,
        "keys_checked": findings,
        "non_compliant_keys": non_compliant,
        "reference": "CIS Benchmark for NGINX v2.1.0 - 4.1.3",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_3_private_key_permissions_restricted(), indent=2, ensure_ascii=False))