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


def _is_http_listen(args):
    joined = " ".join(str(a).lower() for a in (args or []))
    if "ssl" in joined.split():
        return False
    # Deteksi port 80 (misal "80", "[::]:80", "0.0.0.0:80") atau listen tanpa ssl
    return bool(re.search(r"(^|[:\s])80(\s|$)", joined))


def _has_https_redirect(block_stmts):
    redirects = []

    def _walk(stmts):
        for s in stmts:
            d = (s.get("directive") or "").lower()
            args = [str(a).strip('"').strip("'") for a in (s.get("args") or [])]

            if d == "return" and len(args) >= 2:
                code = args[0]
                target = " ".join(args[1:])
                if code in {"301", "302", "307", "308"} and "https://" in target.lower():
                    redirects.append({
                        "directive": "return",
                        "status_code": code,
                        "target": target,
                        "line": s.get("line"),
                    })
            elif d == "rewrite" and len(args) >= 2:
                replacement = args[1]
                if "https://" in replacement.lower():
                    redirects.append({
                        "directive": "rewrite",
                        "pattern": args[0],
                        "target": replacement,
                        "line": s.get("line"),
                    })

            if isinstance(s.get("block"), list):
                _walk(s["block"])

    _walk(block_stmts or [])
    return redirects


def _inspect_server_block(stmt, file_path):
    block = stmt.get("block") or []
    listens = []
    http_listens = []
    server_names = []

    for child in block:
        cd = (child.get("directive") or "").lower()
        cargs = [str(a) for a in (child.get("args") or [])]
        if cd == "listen" and cargs:
            entry = {
                "line": child.get("line"),
                "args": cargs,
                "is_http_80": _is_http_listen(cargs),
            }
            listens.append(entry)
            if entry["is_http_80"]:
                http_listens.append(entry)
        elif cd == "server_name" and cargs:
            server_names.extend(cargs)

    redirects = _has_https_redirect(block)
    return {
        "file": file_path,
        "line": stmt.get("line"),
        "server_names": server_names,
        "listens": listens,
        "has_http_port_80": len(http_listens) > 0,
        "https_redirects": redirects,
        "has_https_redirect": len(redirects) > 0,
    }


def _scan_ast(stmt_list, file_path, server_blocks):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        if d == "server" and isinstance(stmt.get("block"), list):
            server_blocks.append(_inspect_server_block(stmt, file_path))
        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, server_blocks)


def _scan_fallback(fpath):
    server_blocks = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return server_blocks

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\bserver\s*\{", clean):
        start = m.end()
        depth, i = 1, start
        while i < len(clean) and depth > 0:
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
            i += 1
        body = clean[start:i - 1]
        line_no = clean.count("\n", 0, m.start()) + 1

        listens = []
        http_listens = []
        for lm in re.finditer(r"\blisten\s+([^;]+);", body, re.IGNORECASE):
            largs = lm.group(1).strip().split()
            is_h80 = _is_http_listen(largs)
            item = {
                "line": line_no + body[: lm.start()].count("\n"),
                "args": largs,
                "is_http_80": is_h80,
            }
            listens.append(item)
            if is_h80:
                http_listens.append(item)

        names = []
        for sm in re.finditer(r"\bserver_name\s+([^;]+);", body, re.IGNORECASE):
            names.extend(sm.group(1).strip().split())

        redirects = []
        for rm in re.finditer(r"\breturn\s+(301|302|307|308)\s+([^;]+);", body, re.IGNORECASE):
            if "https://" in rm.group(2).lower():
                redirects.append({
                    "directive": "return",
                    "status_code": rm.group(1),
                    "target": rm.group(2).strip().strip('"').strip("'"),
                    "line": line_no + body[: rm.start()].count("\n"),
                })

        server_blocks.append({
            "file": fpath,
            "line": line_no,
            "server_names": names,
            "listens": listens,
            "has_http_port_80": len(http_listens) > 0,
            "https_redirects": redirects,
            "has_https_redirect": len(redirects) > 0,
        })
    return server_blocks


def _dedup_servers(items):
    out, seen = [], set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            tuple(item.get("server_names") or []),
        )
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def check_cis_4_1_1_http_redirected_to_https(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    server_blocks = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), server_blocks)
        else:
            server_blocks.extend(_scan_fallback(fp))

    server_blocks = _dedup_servers(server_blocks)
    http_80_servers = [s for s in server_blocks if s["has_http_port_80"]]
    unredirected_http_80 = [s for s in http_80_servers if not s["has_https_redirect"]]

    if not files:
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not http_80_servers:
        detail = (
            f"No 'listen 80' HTTP server block found among {len(server_blocks)} server block(s); "
            "manually verify HTTP listening ports and HTTPS redirection."
        )
    else:
        detail = (
            f"Found {len(http_80_servers)} HTTP port 80 server block(s) "
            f"({len(unredirected_http_80)} without HTTPS redirect); "
            "manually verify all listening HTTP ports redirect to HTTPS."
        )

    return {
        "rule_id": "CIS-4.1.1",
        "title": "Ensure HTTP is redirected to HTTPS",
        "category": "Encryption",
        "sub_category": "4.1 TLS / SSL Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable (Full)",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "scanned_files": files,
        "total_server_blocks": len(server_blocks),
        "http_port_80_servers": http_80_servers,
        "unredirected_http_80_servers": unredirected_http_80,
        "all_server_blocks": server_blocks,
        "reference": "https://serversforhackers.com/c/redirect-http-to-https-nginx",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_4_1_1_http_redirected_to_https(), indent=2, ensure_ascii=False))