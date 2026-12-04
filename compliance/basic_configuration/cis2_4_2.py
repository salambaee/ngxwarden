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


def _servers_from_ast(stmt_list, file_path, out):
    for stmt in stmt_list:
        if stmt.get("directive") == "server" and isinstance(stmt.get("block"), list):
            listens, names, returns = [], [], []

            def _scan_inner(inner):
                for s in inner:
                    d = (s.get("directive") or "").lower()
                    args = [str(a) for a in (s.get("args") or [])]
                    if d == "listen":
                        listens.append(" ".join(args))
                    elif d == "server_name":
                        names.extend(args)
                    elif d == "return" and args:
                        returns.append(args[0])
                    if isinstance(s.get("block"), list):
                        _scan_inner(s["block"])

            _scan_inner(stmt["block"])
            rejects = any(re.match(r"^(4\d\d|444)$", r) for r in returns)
            is_default = (
                any("default_server" in l for l in listens)
                or any(n in ("_", "*") for n in names)
                or (not names and bool(listens))
            )
            out.append({
                "file": file_path,
                "line": stmt.get("line"),
                "listens": listens,
                "server_names": names,
                "returns": returns,
                "is_default_or_catchall": is_default,
                "rejects_unknown_host": rejects,
            })
        if isinstance(stmt.get("block"), list):
            _servers_from_ast(stmt["block"], file_path, out)


def _servers_fallback(fpath):
    blocks = []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return blocks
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
        listens = [x.strip() for x in re.findall(r"\blisten\s+([^;]+);", body)]
        names = [
            tok
            for x in re.findall(r"\bserver_name\s+([^;]+);", body)
            for tok in x.split()
        ]
        returns = [x.strip().split()[0] for x in re.findall(r"\breturn\s+([^;]+);", body) if x.strip()]
        line_no = clean.count("\n", 0, m.start()) + 1
        blocks.append({
            "file": fpath,
            "line": line_no,
            "listens": listens,
            "server_names": names,
            "returns": returns,
            "is_default_or_catchall": (
                any("default_server" in l for l in listens)
                or any(n in ("_", "*") for n in names)
                or (not names and bool(listens))
            ),
            "rejects_unknown_host": any(re.match(r"^(4\d\d|444)$", r) for r in returns),
        })
    return blocks


def check_cis_2_4_2_reject_unknown_hosts(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    servers = []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _servers_from_ast(cfg.get("parsed", []), cfg.get("file", fp), servers)
        else:
            servers.extend(_servers_fallback(fp))

    catchall_rejects = [b for b in servers if b["rejects_unknown_host"]]
    missing_name = [b for b in servers if not b["server_names"]]

    if not files:
        status, detail = "MANUAL_REVIEW", "No NGINX configuration files found."
    elif catchall_rejects and not missing_name:
        status = "PASS"
        detail = f"Found {len(catchall_rejects)} server block(s) rejecting unknown hosts and all server blocks define server_name."
    else:
        status = "FAIL"
        reasons = []
        if not catchall_rejects:
            reasons.append("no server block returning 4xx/444 found for unknown hosts")
        if missing_name:
            reasons.append(f"{len(missing_name)} server block(s) missing server_name")
        detail = "CIS 2.4.2 failed: " + "; ".join(reasons) + "."

    return {
        "rule_id": "CIS-2.4.2",
        "title": "Ensure requests for unknown host names are rejected",
        "status": status,
        "parser": parser_used,
        "audit_command": "curl -k -v https://127.0.0.1 -H 'Host: invalid.host.com'",
        "scanned_files": files,
        "total_server_blocks": len(servers),
        "catchall_reject_blocks": catchall_rejects,
        "blocks_missing_server_name": missing_name,
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(check_cis_2_4_2_reject_unknown_hosts(), indent=2, ensure_ascii=False))