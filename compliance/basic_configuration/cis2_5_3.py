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


def _is_hidden_file_pattern(args):
    joined = " ".join(args)
    return bool(
        re.search(r"\\/\.", joined)
        or re.search(r"/\\\.", joined)
        or re.search(r"\^/\\\.", joined)
        or re.search(r"\\\.(git|env|htaccess|htpasswd|svn|hg|DS_Store)", joined, re.IGNORECASE)
    )


def _has_deny_or_reject(block_stmts):
    has_deny_all = False
    has_reject_status = False

    def _walk(stmts):
        nonlocal has_deny_all, has_reject_status
        for s in stmts:
            d = (s.get("directive") or "").lower()
            args = [str(a).lower() for a in (s.get("args") or [])]
            if d == "deny" and args and args[0] == "all":
                has_deny_all = True
            if d == "return" and args and re.match(r"^(403|404|444)$", args[0]):
                has_reject_status = True
            if isinstance(s.get("block"), list):
                _walk(s["block"])

    _walk(block_stmts or [])
    return has_deny_all, has_reject_status


def _scan_ast(stmt_list, file_path, hidden_matches, all_locations):
    for stmt in stmt_list:
        d = (stmt.get("directive") or "").lower()
        args = [str(a) for a in (stmt.get("args") or [])]
        if d == "location":
            all_locations.append({
                "file": file_path,
                "line": stmt.get("line"),
                "location_args": args,
            })
            if _is_hidden_file_pattern(args):
                deny_all, reject_status = _has_deny_or_reject(stmt.get("block"))
                hidden_matches.append({
                    "file": file_path,
                    "line": stmt.get("line"),
                    "location_args": args,
                    "has_deny_all": deny_all,
                    "has_reject_status": reject_status,
                    "looks_restrictive": deny_all or reject_status,
                })
        if isinstance(stmt.get("block"), list):
            _scan_ast(stmt["block"], file_path, hidden_matches, all_locations)


def _scan_fallback(fpath):
    hidden_matches, all_locations = [], []
    try:
        text = open(fpath, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return hidden_matches, all_locations

    clean = re.sub(r"#.*", "", text)
    for m in re.finditer(r"\blocation\s+([^{]+)\{", clean):
        loc_args = m.group(1).strip().split()
        line_no = clean.count("\n", 0, m.start()) + 1
        all_locations.append({
            "file": fpath,
            "line": line_no,
            "location_args": loc_args,
        })
        if not _is_hidden_file_pattern(loc_args):
            continue
        start = m.end()
        depth, i = 1, start
        while i < len(clean) and depth > 0:
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
            i += 1
        body = clean[start:i - 1].lower()
        deny_all = bool(re.search(r"\bdeny\s+all\s*;", body))
        reject_status = bool(re.search(r"\breturn\s+(403|404|444)\b", body))
        hidden_matches.append({
            "file": fpath,
            "line": line_no,
            "location_args": loc_args,
            "has_deny_all": deny_all,
            "has_reject_status": reject_status,
            "looks_restrictive": deny_all or reject_status,
        })
    return hidden_matches, all_locations


def _dedup_locations(items):
    unique = []
    seen = set()
    for item in items:
        key = (
            os.path.abspath(item.get("file") or ""),
            item.get("line"),
            tuple(item.get("location_args") or []),
        )
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def cis2_5_3(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    files = _collect_files(main_conf=main_conf, extra_patterns=extra_patterns)
    matches, all_locations = [], []
    parser_used = "crossplane" if crossplane else "regex_fallback"

    for fp in files:
        if crossplane:
            parsed = crossplane.parse(fp, check_ctx=False, check_args=False, catch_errors=True)
            for cfg in parsed.get("config", []):
                _scan_ast(cfg.get("parsed", []), cfg.get("file", fp), matches, all_locations)
        else:
            hm, al = _scan_fallback(fp)
            matches.extend(hm)
            all_locations.extend(al)

    all_locations = _dedup_locations(all_locations)
    matches = _dedup_locations(matches)

    if not files:
        detail = "No NGINX configuration files found; verify configuration paths manually."
    elif not matches:
        detail = (
            f"No hidden-file location block found among {len(all_locations)} location block(s); "
            "manually review hidden file restrictions and exceptions like /.well-known."
        )
    else:
        detail = (
            f"Found {len(matches)} hidden-file location block(s) out of {len(all_locations)} total location block(s); "
            "manually verify regex coverage, deny/return rules, and required exceptions such as /.well-known."
        )

    return {
        "rule_id": "CIS-2.5.3",
        "title": "Ensure hidden file serving is disabled",
        "category": "Basic Configuration",
        "profile_applicability": [
            "Level 2 - Webserver",
        ],
        "scope": "Config-Scannable",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "parser": parser_used,
        "audit_command": "grep location /etc/nginx/nginx.conf",
        "scanned_files": files,
        "total_location_blocks": len(all_locations),
        "all_locations": all_locations,
        "hidden_file_locations": matches,
        "reference": "https://programming-review.com/nginx-disable-access-to-htaccess-file/",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis2_5_3(), indent=2, ensure_ascii=False))