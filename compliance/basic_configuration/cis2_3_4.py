import glob
import grp
import json
import os
import pwd
import re
import stat


def _resolve_owner_group(uid, gid):
    try:
        owner_name = pwd.getpwuid(uid).pw_name
    except KeyError:
        owner_name = str(uid)
    try:
        group_name = grp.getgrgid(gid).gr_name
    except KeyError:
        group_name = str(gid)
    return owner_name, group_name


def _collect_conf_files(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    if extra_patterns is None:
        extra_patterns = ["/etc/nginx/conf.d/*"]

    files = []
    seen = set()

    def _add(path):
        norm = os.path.abspath(path)
        if os.path.isfile(norm) and norm not in seen:
            seen.add(norm)
            files.append(norm)

    def _walk_includes(filepath, depth=0):
        if depth > 20 or not os.path.isfile(filepath):
            return
        base_dir = os.path.dirname(os.path.abspath(filepath))
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    code_part = line.split("#", 1)[0].strip()
                    if not code_part:
                        continue
                    match = re.match(r"^include\s+([^;]+);$", code_part, re.IGNORECASE)
                    if match:
                        pattern = match.group(1).strip().strip('"').strip("'")
                        if not os.path.isabs(pattern):
                            pattern = os.path.join(base_dir, pattern)
                        for matched in sorted(glob.glob(pattern)):
                            if os.path.isfile(matched):
                                _add(matched)
                                _walk_includes(matched, depth + 1)
        except OSError:
            pass

    _add(main_conf)
    _walk_includes(main_conf)

    for pat in extra_patterns:
        for matched in sorted(glob.glob(pat)):
            if os.path.isfile(matched):
                _add(matched)

    return files


def _detect_nginx_group(conf_files):
    pattern = re.compile(r"^\s*user\s+([^\s;]+)(?:\s+([^\s;]+))?\s*;")
    for fpath in conf_files:
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    code_part = line.split("#", 1)[0].strip()
                    match = pattern.match(code_part)
                    if match:
                        user_val = match.group(1).strip()
                        group_val = match.group(2).strip() if match.group(2) else user_val
                        return group_val
        except OSError:
            pass
    return "nginx"


def _collect_doc_roots(conf_files):
    roots = []
    pattern = re.compile(r"^\s*root\s+([^;]+);")
    for fpath in conf_files:
        base_dir = os.path.dirname(os.path.abspath(fpath))
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    code_part = line.split("#", 1)[0].strip()
                    match = pattern.match(code_part)
                    if match:
                        raw_root = match.group(1).strip().strip('"').strip("'")
                        if not os.path.isabs(raw_root):
                            raw_root = os.path.join(base_dir, raw_root)
                        norm_root = os.path.realpath(raw_root)
                        if norm_root not in roots:
                            roots.append(norm_root)
        except OSError:
            pass
    return roots


def _find_working_directories(conf_files):
    findings = []
    pattern = re.compile(r"^\s*working_directory\s+([^;]+);")
    for fpath in conf_files:
        base_dir = os.path.dirname(os.path.abspath(fpath))
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for line_no, raw_line in enumerate(f, start=1):
                    code_part = raw_line.split("#", 1)[0].strip()
                    match = pattern.match(code_part)
                    if match:
                        raw_dir = match.group(1).strip().strip('"').strip("'")
                        if not os.path.isabs(raw_dir):
                            resolved_path = os.path.realpath(os.path.join(base_dir, raw_dir))
                        else:
                            resolved_path = os.path.realpath(raw_dir)
                        findings.append({
                            "file": fpath,
                            "line": line_no,
                            "configured_value": raw_dir,
                            "resolved_path": resolved_path,
                            "directive": code_part,
                        })
        except OSError as exc:
            findings.append({
                "file": fpath,
                "line": None,
                "configured_value": None,
                "resolved_path": None,
                "error": str(exc),
            })
    return findings


def _is_under_any_root(target_path, doc_roots):
    for root in doc_roots:
        try:
            common = os.path.commonpath([target_path, root])
            if common == root:
                return True, root
        except ValueError:
            pass
    return False, None


def _inspect_workdir(entry, expected_group, doc_roots):
    path = entry.get("resolved_path")
    if not path:
        return {
            "entry": entry,
            "error": entry.get("error", "Invalid working_directory path"),
            "checks": {},
        }

    in_doc_root, matched_root = _is_under_any_root(path, doc_roots)

    if not os.path.exists(path):
        return {
            "entry": entry,
            "exists": False,
            "in_web_document_root": in_doc_root,
            "matched_doc_root": matched_root,
            "owner_is_root": None,
            "group_matches_nginx": None,
            "other_rwx_revoked": None,
            "detail": f"Configured working_directory '{path}' does not exist on disk.",
        }

    try:
        st = os.stat(path)
    except OSError as exc:
        return {
            "entry": entry,
            "exists": True,
            "error": str(exc),
            "in_web_document_root": in_doc_root,
            "matched_doc_root": matched_root,
            "owner_is_root": None,
            "group_matches_nginx": None,
            "other_rwx_revoked": None,
        }

    owner_name, group_name = _resolve_owner_group(st.st_uid, st.st_gid)
    mode = stat.S_IMODE(st.st_mode)
    other_bits = mode & stat.S_IRWXO

    owner_is_root = st.st_uid == 0
    group_matches = group_name == expected_group
    other_rwx_revoked = other_bits == 0

    return {
        "entry": entry,
        "exists": True,
        "owner": owner_name,
        "group": group_name,
        "expected_group": expected_group,
        "mode": f"{mode:04o}",
        "in_web_document_root": in_doc_root,
        "matched_doc_root": matched_root,
        "owner_is_root": owner_is_root,
        "group_matches_nginx": group_matches,
        "other_rwx_revoked": other_rwx_revoked,
    }


def cis2_3_4(
    main_conf="/etc/nginx/nginx.conf",
    extra_patterns=None,
):
    conf_files = _collect_conf_files(main_conf=main_conf, extra_patterns=extra_patterns)
    expected_group = _detect_nginx_group(conf_files)
    doc_roots = _collect_doc_roots(conf_files)
    directives = _find_working_directories(conf_files)

    if not directives:
        return {
            "rule_id": "CIS-2.3.4",
            "title": "Ensure the core dump directory is secured",
            "category": "Basic Configuration - Permissions and Ownership",
            "profile_applicability": [
                "Level 1 - Webserver",
            ],
            "scope": "Config + OS-Level",
            "assessment": "Manual",
            "status": "MANUAL_REVIEW",
            "scanned_files": conf_files,
            "working_directory_configured": False,
            "expected_nginx_group": expected_group,
            "inspected_directories": [],
            "reference": "https://www.nginx.com/resources/wiki/start/topics/tutorials/debugging/#core-dump",
            "detail": (
                "No 'working_directory' directive found (not set by default); "
                "manual review recommended per CIS 2.3.4."
            ),
        }

    inspected = [
        _inspect_workdir(item, expected_group=expected_group, doc_roots=doc_roots)
        for item in directives
    ]

    return {
        "rule_id": "CIS-2.3.4",
        "title": "Ensure the core dump directory is secured",
        "category": "Basic Configuration - Permissions and Ownership",
        "profile_applicability": [
            "Level 1 - Webserver",
        ],
        "scope": "Config + OS-Level",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "scanned_files": conf_files,
        "working_directory_configured": True,
        "expected_nginx_group": expected_group,
        "document_roots_found": doc_roots,
        "inspected_directories": inspected,
        "reference": "https://www.nginx.com/resources/wiki/start/topics/tutorials/debugging/#core-dump",
        "detail": (
            f"Found {len(directives)} 'working_directory' directive(s); review root "
            "location, root:group ownership, and absence of other rwx permissions."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(cis2_3_4(), indent=2, ensure_ascii=False))