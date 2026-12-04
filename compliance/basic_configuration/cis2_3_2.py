import json
import os
import stat


def _format_perm_octal(mode):
    return f"{mode:04o}"


def _inspect_directory(path):
    try:
        st = os.stat(path)
    except OSError as exc:
        return {
            "path": path,
            "type": "directory",
            "error": str(exc),
            "compliant": None,
        }

    mode = stat.S_IMODE(st.st_mode)
    disallowed_bits = mode & ~0o755
    compliant = disallowed_bits == 0

    reasons = []
    if mode & stat.S_IWGRP:
        reasons.append("group write permission (g+w) is enabled")
    if mode & stat.S_IWOTH:
        reasons.append("other write permission (o+w) is enabled")
    if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        reasons.append("special permission bits (SUID/SGID/sticky) are set")

    return {
        "path": path,
        "type": "directory",
        "mode": _format_perm_octal(mode),
        "max_allowed_mode": "0755",
        "compliant": compliant,
        "reasons": reasons,
    }


def _inspect_file(path):
    try:
        st = os.stat(path)
    except OSError as exc:
        return {
            "path": path,
            "type": "file",
            "error": str(exc),
            "compliant": None,
        }

    mode = stat.S_IMODE(st.st_mode)
    disallowed_bits = mode & ~0o660
    compliant = disallowed_bits == 0

    reasons = []
    if mode & (stat.S_IXUSR | stat.S_IXGRP):
        reasons.append("user/group execute permission (ug+x) is enabled")
    if mode & stat.S_IRWXO:
        reasons.append("other permissions (o+rwx) are not revoked")
    if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        reasons.append("special permission bits (SUID/SGID/sticky) are set")

    return {
        "path": path,
        "type": "file",
        "mode": _format_perm_octal(mode),
        "max_allowed_mode": "0660",
        "compliant": compliant,
        "reasons": reasons,
    }


def cis2_3_2(target_dir="/etc/nginx"):
    if not os.path.exists(target_dir):
        return {
            "rule_id": "CIS-2.3.2",
            "title": "Ensure access to NGINX directories and files is restricted",
            "category": "Basic Configuration - Permissions and Ownership",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "target_dir": target_dir,
            "checked_directories": 0,
            "checked_files": 0,
            "non_compliant_entries": [],
            "access_errors": [],
            "detail": f"Target directory '{target_dir}' does not exist; verify path or run on target OS.",
        }

    checked_dirs = 0
    checked_files = 0
    non_compliant_entries = []
    access_errors = []

    def _record(entry):
        nonlocal checked_dirs, checked_files
        if entry["type"] == "directory":
            checked_dirs += 1
        else:
            checked_files += 1

        if "error" in entry:
            access_errors.append(entry)
        elif not entry.get("compliant"):
            non_compliant_entries.append(entry)

    _record(_inspect_directory(target_dir))

    def _on_walk_error(os_err):
        access_errors.append({
            "path": getattr(os_err, "filename", target_dir),
            "type": "unknown",
            "error": str(os_err),
            "compliant": None,
        })

    for current_root, dirs, files in os.walk(target_dir, followlinks=False, onerror=_on_walk_error):
        for dname in sorted(dirs):
            _record(_inspect_directory(os.path.join(current_root, dname)))
        for fname in sorted(files):
            _record(_inspect_file(os.path.join(current_root, fname)))

    if non_compliant_entries:
        status = "FAIL"
        detail = (
            f"Found {len(non_compliant_entries)} path(s) under '{target_dir}' exceeding CIS 2.3.2 "
            f"permission limits (directories <= 0755, files <= 0660)."
        )
    elif access_errors:
        status = "MANUAL_REVIEW"
        detail = (
            f"Encountered {len(access_errors)} permission/access error(s) while checking '{target_dir}'."
        )
    else:
        status = "PASS"
        detail = (
            f"All {checked_dirs} directory(ies) (<= 0755) and {checked_files} file(s) (<= 0660) "
            f"in '{target_dir}' meet CIS 2.3.2 restrictions."
        )

    return {
        "rule_id": "CIS-2.3.2",
        "title": "Ensure access to NGINX directories and files is restricted",
        "category": "Basic Configuration - Permissions and Ownership",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Automated",
        "status": status,
        "target_dir": target_dir,
        "checked_directories": checked_dirs,
        "checked_files": checked_files,
        "non_compliant_count": len(non_compliant_entries),
        "non_compliant_entries": non_compliant_entries,
        "access_errors": access_errors,
        "reference": "https://dev-sec.io/baselines/nginx/",
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis2_3_2(), indent=2, ensure_ascii=False))