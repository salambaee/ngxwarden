import grp
import json
import os
import pwd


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


def _inspect_entry(path):
    try:
        st = os.lstat(path)
    except OSError as exc:
        return {
            "path": path,
            "error": str(exc),
            "is_root_owned": None,
        }

    owner_name, group_name = _resolve_owner_group(st.st_uid, st.st_gid)
    is_root = (st.st_uid == 0) and (st.st_gid == 0)
    mode_octal = oct(st.st_mode & 0o7777)

    return {
        "path": path,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "owner": owner_name,
        "group": group_name,
        "mode": mode_octal,
        "is_root_owned": is_root,
    }


def cis2_3_1(target_dir="/etc/nginx"):
    if not os.path.exists(target_dir):
        return {
            "rule_id": "CIS-2.3.1",
            "title": "Ensure NGINX directories and files are owned by root",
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
            "total_checked": 0,
            "non_root_entries": [],
            "access_errors": [],
            "detail": f"Target directory '{target_dir}' does not exist; verify path or run on target OS.",
        }

    root_entry = _inspect_entry(target_dir)
    non_root_entries = []
    access_errors = []
    total_checked = 0

    def _record_entry(entry):
        nonlocal total_checked
        total_checked += 1
        if "error" in entry:
            access_errors.append(entry)
        elif not entry.get("is_root_owned"):
            non_root_entries.append(entry)

    _record_entry(root_entry)

    def _on_walk_error(os_err):
        access_errors.append({
            "path": getattr(os_err, "filename", target_dir),
            "error": str(os_err),
            "is_root_owned": None,
        })

    for current_root, dirs, files in os.walk(target_dir, followlinks=False, onerror=_on_walk_error):
        for dname in sorted(dirs):
            _record_entry(_inspect_entry(os.path.join(current_root, dname)))
        for fname in sorted(files):
            _record_entry(_inspect_entry(os.path.join(current_root, fname)))

    if non_root_entries:
        status = "FAIL"
        detail = (
            f"Found {len(non_root_entries)} path(s) under '{target_dir}' not owned by root:root."
        )
    elif access_errors:
        status = "MANUAL_REVIEW"
        detail = (
            f"Encountered {len(access_errors)} permission/access error(s) while inspecting '{target_dir}'."
        )
    else:
        status = "PASS"
        detail = (
            f"All {total_checked} path(s) in and under '{target_dir}' are owned by root:root."
        )

    return {
        "rule_id": "CIS-2.3.1",
        "title": "Ensure NGINX directories and files are owned by root",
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
        "root_dir_stat": root_entry,
        "total_checked": total_checked,
        "non_root_count": len(non_root_entries),
        "non_root_entries": non_root_entries,
        "access_errors": access_errors,
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis2_3_1(), indent=2, ensure_ascii=False))