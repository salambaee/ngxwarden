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


def _detect_pid_path(main_conf="/etc/nginx/nginx.conf", default_pid="/var/run/nginx.pid"):
    if os.path.isfile(main_conf):
        pattern = re.compile(r"^\s*pid\s+([^;\s]+)\s*;")
        try:
            with open(main_conf, "r", encoding="utf-8", errors="ignore") as f:
                for raw_line in f:
                    code_part = raw_line.split("#", 1)[0].strip()
                    match = pattern.match(code_part)
                    if match:
                        configured = match.group(1).strip().strip('"').strip("'")
                        if not os.path.isabs(configured):
                            base_dir = os.path.dirname(os.path.abspath(main_conf))
                            return os.path.normpath(os.path.join(base_dir, configured)), "nginx.conf"
                        return os.path.normpath(configured), "nginx.conf"
        except OSError:
            pass
    return default_pid, "default"


def cis2_3_3(
    main_conf="/etc/nginx/nginx.conf",
    pid_path=None,
):
    if pid_path:
        target_pid = os.path.normpath(pid_path)
        pid_source = "explicit"
    else:
        target_pid, pid_source = _detect_pid_path(main_conf=main_conf)

    if not os.path.exists(target_pid):
        return {
            "rule_id": "CIS-2.3.3",
            "title": "Ensure the NGINX process ID (PID) file is secured",
            "category": "Basic Configuration - Permissions and Ownership",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "pid_path": target_pid,
            "pid_source": pid_source,
            "owner_ok": None,
            "permissions_ok": None,
            "issues": [],
            "detail": (
                f"PID file '{target_pid}' not found; NGINX may not be running or uses a custom PID path."
            ),
        }

    try:
        st = os.stat(target_pid)
    except OSError as exc:
        return {
            "rule_id": "CIS-2.3.3",
            "title": "Ensure the NGINX process ID (PID) file is secured",
            "category": "Basic Configuration - Permissions and Ownership",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "pid_path": target_pid,
            "pid_source": pid_source,
            "owner_ok": None,
            "permissions_ok": None,
            "issues": [str(exc)],
            "detail": f"Unable to stat PID file '{target_pid}': {exc}",
        }

    owner_name, group_name = _resolve_owner_group(st.st_uid, st.st_gid)
    owner_ok = (st.st_uid == 0) and (st.st_gid == 0)

    mode = stat.S_IMODE(st.st_mode)
    mode_octal = f"{mode:04o}"
    permissions_ok = (mode & ~0o644) == 0

    issues = []
    if not owner_ok:
        issues.append(f"Expected owner:group 'root:root', found '{owner_name}:{group_name}'")
    if not permissions_ok:
        issues.append(f"Expected permissions '644' (or within 0644), found '{mode_octal}'")
        if mode & stat.S_IWGRP:
            issues.append("group write permission (g+w) is set")
        if mode & stat.S_IWOTH:
            issues.append("other write permission (o+w) is set")
        if mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH):
            issues.append("execute permission bit is set")
        if mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
            issues.append("special permission bit (SUID/SGID/sticky) is set")

    status = "PASS" if (owner_ok and permissions_ok) else "FAIL"

    return {
        "rule_id": "CIS-2.3.3",
        "title": "Ensure the NGINX process ID (PID) file is secured",
        "category": "Basic Configuration - Permissions and Ownership",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Automated",
        "status": status,
        "pid_path": target_pid,
        "pid_source": pid_source,
        "owner": owner_name,
        "group": group_name,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mode": mode_octal,
        "expected_owner_group": "root:root",
        "expected_mode": "644",
        "owner_ok": owner_ok,
        "permissions_ok": permissions_ok,
        "issues": issues,
        "detail": (
            f"PID file '{target_pid}' is owned by root:root with mode {mode_octal}."
            if status == "PASS"
            else f"PID file '{target_pid}' failed CIS 2.3.3 checks: {'; '.join(issues)}."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(cis2_3_3(), indent=2, ensure_ascii=False))