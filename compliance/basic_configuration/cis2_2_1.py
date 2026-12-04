import json
import os
import re
import shutil
import subprocess


def _run_cmd(cmd):
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return {
            "command": " ".join(cmd),
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "").strip(),
            "stderr": (proc.stderr or "").strip(),
        }
    except Exception as exc:
        return {
            "command": " ".join(cmd),
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
        }


def _extract_user_directive(conf_path):
    if not os.path.isfile(conf_path):
        return None, None
    pattern = re.compile(r"^\s*user\s+([^;\s]+)(?:\s+([^;\s]+))?\s*;")
    try:
        with open(conf_path, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, raw_line in enumerate(f, start=1):
                code_part = raw_line.split("#", 1)[0].strip()
                match = pattern.match(code_part)
                if match:
                    user_name = match.group(1).strip()
                    group_name = match.group(2).strip() if match.group(2) else None
                    return {
                        "file": conf_path,
                        "line": line_no,
                        "user": user_name,
                        "group": group_name,
                        "directive": code_part,
                    }, None
    except OSError as exc:
        return None, str(exc)
    return None, None


def _check_sudo_non_privileged(username, sudo_result):
    if sudo_result is None:
        return None, "sudo command not available"
    combined = f"{sudo_result.get('stdout', '')}\n{sudo_result.get('stderr', '')}".lower()
    if f"user {username.lower()} is not allowed to run sudo" in combined:
        return True, "User is not allowed to run sudo"
    if sudo_result.get("returncode") == 0 and "not allowed" not in combined:
        return False, "User appears to have sudo rules configured"
    return None, "Could not conclusively determine sudo privilege; review output"


def _check_groups_dedicated(username, groups_result):
    if groups_result is None:
        return None, "groups command not available"
    out = groups_result.get("stdout", "").strip()
    if not out:
        return None, "Empty groups output"
    rhs = out.split(":", 1)[1].strip() if ":" in out else out
    assigned_groups = [g.strip() for g in rhs.split() if g.strip()]
    is_only_primary = assigned_groups == [username]
    return is_only_primary, f"Groups detected: {out}"


def cis2_2_1(main_conf="/etc/nginx/nginx.conf"):
    user_info, read_err = _extract_user_directive(main_conf)

    if read_err:
        return {
            "rule_id": "CIS-2.2.1",
            "title": "Ensure that NGINX is run using a non-privileged, dedicated service account",
            "category": "Basic Configuration - Account Security",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "Config + OS-Level",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "conf_path": main_conf,
            "user_directive": None,
            "detail": f"Unable to read configuration file: {read_err}",
        }

    if not user_info:
        return {
            "rule_id": "CIS-2.2.1",
            "title": "Ensure that NGINX is run using a non-privileged, dedicated service account",
            "category": "Basic Configuration - Account Security",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "Config + OS-Level",
            "assessment": "Automated",
            "status": "FAIL",
            "conf_path": main_conf,
            "user_directive": None,
            "detail": "No 'user' directive found in nginx.conf; configure a dedicated non-privileged account.",
        }

    username = user_info["user"]
    if username == "root":
        return {
            "rule_id": "CIS-2.2.1",
            "title": "Ensure that NGINX is run using a non-privileged, dedicated service account",
            "category": "Basic Configuration - Account Security",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "Config + OS-Level",
            "assessment": "Automated",
            "status": "FAIL",
            "conf_path": main_conf,
            "user_directive": user_info,
            "detail": "NGINX user directive is set to 'root'; must use a non-privileged dedicated account.",
        }

    sudo_res = _run_cmd(["sudo", "-l", "-U", username]) if shutil.which("sudo") else None
    groups_res = _run_cmd(["groups", username]) if shutil.which("groups") else None

    sudo_ok, sudo_note = _check_sudo_non_privileged(username, sudo_res)
    groups_ok, groups_note = _check_groups_dedicated(username, groups_res)

    if sudo_ok is False or groups_ok is False:
        status = "FAIL"
    elif sudo_ok is True and groups_ok is True:
        status = "PASS"
    else:
        status = "MANUAL_REVIEW"

    return {
        "rule_id": "CIS-2.2.1",
        "title": "Ensure that NGINX is run using a non-privileged, dedicated service account",
        "category": "Basic Configuration - Account Security",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config + OS-Level",
        "assessment": "Automated",
        "status": status,
        "conf_path": main_conf,
        "user_directive": user_info,
        "privilege_checks": {
            "sudo_check": {
                "passed": sudo_ok,
                "note": sudo_note,
                "raw": sudo_res,
            },
            "groups_check": {
                "passed": groups_ok,
                "note": groups_note,
                "raw": groups_res,
            },
        },
        "reference": "http://nginx.org/en/docs/ngx_core_module.html#user",
        "detail": (
            f"User '{username}' verified as dedicated and non-privileged."
            if status == "PASS"
            else f"Audit result for user '{username}': {sudo_note}; {groups_note}."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(cis2_2_1(), indent=2, ensure_ascii=False))