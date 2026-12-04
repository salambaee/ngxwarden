import json
import os
import re


def _extract_nginx_user(conf_path):
    if not os.path.isfile(conf_path):
        return None, f"Configuration file not found: {conf_path}"

    pattern = re.compile(r"^\s*user\s+([^;\s]+)(?:\s+([^;\s]+))?\s*;")
    try:
        with open(conf_path, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, raw_line in enumerate(f, start=1):
                code_part = raw_line.split("#", 1)[0].strip()
                match = pattern.match(code_part)
                if match:
                    return {
                        "file": conf_path,
                        "line": line_no,
                        "user": match.group(1).strip(),
                        "group": match.group(2).strip() if match.group(2) else None,
                        "directive": code_part,
                    }, None
    except OSError as exc:
        return None, f"Unable to read configuration file: {exc}"

    return None, "No 'user' directive found in configuration file"


def _load_valid_shells(shells_path="/etc/shells"):
    valid_shells = []
    if not os.path.isfile(shells_path):
        return valid_shells, f"Shells file not found: {shells_path}"
    try:
        with open(shells_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s and not s.startswith("#") and s not in valid_shells:
                    valid_shells.append(s)
        return valid_shells, None
    except OSError as exc:
        return valid_shells, f"Unable to read {shells_path}: {exc}"


def _get_user_shell(username, passwd_path="/etc/passwd"):
    if not os.path.isfile(passwd_path):
        return None, f"Passwd file not found: {passwd_path}"
    try:
        with open(passwd_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if len(parts) >= 7 and parts[0] == username:
                    return parts[6].strip(), None
        return None, f"User '{username}' not found in {passwd_path}"
    except OSError as exc:
        return None, f"Unable to read {passwd_path}: {exc}"


def cis2_2_3(
    main_conf="/etc/nginx/nginx.conf",
    shells_path="/etc/shells",
    passwd_path="/etc/passwd",
):
    user_info, user_err = _extract_nginx_user(main_conf)
    if user_err or not user_info:
        return {
            "rule_id": "CIS-2.2.3",
            "title": "Ensure the NGINX service account has an invalid shell",
            "category": "Basic Configuration - Account Security",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "conf_path": main_conf,
            "user_directive": user_info,
            "target_user": None,
            "user_shell": None,
            "valid_shells": [],
            "detail": f"Cannot determine NGINX service account automatically: {user_err}",
        }

    username = user_info["user"]
    valid_shells, shells_err = _load_valid_shells(shells_path)
    user_shell, passwd_err = _get_user_shell(username, passwd_path)

    if passwd_err or user_shell is None:
        return {
            "rule_id": "CIS-2.2.3",
            "title": "Ensure the NGINX service account has an invalid shell",
            "category": "Basic Configuration - Account Security",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "conf_path": main_conf,
            "user_directive": user_info,
            "target_user": username,
            "user_shell": None,
            "valid_shells": valid_shells,
            "shells_warning": shells_err,
            "detail": f"Unable to read login shell for '{username}': {passwd_err}",
        }

    if shells_err and not valid_shells:
        return {
            "rule_id": "CIS-2.2.3",
            "title": "Ensure the NGINX service account has an invalid shell",
            "category": "Basic Configuration - Account Security",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "conf_path": main_conf,
            "user_directive": user_info,
            "target_user": username,
            "user_shell": user_shell,
            "valid_shells": [],
            "detail": f"Cannot verify valid shells list: {shells_err}",
        }

    has_valid_shell = user_shell in valid_shells
    status = "FAIL" if has_valid_shell else "PASS"

    return {
        "rule_id": "CIS-2.2.3",
        "title": "Ensure the NGINX service account has an invalid shell",
        "category": "Basic Configuration - Account Security",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Automated",
        "status": status,
        "conf_path": main_conf,
        "user_directive": user_info,
        "target_user": username,
        "user_shell": user_shell,
        "has_valid_shell": has_valid_shell,
        "valid_shells": valid_shells,
        "detail": (
            f"NGINX user '{username}' has a valid login shell '{user_shell}' (found in {shells_path})."
            if has_valid_shell
            else f"NGINX user '{username}' has a non-login / invalid shell '{user_shell}'."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(cis2_2_3(), indent=2, ensure_ascii=False))