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


def cis2_2_2(main_conf="/etc/nginx/nginx.conf"):
    user_info, user_err = _extract_nginx_user(main_conf)

    if user_err or not user_info:
        return {
            "rule_id": "CIS-2.2.2",
            "title": "Ensure the NGINX service account is locked",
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
            "passwd_status": None,
            "audit_command": None,
            "detail": f"Cannot determine NGINX service account automatically: {user_err}",
        }

    username = user_info["user"]
    passwd_bin = shutil.which("passwd")

    if not passwd_bin:
        return {
            "rule_id": "CIS-2.2.2",
            "title": "Ensure the NGINX service account is locked",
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
            "passwd_status": None,
            "audit_command": None,
            "detail": "'passwd' command not available on this system; manual check required.",
        }

    cmd_result = _run_cmd([passwd_bin, "-S", username])
    combined_out = f"{cmd_result['stdout']}\n{cmd_result['stderr']}".strip()
    parts = cmd_result["stdout"].split() if cmd_result["stdout"] else []
    status_code = parts[1].upper() if len(parts) >= 2 else None

    if status_code == "LK" or "password locked" in combined_out.lower():
        status = "PASS"
        detail = f"Service account '{username}' is locked (status code: {status_code or 'LK'})."
    elif status_code in ("PS", "NP") or "password set" in combined_out.lower():
        status = "FAIL"
        detail = f"Service account '{username}' is not locked (status code: {status_code or 'unlocked'})."
    else:
        status = "MANUAL_REVIEW"
        detail = f"Unable to determine lock state cleanly for '{username}'; inspect passwd -S output."

    return {
        "rule_id": "CIS-2.2.2",
        "title": "Ensure the NGINX service account is locked",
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
        "passwd_status_code": status_code,
        "audit_command": cmd_result,
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis2_2_2(), indent=2, ensure_ascii=False))