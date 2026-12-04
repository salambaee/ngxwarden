import json
import os
import re


def _parse_logrotate_config(filepath):
    if not os.path.exists(filepath):
        return {
            "path": filepath,
            "exists": False,
            "readable": False,
            "schedule": None,
            "rotate_count": None,
            "has_weekly": False,
            "has_rotate_13": False,
            "compliant": None,
            "error": "Logrotate file does not exist",
        }

    if not os.path.isfile(filepath):
        return {
            "path": filepath,
            "exists": True,
            "readable": False,
            "schedule": None,
            "rotate_count": None,
            "has_weekly": False,
            "has_rotate_13": False,
            "compliant": None,
            "error": "Path is not a regular file",
        }

    schedule = None
    rotate_count = None
    matched_lines = []

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, raw in enumerate(f, start=1):
                code = raw.split("#", 1)[0].strip()
                if not code:
                    continue

                if re.match(r"^(daily|weekly|monthly|yearly)$", code, re.IGNORECASE):
                    schedule = code.lower()
                    matched_lines.append({"line": line_no, "directive": code})

                m_rot = re.match(r"^rotate\s+(\d+)\b", code, re.IGNORECASE)
                if m_rot:
                    rotate_count = int(m_rot.group(1))
                    matched_lines.append({"line": line_no, "directive": code})
    except OSError as exc:
        return {
            "path": filepath,
            "exists": True,
            "readable": False,
            "schedule": None,
            "rotate_count": None,
            "has_weekly": False,
            "has_rotate_13": False,
            "compliant": None,
            "error": str(exc),
        }

    has_weekly = schedule == "weekly"
    has_rotate_13 = rotate_count == 13
    compliant = has_weekly and has_rotate_13

    return {
        "path": filepath,
        "exists": True,
        "readable": True,
        "schedule": schedule,
        "rotate_count": rotate_count,
        "has_weekly": has_weekly,
        "has_rotate_13": has_rotate_13,
        "matched_lines": matched_lines,
        "compliant": compliant,
    }


def cis3_4(logrotate_file="/etc/logrotate.d/nginx"):
    result = _parse_logrotate_config(logrotate_file)

    if not result.get("exists") or not result.get("readable"):
        status = "MANUAL_REVIEW"
        detail = (
            f"Logrotate configuration '{logrotate_file}' was not found or could not be read; "
            "verify log rotation settings manually."
        )
    elif result.get("compliant"):
        status = "PASS"
        detail = (
            f"'{logrotate_file}' is configured with 'weekly' rotation and 'rotate 13'."
        )
    else:
        issues = []
        if not result.get("has_weekly"):
            issues.append(f"schedule is '{result.get('schedule') or 'not set'}' (expected 'weekly')")
        if not result.get("has_rotate_13"):
            issues.append(
                f"rotate count is '{result.get('rotate_count') if result.get('rotate_count') is not None else 'not set'}' (expected '13')"
            )
        status = "FAIL"
        detail = f"Non-compliant logrotate configuration in '{logrotate_file}': " + "; ".join(issues) + "."

    return {
        "rule_id": "CIS-3.4",
        "title": "Ensure log files are rotated",
        "category": "Logging",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Automated",
        "status": status,
        "audit_commands": [
            "cat /etc/logrotate.d/nginx | grep weekly",
            "cat /etc/logrotate.d/nginx | grep rotate",
        ],
        "logrotate_check": result,
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis3_4(), indent=2, ensure_ascii=False))