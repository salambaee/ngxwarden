import json
import os
import re


def _scan_file_for_nginx(filepath):
    if not os.path.exists(filepath):
        return {
            "path": filepath,
            "exists": False,
            "readable": False,
            "has_nginx_reference": None,
            "matches": [],
            "error": "File does not exist",
        }

    if not os.path.isfile(filepath):
        return {
            "path": filepath,
            "exists": True,
            "readable": False,
            "has_nginx_reference": None,
            "matches": [],
            "error": "Path is not a regular file",
        }

    matches = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, raw_line in enumerate(f, start=1):
                if re.search(r"nginx", raw_line, re.IGNORECASE):
                    matches.append({
                        "line": line_no,
                        "content": raw_line.strip(),
                    })
    except OSError as exc:
        return {
            "path": filepath,
            "exists": True,
            "readable": False,
            "has_nginx_reference": None,
            "matches": [],
            "error": str(exc),
        }

    return {
        "path": filepath,
        "exists": True,
        "readable": True,
        "has_nginx_reference": len(matches) > 0,
        "match_count": len(matches),
        "matches": matches,
    }


def cis2_5_2(target_files=None):
    if target_files is None:
        target_files = [
            "/usr/share/nginx/html/index.html",
            "/usr/share/nginx/html/50x.html",
        ]

    results = [_scan_file_for_nginx(fp) for fp in target_files]

    failing_files = [r for r in results if r.get("has_nginx_reference") is True]
    unreadable_or_missing = [r for r in results if r.get("has_nginx_reference") is None]
    passed_files = [r for r in results if r.get("has_nginx_reference") is False]

    if failing_files:
        status = "FAIL"
        detail = (
            f"Found 'nginx' reference(s) in {len(failing_files)} default page(s): "
            + ", ".join(f["path"] for f in failing_files)
            + "."
        )
    elif unreadable_or_missing and not passed_files:
        status = "MANUAL_REVIEW"
        detail = (
            "Default HTML pages (/usr/share/nginx/html/index.html or 50x.html) "
            "were not found or could not be read; verify manually."
        )
    elif unreadable_or_missing:
        status = "MANUAL_REVIEW"
        detail = (
            f"{len(passed_files)} file(s) had no 'nginx' reference, but "
            f"{len(unreadable_or_missing)} file(s) could not be read/found; verify manually."
        )
    else:
        status = "PASS"
        detail = (
            f"All {len(passed_files)} default page(s) contain no references to NGINX."
        )

    return {
        "rule_id": "CIS-2.5.2",
        "title": "Ensure default error and index.html pages do not reference NGINX",
        "category": "Basic Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Automated",
        "status": status,
        "audit_command": (
            "grep -i nginx /usr/share/nginx/html/index.html && "
            "grep -i nginx /usr/share/nginx/html/50x.html"
        ),
        "checked_files": results,
        "detail": detail,
    }


if __name__ == "__main__":
    print(json.dumps(cis2_5_2(), indent=2, ensure_ascii=False))