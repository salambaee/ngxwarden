import json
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

def cis2_1_2():
    binary_path = shutil.which("nginx")
    if not binary_path:
        return {
            "rule_id": "CIS-2.1.2",
            "title": "Ensure HTTP WebDAV module is not installed",
            "category": "Basic Configuration - Minimize NGINX Modules",
            "profile_applicability": [
                "Level 2 - Webserver",
                "Level 2 - Proxy",
                "Level 2 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Automated",
            "status": "FAIL",
            "binary_path": None,
            "webdav_installed": None,
            "matched_lines": [],
            "detail": "NGINX binary not found; cannot verify that http_dav_module is absent.",
        }

    cmd_result = _run_cmd([binary_path, "-V"])
    combined_output = f"{cmd_result['stderr']}\n{cmd_result['stdout']}".strip()

    if cmd_result["returncode"] is None and not combined_output:
        return {
            "rule_id": "CIS-2.1.2",
            "title": "Ensure HTTP WebDAV module is not installed",
            "category": "Basic Configuration - Minimize NGINX Modules",
            "profile_applicability": [
                "Level 2 - Webserver",
                "Level 2 - Proxy",
                "Level 2 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Automated",
            "status": "MANUAL_REVIEW",
            "binary_path": binary_path,
            "webdav_installed": None,
            "matched_lines": [],
            "audit_command": cmd_result,
            "detail": "Unable to execute 'nginx -V'; manual review required.",
        }

    matched_lines = [
        line.strip()
        for line in combined_output.splitlines()
        if "http_dav_module" in line
    ]
    webdav_installed = len(matched_lines) > 0
    status = "FAIL" if webdav_installed else "PASS"

    return {
        "rule_id": "CIS-2.1.2",
        "title": "Ensure HTTP WebDAV module is not installed",
        "category": "Basic Configuration - Minimize NGINX Modules",
        "profile_applicability": [
            "Level 2 - Webserver",
            "Level 2 - Proxy",
            "Level 2 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Automated",
        "status": status,
        "binary_path": binary_path,
        "webdav_installed": webdav_installed,
        "matched_lines": matched_lines,
        "audit_command": cmd_result,
        "references": [
            "http://nginx.org/en/docs/configure.html",
            "https://tools.ietf.org/html/rfc4918",
        ],
        "detail": (
            "http_dav_module found in NGINX build arguments; module should not be installed."
            if webdav_installed
            else "http_dav_module not found in NGINX build output."
        ),
    }

if __name__ == "__main__":
    print(json.dumps(cis2_1_2(), indent=2, ensure_ascii=False))