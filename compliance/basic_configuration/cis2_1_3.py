import json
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


def cis2_1_3():
    binary_path = shutil.which("nginx")
    if not binary_path:
        return {
            "rule_id": "CIS-2.1.3",
            "title": "Ensure modules with gzip functionality are disabled",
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
            "gzip_modules_present": None,
            "matched_modules": [],
            "matched_lines": [],
            "detail": "NGINX binary not found; cannot verify gzip modules in build output.",
        }

    cmd_result = _run_cmd([binary_path, "-V"])
    combined_output = f"{cmd_result['stderr']}\n{cmd_result['stdout']}".strip()

    if cmd_result["returncode"] is None and not combined_output:
        return {
            "rule_id": "CIS-2.1.3",
            "title": "Ensure modules with gzip functionality are disabled",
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
            "gzip_modules_present": None,
            "matched_modules": [],
            "matched_lines": [],
            "audit_command": cmd_result,
            "detail": "Unable to execute 'nginx -V'; manual review required.",
        }

    pattern = re.compile(r"(http_gzip_module|http_gzip_static_module)")
    matched_lines = []
    matched_modules = []

    for line in combined_output.splitlines():
        clean_line = line.strip()
        found = pattern.findall(clean_line)
        if found:
            matched_lines.append(clean_line)
            for mod in found:
                if mod not in matched_modules:
                    matched_modules.append(mod)

    gzip_modules_present = len(matched_modules) > 0
    status = "FAIL" if gzip_modules_present else "PASS"

    return {
        "rule_id": "CIS-2.1.3",
        "title": "Ensure modules with gzip functionality are disabled",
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
        "gzip_modules_present": gzip_modules_present,
        "matched_modules": matched_modules,
        "matched_lines": matched_lines,
        "audit_command": cmd_result,
        "references": [
            "http://nginx.org/en/docs/configure.html",
            "http://nginx.org/en/docs/http/ngx_http_gzip_module.html",
            "http://nginx.org/en/docs/http/ngx_http_gzip_static_module.html",
        ],
        "detail": (
            f"Gzip module(s) detected ({', '.join(matched_modules)}); should be disabled per CIS 2.1.3."
            if gzip_modules_present
            else "No http_gzip_module or http_gzip_static_module found in NGINX build output."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(cis2_1_3(), indent=2, ensure_ascii=False))