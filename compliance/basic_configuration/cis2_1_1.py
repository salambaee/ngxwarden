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

def _extract_module_flags(configure_line):
    modules = []
    for flag in re.findall(r"--(?:with|without)-([a-zA-Z0-9_]+)", configure_line):
        if flag not in modules:
            modules.append(flag)
    return modules

def cis2_1_1():
    binary_path = shutil.which("nginx")
    if not binary_path:
        return {
            "rule_id": "CIS-2.1.1",
            "title": "Ensure only required modules are installed",
            "category": "Basic Configuration - Minimize NGINX Modules",
            "profile_applicability": [
                "Level 2 - Webserver",
                "Level 2 - Proxy",
                "Level 2 - Loadbalancer",
            ],
            "scope": "OS-Level",
            "assessment": "Manual",
            "status": "FAIL",
            "binary_path": None,
            "detail": "NGINX binary not found; cannot audit installed/compiled modules.",
        }
    cmd_result = _run_cmd([binary_path, "-V"])
    combined_output = f"{cmd_result['stderr']}\n{cmd_result['stdout']}".strip()
    lines = [line.strip() for line in combined_output.splitlines() if line.strip()]

    version_line = lines[0] if lines else ""
    configure_line = next(
        (line for line in lines if "configure arguments:" in line),
        "",
    )
    module_flags = _extract_module_flags(configure_line)

    return {
        "rule_id": "CIS-2.1.1",
        "title": "Ensure only required modules are installed",
        "category": "Basic Configuration - Minimize NGINX Modules",
        "profile_applicability": [
            "Level 2 - Webserver",
            "Level 2 - Proxy",
            "Level 2 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "binary_path": binary_path,
        "version_line": version_line,
        "configure_args": configure_line,
        "module_flags": module_flags,
        "audit_command": cmd_result,
        "reference": "http://nginx.org/en/docs/configure.html",
        "detail": (
            "Manual verification required per CIS Benchmark v2.1.0; review "
            "compiled modules from 'nginx -V' against workload requirements."
        ),
    }

if __name__ == "__main__":
    import json

    print(json.dumps(cis2_1_1(), indent=2, ensure_ascii=False))