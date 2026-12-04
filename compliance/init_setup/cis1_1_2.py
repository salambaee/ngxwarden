import shutil
import subprocess

def cis1_1_2():
    binary_path = shutil.which("nginx")
    if not binary_path:
        return {
            "rule_id": "CIS-1.1.2",
            "title": "Ensure NGINX is installed from source",
            "category": "Initial Setup",
            "scope": "OS-Level",
            "assessment": "Manual",
            "status": "FAIL",
            "binary_path": None,
            "detail": "NGINX binary not found; cannot verify source installation.",
        }
    try:
        proc = subprocess.run(
            [binary_path, "-V"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        build_info = (proc.stderr or proc.stdout).strip()
    except Exception as exc:
        return {
            "rule_id": "CIS-1.1.2",
            "title": "Ensure NGINX is installed from source",
            "category": "Initial Setup",
            "scope": "OS-Level",
            "assessment": "Manual",
            "status": "MANUAL_REVIEW",
            "binary_path": binary_path,
            "detail": f"Unable to inspect build arguments via nginx -V: {exc}",
        }
    first_line = build_info.splitlines()[0] if build_info else ""
    configure_lines = [
        line.strip()
        for line in build_info.splitlines()
        if "configure arguments:" in line
    ]

    return {
        "title": "Ensure NGINX is installed from source",
        "category": "Initial Setup",
        "scope": "OS-Level",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "binary_path": binary_path,
        "version_line": first_line,
        "configure_args": configure_lines[0] if configure_lines else "",
        "detail": "Manual verification required per CIS Benchmark v2.1.0; build/configure info collected for review.",
    }

# if __name__ == "__main__":
#     print(cis1_1_2())