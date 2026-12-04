import os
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

def cis1_2_1():
    repo_dirs = [
        "/etc/yum.repos.d",
        "/etc/dnf/repos.d",
        "/etc/apt/sources.list.d",
        "/etc/zypp/repos.d",
    ]
    existing_repo_dirs = [d for d in repo_dirs if os.path.isdir(d)]

    nginx_repo_files = []
    nginx_repo_lines = []

    if os.path.isfile("/etc/apt/sources.list"):
        try:
            with open("/etc/apt/sources.list", "r", encoding="utf-8", errors="ignore") as f:
                for idx, line in enumerate(f, start=1):
                    stripped = line.strip()
                    if stripped and not stripped.startswith("#") and "nginx" in stripped.lower():
                        nginx_repo_lines.append(f"/etc/apt/sources.list:{idx}: {stripped}")
        except OSError:
            pass

    for repo_dir in existing_repo_dirs:
        try:
            for root_dir, _, files in os.walk(repo_dir):
                for fname in sorted(files):
                    fpath = os.path.join(root_dir, fname)
                    if "nginx" in fname.lower():
                        nginx_repo_files.append(fpath)
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                            for idx, line in enumerate(f, start=1):
                                stripped = line.strip()
                                if stripped and not stripped.startswith("#") and "nginx" in stripped.lower():
                                    nginx_repo_lines.append(f"{fpath}:{idx}: {stripped}")
                    except OSError:
                        continue
        except OSError:
            continue

    audit_checks = []
    if shutil.which("dnf"):
        audit_checks.append(_run_cmd(["dnf", "repolist", "-v", "nginx-stable"]))
    if shutil.which("yum"):
        audit_checks.append(_run_cmd(["yum", "repolist", "-v", "nginx-stable"]))
    if shutil.which("apt-cache"):
        audit_checks.append(_run_cmd(["apt-cache", "policy", "nginx"]))

    return {
        "rule_id": "CIS-1.2.1",
        "title": "Ensure package manager repositories are properly configured",
        "category": "Initial Setup",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "existing_repo_dirs": existing_repo_dirs,
        "nginx_repo_files": nginx_repo_files,
        "nginx_repo_lines": nginx_repo_lines,
        "audit_checks": audit_checks,
        "reference": "http://nginx.org/en/linux_packages.html",
        "detail": (
            "Manual review required per CIS Benchmark v2.1.0; collected repository "
            "directories, NGINX repository entries, and package manager audit output."
        ),
    }

if __name__ == "__main__":
    print(cis1_2_1())