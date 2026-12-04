import re
import shutil
import subprocess
import json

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

def _parse_apt_policy(stdout_text):
    installed_ver = ""
    candidate_ver = ""

    for line in stdout_text.splitlines():
        s = line.strip()
        if s.startswith("Installed:"):
            installed_ver = s.split(":", 1)[1].strip()
        elif s.startswith("Candidate:"):
            candidate_ver = s.split(":", 1)[1].strip()
    return installed_ver, candidate_ver

def cis1_2_2():
    checks = []
    installed_version = ""
    candidate_version = ""
    update_available = None

    if shutil.which("apt-cache"):
        res = _run_cmd(["apt-cache", "policy", "nginx"])
        checks.append(res)
        if res["returncode"] == 0 and res["stdout"]:
            installed_version, candidate_version = _parse_apt_policy(res["stdout"])
            if installed_version and candidate_version and candidate_version != "(none)":
                update_available = installed_version != candidate_version

    if shutil.which("dnf"):
        checks.append(_run_cmd(["dnf", "info", "nginx"]))
    elif shutil.which("yum"):
        checks.append(_run_cmd(["yum", "info", "nginx"]))

    if not installed_version and shutil.which("dpkg-query"):
        q = _run_cmd(["dpkg-query", "-W", "-f=${Version}", "nginx"])
        checks.append(q)
        if q["returncode"] == 0 and q["stdout"]:
            installed_version = q["stdout"].strip()

    if not installed_version and shutil.which("nginx"):
        v = _run_cmd(["nginx", "-v"])
        checks.append(v)
        combined = f"{v['stderr']} {v['stdout']}"
        match = re.search(r"nginx/([^\s]+)", combined)
        if match:
            installed_version = match.group(1)

    return {
        "rule_id": "CIS-1.2.2",
        "title": "Ensure the latest software package is installed",
        "category": "Initial Setup",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "OS-Level",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "installed_version": installed_version or None,
        "candidate_version": candidate_version or None,
        "update_available": update_available,
        "audit_checks": checks,
        "reference": "http://nginx.org/en/linux_packages.html",
        "detail": (
            "Manual verification required per CIS Benchmark v2.1.0; collected "
            "installed/candidate package version details for review."
        ),
    }

if __name__ == "__main__":
    print(json.dumps(cis1_2_2(), indent=2, ensure_ascii=False))