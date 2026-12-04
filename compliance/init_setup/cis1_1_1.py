import shutil
import subprocess

def cis1_1_1():
    # nginx is installed?
    binary_path = shutil.which("nginx")
    version_output = ""
    installed = False

    if binary_path:
        installed = True
        try:
            proc = subprocess.run(
                [binary_path, "-v"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            version_output = (proc.stderr or proc.stdout).strip()
        except Exception as exc:
            version_output = f"unable to read version: {exc}"

    status = "PASS" if installed else "FAIL"
    return {
        "rule_id": "CIS-1.1.1",
        "title": "Ensure NGINX is installed",
        "category": "Initial Setup",
        "scope": "OS-Level",
        "status": status,
        "binary_path": binary_path,
        "detail": version_output if installed else "NGINX binary not found in PATH",
    }

# if __name__ == "__main__":
#     print(cis1_1_1())