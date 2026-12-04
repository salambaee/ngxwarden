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

def _extract_modules_flags(configure_line):
    modules = []
    for flag in re.findall(r"--(?:with|without)-([a-zA-Z0-9_]+)", configure_line):
        if flag not in modules:
            modules.append(flag)
    return modules