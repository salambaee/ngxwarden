import glob
import json
import os
import re

def _collect_config_files(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    if extra_patterns is None:
        extra_patterns = ["/etc/nginx/conf.d/*.conf", "/etc/nginx/conf.d/*"]

    files = []
    seen = set()

    def _add_file(path):
        norm = os.path.abspath(path)
        if os.path.isfile(norm) and norm not in seen:
            seen.add(norm)
            files.append(norm)

    def _scan_includes(filepath, depth=0):
        if depth > 20 or not os.path.isfile(filepath):
            return
        base_dir = os.path.dirname(os.path.abspath(filepath))
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    code_part = line.split("#", 1)[0].strip()
                    if not code_part:
                        continue
                    inc_match = re.match(r"^include\s+([^;]+);$", code_part, re.IGNORECASE)
                    if inc_match:
                        pattern = inc_match.group(1).strip().strip('"').strip("'")
                        if not os.path.isabs(pattern):
                            pattern = os.path.join(base_dir, pattern)
                        for matched in sorted(glob.glob(pattern)):
                            if os.path.isfile(matched):
                                _add_file(matched)
                                _scan_includes(matched, depth + 1)
        except OSError:
            pass

    _add_file(main_conf)
    _scan_includes(main_conf)

    for pat in extra_patterns:
        for matched in sorted(glob.glob(pat)):
            if os.path.isfile(matched):
                _add_file(matched)

    return files


def _extract_port_from_listen(args_str):
    tokens = args_str.strip().split()
    if not tokens:
        return None
    target = tokens[0]

    ipv6_match = re.match(r"^\[[^\]]+\]:(\d+)$", target)
    if ipv6_match:
        return ipv6_match.group(1)

    if ":" in target and not target.startswith("unix:"):
        maybe_port = target.rsplit(":", 1)[1]
        if maybe_port.isdigit():
            return maybe_port

    if target.isdigit():
        return target

    return None


def cis2_4_1(main_conf="/etc/nginx/nginx.conf", extra_patterns=None):
    target_files = _collect_config_files(main_conf=main_conf, extra_patterns=extra_patterns)

    if not target_files:
        return {
            "rule_id": "CIS-2.4.1",
            "title": "Ensure NGINX only listens for network connections on authorized ports",
            "category": "Basic Configuration - Network Configuration",
            "profile_applicability": [
                "Level 1 - Webserver",
                "Level 1 - Proxy",
                "Level 1 - Loadbalancer",
            ],
            "scope": "Config-Scannable",
            "assessment": "Manual",
            "status": "MANUAL_REVIEW",
            "scanned_files": [],
            "listening_directives": [],
            "detected_ports": [],
            "detail": "No NGINX configuration files found; verify configuration paths manually.",
        }

    listen_regex = re.compile(r"\blisten\s+([^;]+);", re.IGNORECASE)
    listeners = []
    ports = []

    for fpath in target_files:
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for line_no, raw_line in enumerate(f, start=1):
                    code_part = raw_line.split("#", 1)[0].strip()
                    if not code_part:
                        continue
                    for match in listen_regex.finditer(code_part):
                        args_part = " ".join(match.group(1).strip().split())
                        port_val = _extract_port_from_listen(args_part)
                        entry = {
                            "file": fpath,
                            "line": line_no,
                            "port": port_val,
                            "arguments": args_part,
                            "directive": f"listen {args_part};",
                        }
                        listeners.append(entry)
                        if port_val and port_val not in ports:
                            ports.append(port_val)
        except OSError as exc:
            listeners.append({
                "file": fpath,
                "line": None,
                "port": None,
                "arguments": None,
                "error": str(exc),
            })

    return {
        "rule_id": "CIS-2.4.1",
        "title": "Ensure NGINX only listens for network connections on authorized ports",
        "category": "Basic Configuration - Network Configuration",
        "profile_applicability": [
            "Level 1 - Webserver",
            "Level 1 - Proxy",
            "Level 1 - Loadbalancer",
        ],
        "scope": "Config-Scannable",
        "assessment": "Manual",
        "status": "MANUAL_REVIEW",
        "scanned_files": target_files,
        "listener_count": len(listeners),
        "detected_ports": ports,
        "listening_directives": listeners,
        "detail": (
            f"Found {len(listeners)} active 'listen' directive(s) across ports {ports}; "
            "manually verify that every listening port is authorized."
        ),
    }


if __name__ == "__main__":
    print(json.dumps(cis2_4_1(), indent=2, ensure_ascii=False))