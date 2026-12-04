def dangerous_root_location(nodes, path, output, parent_directive=None, parent_args=None, context=None):
    if context is None:
        context = []

    dangerous_prefixes = (
        "/",
        "/etc",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/var/log",
        "/var/run",
    )

    sensitive_tokens = (".git", ".env", "id_rsa", "shadow", "passwd")
    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])
        label = f"{directive} {' '.join(args)}".strip()
        current_context = context + [label] if directive else context

        if directive == "root" and parent_directive == "location" and args:
            root_path = args[0].strip("'\"")
            loc_path = parent_args[0].strip("'\"") if isinstance(parent_args, list) and parent_args else ""

            is_system_root = root_path == "/" or any(
                root_path == prefix or root_path.startswith(prefix.rstrip("/") + "/")
                for prefix in dangerous_prefixes
                if prefix != "/"
            )

            has_sensitive_token = any(token in root_path.lower() or token in loc_path.lower() for token in sensitive_tokens)

            if is_system_root or has_sensitive_token:
                output.append({
                    "rule_id": "RULE-07",
                    "title": "Dangerous root Location",
                    "severity": "HIGH",
                    "file": node.get("file", path),
                    "line": node.get("line"),
                    "location": loc_path,
                    "root": root_path,
                    "context": " -> ".join(context),
                })
        if "block" in node and isinstance(node["block"], list):
            dangerous_root_location(node["block"], path, output, directive, args, current_context)