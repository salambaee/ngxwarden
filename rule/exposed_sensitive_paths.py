def _has_access_restriction(block_nodes):
    for child in block_nodes:
        if child.get("directive") in {"deny", "allow"}:
            return True
    return False


def exposed_sensitive_paths(nodes, path, output, context=None):
    if context is None:
        context = []

    sensitive_patterns = (
        ".git",
        ".env",
        ".htaccess",
        ".htpasswd",
        "backup",
        "config",
        "id_rsa",
        "wp-config.php",
        "phpmyadmin",
        "adminer",
        "server-status",
    )

    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])
        block = node.get("block")

        label = f"{directive} {' '.join(args)}".strip()
        current_context = context + [label] if directive else context

        if directive == "location" and args and isinstance(block, list):
            # PYTHON ANJINGG RUWET
            loc_target = str(args[-1]).strip("'\"").lower()

            is_sensitive = any(pattern in loc_target for pattern in sensitive_patterns)
            has_restriction = _has_access_restriction(block)

            if is_sensitive and not has_restriction:
                output.append({
                    "rule_id": "RULE-10",
                    "title": "Exposed Sensitive Path",
                    "severity": "HIGH",
                    "file": node.get("file", path),
                    "line": node.get("line"),
                    "location": args[-1],
                    "context": " -> ".join(current_context),
                })

        if isinstance(block, list):
            exposed_sensitive_paths(block, path, output, current_context)