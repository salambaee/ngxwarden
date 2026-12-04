def _has_directive(block_nodes, target_name):
    for child in block_nodes:
        if child.get("directive") in target_name:
            return True
    return False

def missing_root_location(nodes, path, output, context=None):
    if context is None:
        context = []

    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])
        block = node.get("block")

        label = f"{directive} {' '.join(args)}".strip()
        current_context = context + [label] if directive else context

        in_http_server = (
            any(item == "http" or item.startswith("http ") for item in context)
            and any(item == "server" or item.startswith("server ") for item in context)
        )

        if directive == "location" and in_http_server and isinstance(block, list):
            if not _has_directive(block, {"root", "alias"}):
                output.append({
                    "rule_id": "RULE-06",
                    "title": "Missing root Location",
                    "severity": "MEDIUM",
                    "file": node.get("file", path),
                    "line": node.get("line"),
                    "context": " -> ".join(current_context),
                })
        if isinstance(block, list):
            missing_root_location(block, path, output, current_context)