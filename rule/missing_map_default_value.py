def _has_map_default(block_nodes):
    for child in block_nodes:
        directive = child.get("directive")
        args = child.get("args", [])
        if directive == "default":
            return True
        if directive and directive.lower() == "default":
            return True
        if args and str(args[0]).lower() == "default":
            return True
    return False

def missing_map_default_value(nodes, path, output, context=None):
    if context is None:
        context = []

    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])
        block = node.get("block")

        label = f"{directive} {' '.join(args)}".strip()
        current_context = context + [label] if directive else context
        if directive == "map" and isinstance(block, list):
            if not _has_map_default(block):
                map_var = args[1] if len(args) >= 2 else ""
                output.append({
                    "rule_id": "RULE-08",
                    "title": "Missing map Default Value",
                    "severity": "LOW",
                    "file": node.get("file", path),
                    "line": node.get("line"),
                    "variable": map_var,
                    "context": " -> ".join(current_context),
                })
    if isinstance(block, list):
        missing_map_default_value(block, path, output, current_context)