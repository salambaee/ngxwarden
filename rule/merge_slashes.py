def merge_slashes_off(nodes, path, output, context=None):
    if context is None:
        context = []

    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])

        label = f"{directive} {' '.join(args)}".strip()
        current_context = context + [label] if directive else context

        if directive == "merge_slashes" and args:
            if args[0].lower() == "off":
                output.append({
                    "rule_id": "RULE-05",
                    "title": "merge_slashes Set To Off",
                    "severity": "MEDIUM",
                    "file": node.get("file", path),
                    "line": node.get("line"),
                    "context": " -> ".join(context),
                })
        if "block" in node and isinstance(node["block"], list):
            merge_slashes_off(node["block"], path, output, current_context)