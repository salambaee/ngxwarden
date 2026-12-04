def alias_path_traversal(nodes, path, output, parent_directive=None, parent_args=None):
    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])

        if directive == "alias" and parent_directive == "location":
            loc_path = parent_args[0] if parent_args else ""
            alias_path = args[0] if args else ""
            if loc_path.endswith("/") and alias_path and not alias_path.endswith("/"):
                output.append({
                        "rule_id": "RULE-01",
                        "title": "Alias Path Traversal",
                        "severity": "HIGH",
                        "file": node.get("file", path),
                        "line": node.get("line"),
                })
        if "block" in node and isinstance(node["block"], list):
            alias_path_traversal(node["block"], path, output, directive, args)
