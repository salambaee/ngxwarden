def proxy_pass(nodes, path, output, parent_context=None):
    if parent_context is None:
        parent_context = []

    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])
        label = f"{directive} {' '.join(args)}".strip()
        current_context = parent_context + [label] if directive else parent_context

        if directive == "proxy_pass" and args:
            target = args[0]
            if "$" in target:
                output.append({
                    "rule_id": "RULE-03",
                    "title": "Potential SSRF via Dynamic proxy_pass",
                    "severity": "HIGH",
                    "file": node.get("file", path),
                    "line": node.get("line"),
                    "context": " -> ".join(parent_context),
                    "target": target,
                })
        if "block" in node and isinstance(node["block"], list):
            proxy_pass(node["block"], path, output, current_context)