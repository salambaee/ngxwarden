def none_in_valid_referers(nodes, path, output, context=None):
    if context is None:
        context = []

    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])

        label = f"{directive} {' '.join(args)}".strip()
        current_context = context + [label] if directive else context

        if directive == "valid_referers" and args:
            cleaned_args = [str(a).strip("'\"").lower() for a in args]
            if "none" in cleaned_args:
                output.append({
                    "rule_id": "RULE-09",
                    "title": "none in valid_referers",
                    "severity": "MEDIUM",
                    "file": node.get("file", path),
                    "line": node.get("line"),
                    "args": args,
                    "context": " -> ".join(current_context),
                })

        if "block" in node and isinstance(node["block"], list):
            none_in_valid_referers(node["block"], path, output, current_context)