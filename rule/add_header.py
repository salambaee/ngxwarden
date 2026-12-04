def _has_direct_add_header(block_nodes):
    for child in block_nodes:
        if child.get("directive") == "add_header":
            return True
    return False

def add_header_redefinition(nodes, path, output, inherited_has_header=False):
    for node in nodes:
        directive = node.get("directive")
        block = node.get("block")

        if isinstance(block, list):
            has_local_header = _has_direct_add_header(block)
            if inherited_has_header and has_local_header and directive in {"server", "location"}:
                for child in block:
                    if child.get("directive") == "add_header":
                        output.append({
                            "rule_id": "RULE-04",
                            "title": "add_header Redefinition Overrides Inherited Headers",
                            "severity": "MEDIUM",
                            "file": child.get("file", path),
                            "line": child.get("line"),
                        })
            next_inherited = inherited_has_header or has_local_header
            add_header_redefinition(block, path, output, next_inherited)