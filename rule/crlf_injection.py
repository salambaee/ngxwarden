def crlf_injection(nodes, path, output):
    target_directives = {"add_header", "return"}
    risky_vars = ("$uri", "$document_uri", "$request_uri", "$arg_", "$http_")
    for node in nodes:
        args = node.get("args", [])

        if node.get("directive") in target_directives:
            for arg in args:
                if any(v in arg for v in risky_vars) or "\\r" in arg or "\\n" in arg:
                    output.append({
                        "rule_id": "RULE-02",
                        "title": "Potential CRLF Injection",
                        "severity": "HIGH",
                        "file": node.get("file", path),
                        "line": node.get("line"),
                    })
        if "block" in node and isinstance(node["block"], list):
            crlf_injection(node["block"], path, output)