import crossplane


def parse(path):
    payload = crossplane.parse(path, combine=True)
    if payload.get("status") != "ok":
        raise RuntimeError(f"Gagal: {payload.get('errors')}")
    return payload["config"][0]

def directory_listing(nodes, path, output):
    for node in nodes:
        if node.get("directive") == "autoindex":
            args = node.get("args", [])
            if args and args[0].lower() == "on":
                output.append({
                        "rule_id": "RULE-AUTOINDEX-01",
                        "title": "Directory listing is enabled",
                        "severity": "MEDIUM",
                        "file": path,
                        "line": node.get("line"),
                })
        if "block" in node and isinstance(node["block"], list):
            directory_listing(node["block"], path, output)


def scan(path):
    merge = parse(path)
    find = []
    directory_listing(merge.get("parsed", []), merge.get("file", path), find)
    return find

if __name__ == "__main__":
    found = scan("example.conf")
    print(f"Founded {len(found)}")
    for item in found:
        print(f"[{item['severity']}] {item['rule_id']} ({item['file']}:{item['line']})")
