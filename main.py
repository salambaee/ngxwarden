from rule.crlf_injection import crlf_injection
from rule.path_traversal import alias_path_traversal
from rule.proxy_pass import proxy_pass
from rule.add_header import add_header_redefinition
from rule.merge_slashes import merge_slashes_off

import crossplane


def parse(path):
    payload = crossplane.parse(path, combine=True)
    if payload.get('status') != "ok":
        raise RuntimeError(f"Failed: {payload.get('errors')}")
    return payload["config"][0]

def scan(path):
    merge = parse(path)
    find = []
    crlf_injection(merge.get("parsed", []), merge.get("file", path), find)
    alias_path_traversal(merge.get("parsed", []), merge.get("file", path), find)
    proxy_pass(merge.get("parsed", []), merge.get("file", path), find)
    add_header_redefinition(merge.get("parsed", []), merge.get("file", path), find)
    merge_slashes_off(merge.get("parsed", []), merge.get("file", path), find)
    return find

if __name__ == "__main__":
    found = scan("example.conf")
    print(f"Founded {len(found)}")
    for item in found:
        print(f"[{item['severity']}] {item['rule_id']} ({item['file']}:{item['line']})")