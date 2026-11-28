import json
import crossplane

def tree(nodes, indent=0):
    space = " " * indent
    for node in nodes:
        directive = node.get("directive")
        args = node.get("args", [])
        line = node.get("line")
        arg_str = " ".join(args)
        print(f"{space} {line} {directive} {arg_str}".rstrip())

        if "block" in node and isinstance(node["block"], list):
            tree(node["block"], indent + 1)

def main():
    payload = crossplane.parse("example.conf", combine=True)

    if payload.get("status") != "ok":
        print("Status gagal ", payload.get("status"))
        print("Erros ", json.dump(payload.get("errors", []), indent=2))
        return

    for a in payload.get("config", []):
        tree(a.get("parsed", []))

if __name__ == "__main__":
    main()
