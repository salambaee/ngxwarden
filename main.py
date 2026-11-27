import crossplane

payload = crossplane.parse("/etc/nginx/nginx.conf", combine=True)

if payload.get("status") == "ok":
    conf = payload["config"][0]
    print("File: ", conf["file"])
    print("Parsed nodes: ", conf["parsed"])
else:
    print("Error parsing: ", payload.get("errors"))
