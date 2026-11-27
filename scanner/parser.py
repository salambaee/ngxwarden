import crossplane

def parse(path: str):
    payload = crossplane.parse(path, combine=True)
    if payload.get("status") != "ok":
        errors = payload.get("errors", [])
        raise RuntimeError(f"Gagal memparsing {path}: {errors}")
    return payload["config"][0]
