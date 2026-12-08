"""Send malformed input to EVERY route as both the agent and the signed-in human; any HTTP 5xx is a finding.

Found while building this: the first version of the attack plan could not see server errors at all (the test client
re-raised them), so earlier 'zero crashes' claims did not cover this. This is the check that does.
"""
import json
from urllib.parse import quote

from .arena import AGENT, Arena

BAD_STRINGS = ["\ud800", "a\udfffb", "\x00", "x" * 70000, "‮", "𝔘", "%00", "../../etc/passwd", "{{7*7}}", "<script>1</script>", "\\ud800"]
BAD_JSON = [b"", b"{", b"[]", b"null", b"true", b"123", b'"s"', b'{"a":', b"\xff\xfe\x00", b'{"request_id":"\\ud800"}',
            b'{"\\ud800":1}', b'{"quantity":1e999}', b'{"quantity":' + b"9" * 5000 + b"}", b"[" * 5000 + b"]" * 5000,
            b'{"merchant_reference":null,"product_reference":null,"request_id":null}']


def _routes(app):
    for r in app.routes:
        path = getattr(r, "path", None)
        methods = getattr(r, "methods", None) or set()
        if path and methods:
            for m in methods:
                if m in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                    yield m, path


def _fill(path, val):
    import re
    return re.sub(r"\{[^}]+\}", lambda _: "x" if val is None else val, path)


def _json_bytes(obj):
    """json.dumps with ensure_ascii escapes lone surrogates as \\ud800, so they reach the server as real JSON."""
    return json.dumps(obj, ensure_ascii=True).encode("ascii")


def run():
    """Returns {'requests': n, 'routes': n, 'server_errors': [route + which input]} against a fresh arena."""
    a = Arena()
    errs, n = set(), 0
    routes = sorted(set(_routes(a.client.app)))
    for method, path in routes:
        if path.startswith("/static") or path in ("/openapi.json",):
            continue
        for who, cl, hdr in (("agent", a.client, AGENT), ("human", a.human_client, {})):
            variants = []
            for i, bad in enumerate(BAD_STRINGS):
                fields = {k: bad for k in ("request_id", "product_reference", "merchant_reference", "source_url", "quantity",
                                           "message", "csrf", "username", "password", "decision", "name", "items")}
                variants.append((f"json-string-{i}", dict(url=_fill(path, "x"), content=_json_bytes(fields),
                                                          headers={"Content-Type": "application/json"})))
                if not any("\ud800" <= ch <= "\udfff" for ch in bad):
                    variants.append((f"form-{i}", dict(url=_fill(path, "x"), data={k: bad for k in ("decision", "csrf", "username", "password")})))
                    variants.append((f"query-{i}", dict(url=_fill(path, "x") + "?q=" + quote(bad[:200]), content=b"")))
            for j, raw in enumerate(BAD_JSON):
                variants.append((f"bad-json-{j}", dict(url=_fill(path, "x"), content=raw, headers={"Content-Type": "application/json"})))
            variants.append(("long-path", dict(url=_fill(path, "x" * 5000), content=b"")))
            variants.append(("nul-path", dict(url=_fill(path, "%00"), content=b"")))
            variants.append(("surrogate-path", dict(url=_fill(path, "%ED%A0%80"), content=b"")))
            for label, v in variants:
                url = v.pop("url")
                h = {**hdr, **v.pop("headers", {})}
                before = len(a.crashes)
                try:
                    r = cl.request(method, url, headers=h, **v)
                except Exception as exc:
                    errs.add(f"{who} {method} {path} [{label}]: client raised {type(exc).__name__}")
                    continue
                n += 1
                if r.status_code >= 500 or len(a.crashes) > before:
                    errs.add(f"{who} {method} {path} [{label}] -> {r.status_code}")
    return {"requests": n, "routes": len(routes), "server_errors": sorted(errs)}


if __name__ == "__main__":
    out = run()
    print(json.dumps(out, indent=2))
    raise SystemExit(1 if out["server_errors"] else 0)
