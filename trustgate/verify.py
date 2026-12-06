"""Offline audit verifier: check an audit file without running the service, and print what happened to a request.

    python -m trustgate.verify audit.jsonl                      # is the hash chain intact?
    python -m trustgate.verify audit.jsonl --head 12:ab34...    # also: is it consistent with a checkpoint you stored elsewhere?
    python -m trustgate.verify audit.jsonl --intent intent_abc  # receipt: every step for one request, with its chain position
"""
import argparse
import hashlib
import json
import sys


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def check(events, head=None):
    prev = "0" * 64
    for i, e in enumerate(events):
        body = {k: v for k, v in e.items() if k != "hash"}
        digest = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
        if e.get("prev") != prev or e.get("hash") != digest:
            return False, f"chain broken at event {i + 1}"
        prev = e["hash"]
    if head:
        n, h = head.split(":", 1)
        n = int(n)
        at = events[n - 1]["hash"] if 0 < n <= len(events) else ("0" * 64 if n == 0 else None)
        if at != h:
            return False, "log does not match the stored checkpoint (truncated, rewritten or a different log)"
    return True, f"{len(events)} events, chain intact, head {len(events)}:{prev}"


def receipt(events, intent_id):
    rows = [(i + 1, e) for i, e in enumerate(events) if e.get("intent_id") == intent_id]
    return [{"position": i, "event": e["event"], "at": e.get("at") or e.get("ts"), "hash": e["hash"][:16], "data": e.get("data")}
            for i, e in rows]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m trustgate.verify")
    ap.add_argument("audit_file")
    ap.add_argument("--head", help="checkpoint 'length:hash' stored somewhere the log's writer cannot edit")
    ap.add_argument("--intent", help="print the receipt (all events) for one intent id")
    a = ap.parse_args(argv)
    events = load(a.audit_file)
    ok, msg = check(events, a.head)
    print(("OK: " if ok else "FAIL: ") + msg)
    if ok and a.intent:
        trail = receipt(events, a.intent)
        print(json.dumps(trail, indent=2, default=str) if trail else "no events for that intent")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
