"""Durable service state, so a restart cannot reset budgets or approvals.

The state file is JSON, written atomically (temp file, fsync, rename) after every change. Only an allow-list of
dataclasses is rebuilt on load. The file records the audit-log head it was written against; at startup the service
refuses to run if the audit log is shorter than, or disagrees with, that checkpoint (fail closed). It is not a defence
against someone who can edit both files: the audit head should also be kept somewhere the writer cannot edit.
"""
import json
import os
from dataclasses import fields, is_dataclass
from datetime import datetime
from decimal import Decimal

_ALLOWED = {}


def allow(*classes):
    for c in classes:
        _ALLOWED[c.__name__] = c


def encode(o):
    if o is None or isinstance(o, (bool, int, float, str)):
        return o
    if isinstance(o, Decimal):
        return {"__d": str(o)}
    if isinstance(o, datetime):
        return {"__dt": o.isoformat()}
    if isinstance(o, (frozenset, set)):
        return {"__fs": sorted((encode(x) for x in o), key=lambda x: json.dumps(x, sort_keys=True))}
    if isinstance(o, tuple):
        return {"__tp": [encode(x) for x in o]}
    if isinstance(o, list):
        return [encode(x) for x in o]
    if isinstance(o, dict):
        if all(isinstance(k, str) and not k.startswith("__") for k in o):
            return {k: encode(v) for k, v in o.items()}
        return {"__map": [[encode(k), encode(v)] for k, v in o.items()]}
    if is_dataclass(o) and type(o).__name__ in _ALLOWED:
        return {"__dc": type(o).__name__, "f": {f.name: encode(getattr(o, f.name)) for f in fields(o)}}
    raise TypeError(f"cannot persist {type(o).__name__}")


def decode(o):
    if isinstance(o, list):
        return [decode(x) for x in o]
    if not isinstance(o, dict):
        return o
    if "__d" in o:
        return Decimal(o["__d"])
    if "__dt" in o:
        return datetime.fromisoformat(o["__dt"])
    if "__fs" in o:
        return frozenset(decode(x) for x in o["__fs"])
    if "__tp" in o:
        return tuple(decode(x) for x in o["__tp"])
    if "__map" in o:
        return {decode(k): decode(v) for k, v in o["__map"]}
    if "__dc" in o:
        cls = _ALLOWED.get(o["__dc"])
        if cls is None:
            raise ValueError(f"state file names an unknown type {o['__dc']!r}")
        return cls(**{k: decode(v) for k, v in o["f"].items()})
    return {k: decode(v) for k, v in o.items()}


def write_atomic(path, payload):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
