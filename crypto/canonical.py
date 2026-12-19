"""Canonical JSON for signed payloads (receipts Phase 5, certificates Phase 6).

Recipe (docs/algorithms.md), byte-for-byte:

    json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    .encode("utf-8")

Floats are rejected everywhere (money and grades are integers — hard rule 6).
Key handling follows json.dumps exactly (including supported integer keys).
Lists keep their order; dicts are sorted recursively by sort_keys=True.

Status: implemented (Phase 1).
"""
from __future__ import annotations

import json


def _reject_floats(value) -> None:
    if isinstance(value, float):
        raise ValueError("floats are forbidden in canonical JSON; use integers (e.g. piasters)")
    if isinstance(value, dict):
        for v in value.values():
            _reject_floats(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _reject_floats(v)


def canonical_json(obj) -> bytes:
    """Serialize `obj` to canonical JSON bytes (sorted keys, no whitespace, UTF-8)."""
    _reject_floats(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
