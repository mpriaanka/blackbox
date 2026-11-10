"""Dependency-free validator for the (small) JSON-Schema subset BlackBox's own
schemas use: type, required, properties, items, enum, const. Exists so that
`blackbox validate` works on a bare server (FR-16, FR-20)."""
from __future__ import annotations

import json
from pathlib import Path

SCHEMA_DIR = Path(__file__).parent / "schemas"
_T = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _is(v, t: str) -> bool:
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    return isinstance(v, _T[t])


def check(v, schema: dict, path: str = "$") -> list[str]:
    errs: list[str] = []
    if "const" in schema and v != schema["const"]:
        errs.append(f"{path}: expected {schema['const']!r}, got {v!r}")
    if "enum" in schema and v not in schema["enum"]:
        errs.append(f"{path}: {v!r} not in {schema['enum']}")
    t = schema.get("type")
    if t is not None:
        ts = t if isinstance(t, list) else [t]
        if not any(_is(v, x) for x in ts):
            return errs + [f"{path}: expected {'|'.join(ts)}, got {type(v).__name__}"]
    if isinstance(v, dict):
        for k in schema.get("required", []):
            if k not in v:
                errs.append(f"{path}: missing required '{k}'")
        for k, sub in schema.get("properties", {}).items():
            if k in v:
                errs += check(v[k], sub, f"{path}.{k}")
    if isinstance(v, list) and "items" in schema:
        for i, x in enumerate(v[:500]):
            errs += check(x, schema["items"], f"{path}[{i}]")
    return errs


def load_schema(name: str) -> dict:
    return json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))


def validate_file(path: str) -> tuple[int, list[str]]:
    """.jsonl -> every line against the event schema; .json -> incident schema.
    Returns (records checked, errors). Truncated last lines are reported, not fatal."""
    errs: list[str] = []
    if path.endswith(".jsonl"):
        sch, n = load_schema("event"), 0
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                if not line.strip():
                    continue
                n += 1
                try:
                    errs += [f"line {i} {e}" for e in check(json.loads(line), sch)]
                except ValueError:
                    errs.append(f"line {i}: not valid JSON (truncated write?)")
        return n, errs[:50]
    with open(path, encoding="utf-8") as f:
        return 1, check(json.load(f), load_schema("incident"))[:50]
