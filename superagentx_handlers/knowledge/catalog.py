"""Vector store settings catalogue (RAG contract section 1).

`vector_store_catalog.json` is a byte-identical copy of the shared contract file. The UI draws
its forms from it, the API and this runtime validate against it, so a setting cannot exist in
one place only.

Kinds of values (flat maps keyed by field `key`):
    chunking, embedding, search          shared by every store
    connection, index, searchParams      per store (store_type required)
"""
import json
import math
from functools import lru_cache
from importlib import resources

CATALOG_FILE = "vector_store_catalog.json"
SHARED_KINDS = ("chunking", "embedding", "search")
STORE_KINDS = ("connection", "index", "searchParams")


@lru_cache(maxsize=1)
def _load() -> dict:
    with resources.files(__package__).joinpath(CATALOG_FILE).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_catalog() -> dict:
    """The parsed catalogue. A fresh copy each call, so callers cannot change the cached one."""
    return json.loads(json.dumps(_load()))


def store_spec(store_type: str) -> dict:
    """The catalogue entry of an offered store (tier 1). Coming-soon and not-offered stores are refused."""
    key = (store_type or "").strip().lower()
    for spec in _load()["stores"]:
        if spec["type"] == key:
            if spec.get("notOffered"):
                raise ValueError(f"{spec['label']} is not offered: {spec['notOffered']}")
            if spec.get("comingSoon"):
                raise ValueError(f"{spec['label']} is coming soon and cannot be used yet.")
            return spec
    raise ValueError(f"Unknown vector store '{store_type}'.")


def unsupported_reason(store_type: str, field: str, value) -> str | None:
    """The catalogue's reason when a store does not support `field=value`, else None."""
    return (store_spec(store_type).get("unsupported") or {}).get(f"{field}.{value}")


def _fields(kind: str, store_type: str | None) -> list[dict]:
    if kind in SHARED_KINDS:
        return _load()[kind]["fields"]
    if kind in STORE_KINDS:
        if not store_type:
            raise ValueError(f"store_type is required to validate '{kind}' settings.")
        return (store_spec(store_type).get(kind) or {}).get("fields") or []
    raise ValueError(f"Unknown settings kind '{kind}'.")


def _coerce(field: dict, value):
    """Convert one value to the field's type; raises ValueError naming the field."""
    key, ftype = field["key"], field["type"]
    if ftype == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            return value.strip().lower() == "true"
        raise ValueError(f"'{key}' must be true or false.")
    if ftype == "int":
        if isinstance(value, bool):
            raise ValueError(f"'{key}' must be a whole number.")
        if isinstance(value, float):
            if not value.is_integer():
                raise ValueError(f"'{key}' must be a whole number.")
            value = int(value)
        try:
            value = int(str(value).strip()) if not isinstance(value, int) else value
        except ValueError:
            raise ValueError(f"'{key}' must be a whole number.") from None
    elif ftype == "float":
        if isinstance(value, bool):
            raise ValueError(f"'{key}' must be a number.")
        try:
            value = float(value)
        except (TypeError, ValueError):
            raise ValueError(f"'{key}' must be a number.") from None
        if not math.isfinite(value):
            raise ValueError(f"'{key}' must be a finite number.")
    elif ftype in ("string", "text", "secret", "select"):
        if not isinstance(value, (str, int, float)) or isinstance(value, bool):
            raise ValueError(f"'{key}' must be text.")
        value = str(value)
        if ftype == "select":
            allowed = [o["value"] for o in field.get("options") or []]
            if value not in allowed:
                raise ValueError(f"'{key}' must be one of {allowed}.")
        return value
    else:
        raise ValueError(f"'{key}' has an unknown field type '{ftype}'.")
    if field.get("min") is not None and value < field["min"]:
        raise ValueError(f"'{key}' must be at least {field['min']}.")
    if field.get("max") is not None and value > field["max"]:
        raise ValueError(f"'{key}' must be at most {field['max']}.")
    return value


def validate_settings(kind: str, values: dict | None, store_type: str | None = None) -> dict:
    """Validate one settings map against the catalogue and return it with defaults filled in.

    Rejects unknown keys, numbers outside min/max, select values not among the options, missing
    required values, `chunk_overlap >= chunk_size`, and a `search_mode` the store does not support.
    An empty string or None counts as "not set".
    """
    values = dict(values or {})
    fields = _fields(kind, store_type)
    by_key = {f["key"]: f for f in fields}
    unknown = sorted(k for k in values if k not in by_key)
    if unknown:
        raise ValueError(f"Unknown {kind} setting(s): {', '.join(unknown)}.")
    out = {}
    for field in fields:
        key = field["key"]
        value = values.get(key)
        if value is None or (isinstance(value, str) and value == "" and field["type"] != "secret"):
            value = field.get("default")
        if value is None or (field["type"] == "secret" and value == ""):
            if field.get("required"):
                raise ValueError(f"'{key}' is required.")
            out[key] = None
            continue
        out[key] = _coerce(field, value)

    if kind == "chunking" and out.get("chunk_size") is not None and out.get("chunk_overlap") is not None:
        if out["chunk_overlap"] >= out["chunk_size"]:
            raise ValueError("'chunk_overlap' must be smaller than 'chunk_size'.")
    if kind == "search" and store_type:
        reason = unsupported_reason(store_type, "search_mode", out.get("search_mode"))
        if reason:
            raise ValueError(reason)
    return out
