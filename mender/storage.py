"""Shared serialization, file identity and bounded result pages."""
import hashlib
import json

MAX_BYTES = 8192


def encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def fits(value):
    # Include JSON escaping of the text block in the MCP result.
    return len(encode({"content": [{"type": "text", "text": encode(value)}],
                       "isError": False})) <= MAX_BYTES


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def page(rows, cursor=0, limit=20, **metadata):
    if cursor < 0 or not 1 <= limit <= 100:
        raise ValueError("Invalid page")
    result = {**metadata, "rows": [], "next_cursor": None}
    for item in rows:
        current = cursor + len(result["rows"])
        if len(result["rows"]) == limit or not fits(
                dict(result, rows=result["rows"] + [item], next_cursor=current + 1)):
            if current == cursor:
                raise ValueError("Record exceeds page budget")
            result["next_cursor"] = current
            break
        result["rows"].append(item)
    return result
