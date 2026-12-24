"""Strict, bounded JSON parsing and canonical serialization.

Standard ``json.loads`` silently accepts duplicate object keys, NaN/Infinity,
lone surrogate escapes, and arbitrarily deep nesting.  Any of those can turn
two views of the same MCP tool definition into different SHA-256 digests, so
this module rejects all of them before a value reaches the scanner.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .errors import StrictJsonError

MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64


def _reject_constant(token: str) -> Any:
    raise StrictJsonError(f"non-standard JSON constant {token!r} is not allowed")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJsonError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _check_decode_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            if depth > max_depth:
                raise StrictJsonError(f"JSON nesting exceeds maximum decode depth of {max_depth}")
        elif char in "}]":
            depth = max(depth - 1, 0)


def _validate_strings(value: Any) -> None:
    """Reject lone surrogates, non-finite floats, and non-string mapping keys."""

    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise StrictJsonError(
                    "JSON string contains a lone surrogate or invalid Unicode scalar"
                ) from exc
        elif isinstance(current, float):
            if not math.isfinite(current):
                raise StrictJsonError("non-finite JSON number is not allowed")
        elif isinstance(current, Mapping):
            for key, child in current.items():
                if not isinstance(key, str):
                    raise StrictJsonError("JSON object keys must be strings")
                stack.append(key)
                stack.append(child)
        elif isinstance(current, list):
            stack.extend(current)


def loads_strict(
    data: str | bytes,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Parse JSON under the strict fail-closed contract.

    Raises :class:`StrictJsonError` on invalid UTF-8, oversized payloads,
    duplicate keys, NaN/Infinity, lone surrogates, or excessive nesting.
    """

    if isinstance(data, bytes):
        if len(data) > max_bytes:
            raise StrictJsonError(
                f"JSON payload is {len(data)} bytes, above the {max_bytes}-byte limit"
            )
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise StrictJsonError("JSON payload is not valid UTF-8") from exc
    else:
        text = data
        try:
            byte_length = len(text.encode("utf-8", errors="strict"))
        except UnicodeEncodeError as exc:
            raise StrictJsonError(
                "JSON text contains a lone surrogate or invalid Unicode scalar"
            ) from exc
        if byte_length > max_bytes:
            raise StrictJsonError(f"JSON payload exceeds the {max_bytes}-byte limit")
    if text.startswith("\ufeff"):
        raise StrictJsonError("JSON payload must not start with a UTF-8 BOM")
    _check_decode_depth(text, max_depth)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except StrictJsonError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError, ValueError) as exc:
        raise StrictJsonError(f"invalid JSON: {exc}") from exc
    _validate_strings(value)
    return value


def load_file_strict(path: str | Path, *, max_bytes: int = MAX_JSON_BYTES) -> Any:
    """Read a UTF-8 JSON file and parse it strictly."""

    file_path = Path(path)
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise StrictJsonError(f"cannot stat JSON file {file_path}: {exc}") from exc
    if size > max_bytes:
        raise StrictJsonError(
            f"JSON file {file_path.name} is {size} bytes, above the {max_bytes}-byte limit"
        )
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        raise StrictJsonError(f"cannot read JSON file {file_path}: {exc}") from exc
    return loads_strict(raw, max_bytes=max_bytes)


def dumps_canonical(value: Any) -> str:
    """Compact, key-sorted UTF-8 JSON used for every canonical digest."""

    _validate_strings(value)
    try:
        return json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise StrictJsonError(f"value is not canonically serializable: {exc}") from exc


def canonical_bytes(value: Any) -> bytes:
    """Canonical JSON encoded as strict UTF-8 bytes."""

    return dumps_canonical(value).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    """SHA-256 hex digest of the canonical JSON representation."""

    import hashlib

    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def dumps_pretty(value: Any) -> str:
    """Human-reviewable deterministic JSON with a trailing newline."""

    _validate_strings(value)
    return (
        json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            indent=2,
            allow_nan=False,
        )
        + "\n"
    )
