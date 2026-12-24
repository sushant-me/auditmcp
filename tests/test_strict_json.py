from __future__ import annotations

import json

import pytest

from auditmcp.errors import StrictJsonError
from auditmcp.strict_json import (
    MAX_JSON_DEPTH,
    canonical_bytes,
    canonical_sha256,
    dumps_canonical,
    dumps_pretty,
    load_file_strict,
    loads_strict,
)


def test_accepts_normal_json_and_preserves_unicode() -> None:
    value = loads_strict('{"b": 1, "a": ["x", "\\u00e9", "\\ud83d\\ude00"]}')
    assert value == {"b": 1, "a": ["x", "é", "😀"]}


def test_rejects_duplicate_keys_at_top_level() -> None:
    with pytest.raises(StrictJsonError, match="duplicate JSON object key 'a'"):
        loads_strict('{"a": 1, "a": 2}')


def test_rejects_duplicate_keys_in_nested_object() -> None:
    with pytest.raises(StrictJsonError, match="duplicate JSON object key 'x'"):
        loads_strict('{"outer": {"x": 1, "x": 2}}')


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_rejects_nonstandard_constants(constant: str) -> None:
    with pytest.raises(StrictJsonError, match="non-standard JSON constant"):
        loads_strict(f'{{"x": {constant}}}')


def test_rejects_overflowing_float_literal() -> None:
    with pytest.raises(StrictJsonError, match="non-finite"):
        loads_strict('{"x": 1e400}')


@pytest.mark.parametrize("payload", ['"\\ud800"', '"\\udc00"', '{"\\ud800": 1}', '["\\udfff"]'])
def test_rejects_lone_surrogate_escapes(payload: str) -> None:
    with pytest.raises(StrictJsonError, match="surrogate"):
        loads_strict(payload)


def test_rejects_surrogate_in_python_string_input() -> None:
    with pytest.raises(StrictJsonError, match="surrogate"):
        loads_strict('"' + "\ud800" + '"')


def test_rejects_invalid_utf8_bytes() -> None:
    with pytest.raises(StrictJsonError, match="not valid UTF-8"):
        loads_strict(b'{"x": "\xff"}')


def test_rejects_bom() -> None:
    with pytest.raises(StrictJsonError, match="BOM"):
        loads_strict(b"\xef\xbb\xbf{}")


def test_rejects_payload_over_byte_limit() -> None:
    with pytest.raises(StrictJsonError, match="byte limit"):
        loads_strict('{"x": "' + "a" * 100 + '"}', max_bytes=32)


def test_rejects_deep_nesting() -> None:
    depth = MAX_JSON_DEPTH + 1
    payload = "[" * depth + "0" + "]" * depth
    with pytest.raises(StrictJsonError, match="decode depth"):
        loads_strict(payload)


def test_allows_nesting_at_the_limit() -> None:
    depth = MAX_JSON_DEPTH
    payload = "[" * depth + "0" + "]" * depth
    assert loads_strict(payload) is not None


def test_depth_tracking_ignores_brackets_inside_strings() -> None:
    payload = json.dumps({"x": "[" * 500 + "]" * 500})
    assert loads_strict(payload)["x"].startswith("[" * 500)


def test_canonical_dumps_is_sorted_and_compact() -> None:
    value = {"b": 1, "a": {"z": 2, "y": [True, None, "é"]}}
    rendered = dumps_canonical(value)
    assert rendered == '{"a":{"y":[true,null,"é"],"z":2},"b":1}'
    assert " " not in rendered


def test_canonical_digest_is_key_order_independent() -> None:
    a = {"b": [3, 2, 1], "a": {"x": 1, "y": 2}}
    b = {"a": {"y": 2, "x": 1}, "b": [3, 2, 1]}
    assert canonical_sha256(a) == canonical_sha256(b)
    assert canonical_bytes(a) == canonical_bytes(b)


def test_canonical_digest_changes_on_semantic_change() -> None:
    base = {"a": 1, "b": "two"}
    assert canonical_sha256(base) != canonical_sha256({"a": 1, "b": "three"})
    assert canonical_sha256(base) != canonical_sha256({"a": 1.0, "b": "two"})


def test_canonical_rejects_lone_surrogate() -> None:
    with pytest.raises(StrictJsonError):
        dumps_canonical({"x": "\ud800"})


def test_canonical_rejects_non_string_keys() -> None:
    with pytest.raises(StrictJsonError):
        dumps_canonical({1: "x"})


def test_pretty_dump_is_sorted_and_has_trailing_newline() -> None:
    rendered = dumps_pretty({"z": 1, "a": {"b": 2}})
    assert rendered.endswith("\n")
    assert rendered.index('"a"') < rendered.index('"z"')


def test_load_file_strict_rejects_duplicate_keys(tmp_path) -> None:
    path = tmp_path / "bad.json"
    path.write_text('{"a": 1, "a": 2}', encoding="utf-8")
    with pytest.raises(StrictJsonError, match="duplicate"):
        load_file_strict(path)


def test_load_file_strict_missing_file(tmp_path) -> None:
    with pytest.raises(StrictJsonError, match="cannot stat"):
        load_file_strict(tmp_path / "missing.json")


def test_load_file_strict_size_limit(tmp_path) -> None:
    path = tmp_path / "big.json"
    path.write_text('{"x": "' + "a" * 200 + '"}', encoding="utf-8")
    with pytest.raises(StrictJsonError, match="above"):
        load_file_strict(path, max_bytes=32)


@pytest.mark.parametrize(
    "payload",
    ["", "{", "[]]", '{"a":}', "tru", '"unterminated', "{'a': 1}", '{"a": 1,}'],
)
def test_malformed_json_raises_strict_error(payload: str) -> None:
    with pytest.raises(StrictJsonError):
        loads_strict(payload)
