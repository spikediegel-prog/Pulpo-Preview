"""Fail-closed structural limits for untrusted JSON inputs.

Byte caps must be enforced before calling this parser when data comes from a
stream. These checks bound parser structure after decoding so deeply nested or
high-cardinality JSON cannot become an unbounded memory/CPU surface.
"""

from __future__ import annotations

import json
import math
from typing import Any


class ResourceLimitError(ValueError):
    """Untrusted input exceeded a frozen resource bound."""


def load_bounded_json(
    data: bytes | bytearray | str,
    *,
    max_bytes: int,
    max_depth: int = 24,
    max_items: int = 4_096,
    max_string_chars: int = 262_144,
) -> Any:
    if min(max_bytes, max_depth, max_items, max_string_chars) <= 0:
        raise ValueError("resource limits must be positive")
    if isinstance(data, str):
        byte_length = len(data.encode("utf-8"))
    elif isinstance(data, (bytes, bytearray)):
        byte_length = len(data)
    else:
        raise TypeError("JSON input must be bytes or text")
    if byte_length > max_bytes:
        raise ResourceLimitError("json_byte_limit_exceeded")

    def reject_constant(name: str) -> Any:
        # NaN/Infinity/-Infinity are Python extensions, not JSON; a value
        # that compares unequal to itself must not enter governed state.
        raise ResourceLimitError("json_constant_not_permitted")

    def bounded_int(text: str) -> int:
        if len(text.lstrip("-")) > 64:
            raise ResourceLimitError("json_integer_limit_exceeded")
        return int(text)

    def bounded_float(text: str) -> float:
        value = float(text)
        if not math.isfinite(value):
            raise ResourceLimitError("json_constant_not_permitted")
        return value

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        # Duplicate keys are a parser differential: the last value wins
        # here while another reader may keep the first.
        result: dict[str, Any] = {}
        for key, child in pairs:
            if key in result:
                raise ResourceLimitError("json_duplicate_key")
            result[key] = child
        return result

    try:
        value = json.loads(
            data,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
            parse_int=bounded_int,
            parse_float=bounded_float,
        )
    except RecursionError as exc:
        raise ResourceLimitError("json_depth_limit_exceeded") from exc
    stack: list[tuple[object, int]] = [(value, 1)]
    item_count = 0
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ResourceLimitError("json_depth_limit_exceeded")
        if isinstance(current, dict):
            item_count += len(current)
            if item_count > max_items:
                raise ResourceLimitError("json_item_limit_exceeded")
            for key, child in current.items():
                if len(key) > max_string_chars:
                    raise ResourceLimitError("json_string_limit_exceeded")
                stack.append((child, depth + 1))
        elif isinstance(current, list):
            item_count += len(current)
            if item_count > max_items:
                raise ResourceLimitError("json_item_limit_exceeded")
            for child in current:
                stack.append((child, depth + 1))
        elif isinstance(current, str) and len(current) > max_string_chars:
            raise ResourceLimitError("json_string_limit_exceeded")
    return value
