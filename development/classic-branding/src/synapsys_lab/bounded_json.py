"""Strict decoding of bounded source bytes; no filesystem authority."""

import json
import math


FILE_BYTES = 1048576
LINE_BYTES = 65536
JSON_DEPTH = 20


class DecodeError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise DecodeError("PARSE_ERROR")
        result[key] = value
    return result


def _constant(_value):
    raise DecodeError("PARSE_ERROR")


def _float(value):
    number = float(value)
    if not math.isfinite(number):
        raise DecodeError("PARSE_ERROR")
    return number


def strict_object(raw, *, maximum=FILE_BYTES):
    """Check container depth before invoking the recursive standard decoder.

    The root object is depth one. Strings, including bracket characters inside
    strings, do not add container depth. Diagnostics never include source text.
    """
    if not isinstance(raw, bytes) or len(raw) > maximum:
        raise DecodeError("SIZE_LIMIT")
    try:
        text = raw.decode("utf-8", errors="strict")
        depth = 0
        quoted = False
        escaped = False
        for character in text:
            if quoted:
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == '"':
                    quoted = False
            elif character == '"':
                quoted = True
            elif character in "[{":
                depth += 1
                if depth > JSON_DEPTH:
                    raise DecodeError("JSON_DEPTH_LIMIT")
            elif character in "]}":
                depth -= 1
                if depth < 0:
                    raise DecodeError("PARSE_ERROR")
        value = json.loads(text, object_pairs_hook=_pairs,
                           parse_constant=_constant, parse_float=_float)
        if not isinstance(value, dict):
            raise DecodeError("PARSE_ERROR")
        pending = [value]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                for key, child in item.items():
                    key.encode("utf-8", errors="strict")
                    pending.append(child)
            elif isinstance(item, list):
                pending.extend(item)
            elif isinstance(item, str):
                item.encode("utf-8", errors="strict")
        return value
    except DecodeError:
        raise
    except (UnicodeError, ValueError, RecursionError, OverflowError):
        raise DecodeError("PARSE_ERROR") from None
