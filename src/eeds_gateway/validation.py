"""Input validation for tool arguments."""

from __future__ import annotations

from typing import Any

from eeds_gateway.connectors.base import ToolSpec


class ValidationError(Exception):
    pass


_TYPE_MAP = {
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
}


def validate_arguments(spec: ToolSpec, arguments: dict[str, Any] | None) -> dict[str, Any]:
    args = dict(arguments or {})
    if not isinstance(args, dict):
        raise ValidationError("Arguments must be an object")
    known = {param.name for param in spec.params}
    extra = set(args) - known
    if extra:
        raise ValidationError(f"Unknown arguments: {', '.join(sorted(extra))}")

    cleaned: dict[str, Any] = {}
    for param in spec.params:
        if param.name not in args or args[param.name] is None:
            if param.required:
                raise ValidationError(f"Missing required argument: {param.name}")
            if param.default is not None:
                cleaned[param.name] = param.default
            continue
        value = args[param.name]
        expected = _TYPE_MAP.get(param.type)
        if expected is bool:
            if not isinstance(value, bool):
                raise ValidationError(f"{param.name} must be a boolean")
        elif expected is int:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValidationError(f"{param.name} must be an integer")
        elif expected is not None and not isinstance(value, expected):
            raise ValidationError(f"{param.name} must be a {param.type}")
        if param.enum is not None and value not in param.enum:
            raise ValidationError(f"{param.name} must be one of: {param.enum}")
        if isinstance(value, str):
            if param.max_length is not None and len(value) > param.max_length:
                raise ValidationError(f"{param.name} exceeds max length {param.max_length}")
            if "\x00" in value:
                raise ValidationError(f"{param.name} contains invalid characters")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if param.minimum is not None and value < param.minimum:
                raise ValidationError(f"{param.name} must be >= {param.minimum}")
            if param.maximum is not None and value > param.maximum:
                raise ValidationError(f"{param.name} must be <= {param.maximum}")
        cleaned[param.name] = value
    return cleaned
