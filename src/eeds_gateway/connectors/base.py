"""Connector plugin interface."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from eeds_gateway.risk import RiskTier

ToolHandler = Callable[[dict[str, Any]], Awaitable[Any]]
RiskResolver = Callable[[dict[str, Any]], Awaitable[RiskTier] | RiskTier]


@dataclass
class ToolParam:
    name: str
    type: str
    description: str
    required: bool = True
    default: Any = None
    enum: list[Any] | None = None
    minimum: float | None = None
    maximum: float | None = None
    max_length: int | None = None


@dataclass
class ToolSpec:
    name: str
    description: str
    risk: RiskTier
    handler: ToolHandler
    params: list[ToolParam] = field(default_factory=list)
    connector: str = "core"
    risk_resolver: RiskResolver | None = None

    def json_schema(self) -> dict[str, Any]:
        properties: dict[str, Any] = {}
        required: list[str] = []
        for param in self.params:
            schema: dict[str, Any] = {"type": param.type, "description": param.description}
            if param.enum is not None:
                schema["enum"] = param.enum
            if param.minimum is not None:
                schema["minimum"] = param.minimum
            if param.maximum is not None:
                schema["maximum"] = param.maximum
            if param.max_length is not None:
                schema["maxLength"] = param.max_length
            if param.default is not None:
                schema["default"] = param.default
            properties[param.name] = schema
            if param.required:
                required.append(param.name)
        result: dict[str, Any] = {
            "type": "object",
            "properties": properties,
            "additionalProperties": False,
        }
        if required:
            result["required"] = required
        return result


class ConnectorError(Exception):
    """Raised when a connector call fails in a controlled way."""


class Connector:
    name: str = "base"
    enabled: bool = False

    def tools(self) -> list[ToolSpec]:
        return []

    async def health(self) -> dict[str, Any]:
        return {"name": self.name, "enabled": self.enabled, "ok": self.enabled}
