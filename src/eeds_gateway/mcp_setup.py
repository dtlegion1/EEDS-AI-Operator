"""Register allowlisted tools on the official MCP server."""

from __future__ import annotations

import inspect
import json
from typing import Any

from mcp.server import MCPServer

from eeds_gateway.runtime import GatewayRuntime

_PY_TYPES = {
    "string": str,
    "integer": int,
    "number": float,
    "boolean": bool,
}


def build_mcp_server(runtime: GatewayRuntime) -> MCPServer:
    mcp = MCPServer(
        "EEDS Operator Gateway",
        instructions=(
            "You are calling the EEDS church operator gateway. "
            "Only listed tools exist. Read and safe tools run immediately. "
            "Destructive tools return a pending approval ID and do not run until a human approves. "
            "Never ask for or repeat secrets. Prefer read tools before changing anything."
        ),
    )
    for spec in runtime.tools.values():
        mcp.add_tool(
            _make_handler(runtime, spec.name, spec.params),
            name=spec.name,
            description=f"[{spec.risk.value}] {spec.description}",
        )
    return mcp


def _make_handler(runtime: GatewayRuntime, tool_name: str, params: list[Any]):
    parameters: list[inspect.Parameter] = []
    annotations: dict[str, Any] = {"return": str}
    for param in params:
        py_type = _PY_TYPES.get(param.type, str)
        default = inspect.Parameter.empty if param.required else param.default
        parameters.append(
            inspect.Parameter(
                param.name,
                inspect.Parameter.KEYWORD_ONLY,
                default=default,
                annotation=py_type,
            )
        )
        annotations[param.name] = py_type

    async def handler(**kwargs: Any) -> str:
        actor = "mcp"
        result = await runtime.invoke(tool_name, kwargs, actor=actor, source="mcp")
        return json.dumps(runtime.redactor.redact(result), default=str)

    handler.__name__ = tool_name
    handler.__doc__ = runtime.tools[tool_name].description
    handler.__signature__ = inspect.Signature(parameters, return_annotation=str)  # type: ignore[attr-defined]
    handler.__annotations__ = annotations
    return handler
