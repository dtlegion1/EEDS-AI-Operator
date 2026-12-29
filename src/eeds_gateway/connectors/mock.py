"""In-process mock connector used by tests and local smoke checks."""

from __future__ import annotations

from typing import Any

from eeds_gateway.connectors.base import Connector, ToolParam, ToolSpec
from eeds_gateway.risk import RiskTier


class MockConnector(Connector):
    name = "mock"

    def __init__(self, enabled: bool = False) -> None:
        self.enabled = enabled
        self.echo_state = "ready"
        self.restart_count = 0
        self.stopped = False

    def tools(self) -> list[ToolSpec]:
        if not self.enabled:
            return []
        return [
            ToolSpec(
                name="mock_status",
                description=(
                    "Read-only mock status used to verify the gateway without touching "
                    "church systems. Returns the mock connector state."
                ),
                risk=RiskTier.READ,
                handler=self.status,
                connector=self.name,
            ),
            ToolSpec(
                name="mock_echo",
                description=(
                    "Safe mock action that echoes a short message. Use this to confirm "
                    "tool calling, validation, and audit logging."
                ),
                risk=RiskTier.SAFE,
                handler=self.echo,
                connector=self.name,
                params=[
                    ToolParam(
                        name="message",
                        type="string",
                        description="Short message to echo back.",
                        max_length=200,
                    )
                ],
            ),
            ToolSpec(
                name="mock_destroy",
                description=(
                    "Destructive mock action. Returns a pending approval ID and does "
                    "nothing until a human approves it."
                ),
                risk=RiskTier.DESTRUCTIVE,
                handler=self.destroy,
                connector=self.name,
                params=[
                    ToolParam(
                        name="target",
                        type="string",
                        description="Mock target name.",
                        max_length=64,
                    )
                ],
            ),
        ]

    async def health(self) -> dict[str, Any]:
        return {"name": self.name, "enabled": self.enabled, "ok": True, "state": self.echo_state}

    async def status(self, _args: dict[str, Any]) -> dict[str, Any]:
        return {
            "state": self.echo_state,
            "restart_count": self.restart_count,
            "stopped": self.stopped,
        }

    async def echo(self, args: dict[str, Any]) -> dict[str, Any]:
        self.restart_count += 1
        return {"echo": args["message"], "restart_count": self.restart_count}

    async def destroy(self, args: dict[str, Any]) -> dict[str, Any]:
        self.stopped = True
        self.echo_state = "stopped"
        return {"stopped": True, "target": args["target"]}
