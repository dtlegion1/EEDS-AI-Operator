"""Placeholder connectors for later plugins. They never register tools in v1."""

from __future__ import annotations

from typing import Any

from eeds_gateway.connectors.base import Connector, ConnectorError


class FutureConnector(Connector):
    """Disabled stub that documents a future plugin."""

    docs: str = ""

    def __init__(self, name: str, enabled: bool, docs: str) -> None:
        self.name = name
        self.enabled = enabled
        self.docs = docs

    def tools(self) -> list:
        if self.enabled:
            raise ConnectorError(
                f"Connector '{self.name}' is reserved for a later release and has no v1 tools. "
                f"{self.docs}"
            )
        return []

    async def health(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "ok": not self.enabled,
            "status": "stub",
            "docs": self.docs,
        }


def x32_stub(enabled: bool) -> FutureConnector:
    return FutureConnector(
        "x32",
        enabled,
        "Future Behringer X32 OSC connector: read mix status and apply safe scene/mute changes.",
    )


def homeassistant_stub(enabled: bool) -> FutureConnector:
    return FutureConnector(
        "homeassistant",
        enabled,
        "Future Home Assistant connector: read entity state and call allowlisted services.",
    )


def uptimekuma_stub(enabled: bool) -> FutureConnector:
    return FutureConnector(
        "uptimekuma",
        enabled,
        "Future Uptime Kuma connector: read monitor status and incident history.",
    )
