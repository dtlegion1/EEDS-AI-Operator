"""Generic HTTP health checker for a configured URL list."""

from __future__ import annotations

import time
from typing import Any

import httpx

from eeds_gateway.config import HttpHealthConfig
from eeds_gateway.connectors.base import Connector, ConnectorError, ToolParam, ToolSpec
from eeds_gateway.risk import RiskTier


class HttpHealthConnector(Connector):
    name = "http_health"

    def __init__(self, config: HttpHealthConfig) -> None:
        self.config = config
        self.enabled = config.enabled

    def tools(self) -> list[ToolSpec]:
        if not self.enabled:
            return []
        names = [t.name for t in self.config.targets]
        return [
            ToolSpec(
                name="http_health_list_targets",
                description=(
                    "List the configured HTTP health-check targets (name and URL). "
                    "Does not contact the targets."
                ),
                risk=RiskTier.READ,
                handler=self.list_targets,
                connector=self.name,
            ),
            ToolSpec(
                name="http_health_check",
                description=(
                    "Check one configured HTTP target or every target. Returns status "
                    "code, latency, and whether the check passed. Read-only."
                ),
                risk=RiskTier.READ,
                handler=self.check,
                connector=self.name,
                params=[
                    ToolParam(
                        name="name",
                        type="string",
                        description=(
                            "Target name from http_health_list_targets. "
                            "Omit to check every configured target."
                        ),
                        required=False,
                        default="",
                        enum=names or None,
                        max_length=64,
                    )
                ],
            ),
        ]

    async def health(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "ok": True,
            "targets": len(self.config.targets),
        }

    async def list_targets(self, _args: dict[str, Any]) -> dict[str, Any]:
        return {
            "targets": [
                {"name": t.name, "url": t.url, "expected_status": t.expected_status}
                for t in self.config.targets
            ]
        }

    async def check(self, args: dict[str, Any]) -> dict[str, Any]:
        name = args.get("name")
        targets = self.config.targets
        if name:
            targets = [t for t in targets if t.name == name]
            if not targets:
                raise ConnectorError(f"Unknown health target: {name}")
        results = [await self._check_one(t.name, t.url, t.expected_status) for t in targets]
        return {"results": results, "ok": all(r["ok"] for r in results)}

    async def _check_one(
        self, name: str, url: str, expected_status: int | None
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                timeout=self.config.timeout_seconds, follow_redirects=True
            ) as client:
                response = await client.get(url)
            latency_ms = round((time.perf_counter() - started) * 1000, 1)
            if expected_status is None:
                ok = 200 <= response.status_code < 400
            else:
                ok = response.status_code == expected_status
            return {
                "name": name,
                "url": url,
                "ok": ok,
                "status_code": response.status_code,
                "latency_ms": latency_ms,
            }
        except Exception as exc:  # noqa: BLE001 - health checks must not crash the gateway
            latency_ms = round((time.perf_counter() - started) * 1000, 1)
            return {
                "name": name,
                "url": url,
                "ok": False,
                "error": type(exc).__name__,
                "latency_ms": latency_ms,
            }
