"""AdGuard Home REST connector."""

from __future__ import annotations

from collections import Counter
from typing import Any

import httpx

from eeds_gateway.config import AdGuardConfig, env_secret
from eeds_gateway.connectors.base import Connector, ConnectorError, ToolParam, ToolSpec
from eeds_gateway.risk import RiskTier


class AdGuardConnector(Connector):
    name = "adguard"

    def __init__(self, config: AdGuardConfig) -> None:
        self.config = config
        self.enabled = config.enabled
        self.username = env_secret(config.username_env)
        self.password = env_secret(config.password_env)

    def tools(self) -> list[ToolSpec]:
        if not self.enabled:
            return []
        return [
            ToolSpec(
                name="adguard_status",
                description=(
                    "Read AdGuard Home status: version, protection enabled, DNS addresses, "
                    "and running state. Does not change configuration."
                ),
                risk=RiskTier.READ,
                handler=self.status,
                connector=self.name,
            ),
            ToolSpec(
                name="adguard_stats",
                description=(
                    "Read AdGuard Home DNS statistics: query counts, blocked counts, and "
                    "top queried or blocked domains."
                ),
                risk=RiskTier.READ,
                handler=self.stats,
                connector=self.name,
            ),
            ToolSpec(
                name="adguard_querylog_summary",
                description=(
                    "Summarize the recent AdGuard Home query log: totals, blocked vs allowed, "
                    "and the most frequent domains. Client IPs are omitted from the summary."
                ),
                risk=RiskTier.READ,
                handler=self.querylog_summary,
                connector=self.name,
                params=[
                    ToolParam(
                        name="limit",
                        type="integer",
                        description="How many recent query-log rows to summarize.",
                        required=False,
                        default=50,
                        minimum=1,
                        maximum=200,
                    )
                ],
            ),
            ToolSpec(
                name="adguard_set_protection",
                description=(
                    "Enable or disable AdGuard Home DNS protection. This is reversible. "
                    "Disabling protection allows previously blocked domains until it is turned back on."
                ),
                risk=RiskTier.SAFE,
                handler=self.set_protection,
                connector=self.name,
                params=[
                    ToolParam(
                        name="enabled",
                        type="boolean",
                        description="True to enable protection, false to disable it.",
                    )
                ],
            ),
        ]

    async def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {"name": self.name, "enabled": False, "ok": True}
        try:
            data = await self._get("/control/status")
            return {
                "name": self.name,
                "enabled": True,
                "ok": True,
                "protection_enabled": data.get("protection_enabled"),
            }
        except Exception as exc:  # noqa: BLE001
            return {"name": self.name, "enabled": True, "ok": False, "error": type(exc).__name__}

    async def status(self, _args: dict[str, Any]) -> dict[str, Any]:
        data = await self._get("/control/status")
        return {
            "version": data.get("version"),
            "running": data.get("running"),
            "protection_enabled": data.get("protection_enabled"),
            "dns_addresses": data.get("dns_addresses"),
            "dns_port": data.get("dns_port"),
        }

    async def stats(self, _args: dict[str, Any]) -> dict[str, Any]:
        data = await self._get("/control/stats")
        return {
            "num_dns_queries": data.get("num_dns_queries"),
            "num_blocked_filtering": data.get("num_blocked_filtering"),
            "num_replaced_safebrowsing": data.get("num_replaced_safebrowsing"),
            "num_replaced_parental": data.get("num_replaced_parental"),
            "avg_processing_time": data.get("avg_processing_time"),
            "top_queried_domains": data.get("top_queried_domains"),
            "top_blocked_domains": data.get("top_blocked_domains"),
        }

    async def querylog_summary(self, args: dict[str, Any]) -> dict[str, Any]:
        limit = int(args.get("limit") or self.config.querylog_limit)
        data = await self._get("/control/querylog", params={"limit": limit})
        rows = data.get("data") or []
        reasons: Counter[str] = Counter()
        domains: Counter[str] = Counter()
        blocked = 0
        for row in rows:
            reason = str(row.get("reason") or "unknown")
            reasons[reason] += 1
            question = row.get("question") or {}
            host = str(question.get("host") or "")
            if host:
                domains[host] += 1
            if reason.lower().startswith("filtered") or reason.lower().startswith("blocked"):
                blocked += 1
        return {
            "sampled": len(rows),
            "blocked": blocked,
            "allowed": max(0, len(rows) - blocked),
            "reasons": dict(reasons.most_common(10)),
            "top_domains": [{"domain": d, "count": c} for d, c in domains.most_common(10)],
        }

    async def set_protection(self, args: dict[str, Any]) -> dict[str, Any]:
        enabled = bool(args["enabled"])
        await self._post("/control/protection", {"enabled": enabled})
        status = await self.status({})
        return {"requested_enabled": enabled, "status": status}

    def _auth(self) -> tuple[str, str] | None:
        if self.username:
            return (self.username, self.password)
        return None

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        url = self.config.url.rstrip("/") + path
        try:
            async with httpx.AsyncClient(
                timeout=self.config.timeout_seconds, auth=self._auth()
            ) as client:
                response = await client.get(url, params=params)
        except httpx.HTTPError as exc:
            raise ConnectorError(f"AdGuard request failed: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            raise ConnectorError(f"AdGuard HTTP {response.status_code}")
        if not response.content:
            return {}
        return response.json()

    async def _post(self, path: str, payload: dict[str, Any]) -> None:
        url = self.config.url.rstrip("/") + path
        try:
            async with httpx.AsyncClient(
                timeout=self.config.timeout_seconds, auth=self._auth()
            ) as client:
                response = await client.post(url, json=payload)
        except httpx.HTTPError as exc:
            raise ConnectorError(f"AdGuard request failed: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            raise ConnectorError(f"AdGuard HTTP {response.status_code}")
