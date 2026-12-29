"""Allowlisted tool execution, risk tiers, and approvals."""

from __future__ import annotations

import asyncio
import inspect
from typing import Any

from eeds_gateway.approvals import ApprovalError, ApprovalStore
from eeds_gateway.audit import AuditLog
from eeds_gateway.config import GatewayConfig
from eeds_gateway.connectors.base import Connector, ConnectorError, ToolSpec
from eeds_gateway.redaction import Redactor
from eeds_gateway.risk import IMMEDIATE_TIERS, RiskTier
from eeds_gateway.slack import SlackNotifier
from eeds_gateway.validation import ValidationError, validate_arguments


class GatewayRuntime:
    def __init__(
        self,
        cfg: GatewayConfig,
        connectors: list[Connector],
        redactor: Redactor,
        audit: AuditLog,
        approvals: ApprovalStore,
        slack: SlackNotifier,
    ) -> None:
        self.cfg = cfg
        self.connectors = connectors
        self.redactor = redactor
        self.audit = audit
        self.approvals = approvals
        self.slack = slack
        self.tools: dict[str, ToolSpec] = {}
        self._register_core_tools()
        for connector in connectors:
            for spec in connector.tools():
                if spec.name in self.tools:
                    raise RuntimeError(f"Duplicate tool name: {spec.name}")
                self.tools[spec.name] = spec

    def list_tools(self) -> list[dict[str, Any]]:
        items = []
        for spec in self.tools.values():
            items.append(
                {
                    "name": spec.name,
                    "description": spec.description,
                    "risk": spec.risk.value,
                    "connector": spec.connector,
                    "input_schema": spec.json_schema(),
                }
            )
        items.sort(key=lambda item: item["name"])
        return items

    def get_tool(self, name: str) -> ToolSpec:
        spec = self.tools.get(name)
        if spec is None:
            raise KeyError(name)
        return spec

    async def invoke(
        self,
        name: str,
        arguments: dict[str, Any] | None,
        *,
        actor: str,
        source: str,
    ) -> dict[str, Any]:
        try:
            spec = self.get_tool(name)
        except KeyError:
            self.audit.append(
                {
                    "actor": actor,
                    "source": source,
                    "tool": name,
                    "risk": None,
                    "arguments": arguments or {},
                    "result": "denied",
                    "detail": "tool_not_allowlisted",
                }
            )
            return {"ok": False, "error": "tool_not_allowlisted", "tool": name}

        try:
            cleaned = validate_arguments(spec, arguments)
        except ValidationError as exc:
            self.audit.append(
                {
                    "actor": actor,
                    "source": source,
                    "tool": name,
                    "risk": spec.risk.value,
                    "arguments": arguments or {},
                    "result": "invalid",
                    "detail": str(exc),
                }
            )
            return {"ok": False, "error": "invalid_arguments", "detail": str(exc)}

        risk = await self._resolve_risk(spec, cleaned)
        if risk in IMMEDIATE_TIERS:
            return await self._execute(spec, cleaned, actor=actor, source=source, risk=risk)

        pending = self.approvals.create(
            tool=spec.name,
            arguments=cleaned,
            actor=actor,
            risk=risk,
            execute=lambda: spec.handler(cleaned),
        )
        public = pending.public_dict()
        self.audit.append(
            {
                "actor": actor,
                "source": source,
                "tool": spec.name,
                "risk": risk.value,
                "arguments": cleaned,
                "result": "pending_approval",
                "approval_id": pending.approval_id,
            }
        )
        await self.slack.notify_pending(self.redactor.redact(public))
        return {
            "ok": True,
            "status": "pending_approval",
            "approval_id": pending.approval_id,
            "expires_at": pending.expires_at.isoformat(),
            "tool": spec.name,
            "risk": risk.value,
            "message": (
                "This destructive action is waiting for human approval. "
                "It will not run until approve is called with this ID."
            ),
        }

    async def approve(self, approval_id: str, *, decided_by: str) -> dict[str, Any]:
        try:
            item = self.approvals.take_for_execution(approval_id, decided_by)
        except ApprovalError as exc:
            self.audit.append(
                {
                    "actor": decided_by,
                    "source": "approval",
                    "tool": None,
                    "result": "approval_error",
                    "approval_id": approval_id,
                    "detail": exc.code,
                }
            )
            return {"ok": False, "error": exc.code, "detail": str(exc)}

        spec = self.tools.get(item.tool)
        try:
            if item.execute is None or spec is None:
                raise ConnectorError("Approval is no longer executable")
            result = await asyncio.wait_for(
                item.execute(), timeout=self.cfg.security.request_timeout_seconds
            )
            safe = self.redactor.redact(result)
            self.approvals.mark_executed(approval_id, safe, failed=False)
            self.audit.append(
                {
                    "actor": decided_by,
                    "source": "approval",
                    "tool": item.tool,
                    "risk": item.risk.value,
                    "arguments": item.arguments,
                    "result": "executed",
                    "approval_id": approval_id,
                    "requested_by": item.actor,
                    "response": safe,
                }
            )
            return {"ok": True, "status": "executed", "approval_id": approval_id, "result": safe}
        except Exception as exc:  # noqa: BLE001
            detail = str(exc) if isinstance(exc, ConnectorError) else type(exc).__name__
            self.approvals.mark_executed(approval_id, {"error": detail}, failed=True)
            self.audit.append(
                {
                    "actor": decided_by,
                    "source": "approval",
                    "tool": item.tool,
                    "risk": item.risk.value,
                    "arguments": item.arguments,
                    "result": "failed",
                    "approval_id": approval_id,
                    "detail": detail,
                }
            )
            return {"ok": False, "status": "failed", "approval_id": approval_id, "error": detail}

    def deny(self, approval_id: str, *, decided_by: str) -> dict[str, Any]:
        try:
            item = self.approvals.deny(approval_id, decided_by)
        except ApprovalError as exc:
            self.audit.append(
                {
                    "actor": decided_by,
                    "source": "approval",
                    "result": "approval_error",
                    "approval_id": approval_id,
                    "detail": exc.code,
                }
            )
            return {"ok": False, "error": exc.code, "detail": str(exc)}
        self.audit.append(
            {
                "actor": decided_by,
                "source": "approval",
                "tool": item.tool,
                "risk": item.risk.value,
                "arguments": item.arguments,
                "result": "denied",
                "approval_id": approval_id,
                "requested_by": item.actor,
            }
        )
        return {"ok": True, "status": "denied", "approval_id": approval_id}

    def approval_status(self, approval_id: str) -> dict[str, Any]:
        try:
            item = self.approvals.get(approval_id)
        except ApprovalError as exc:
            return {"ok": False, "error": exc.code, "detail": str(exc)}
        return {"ok": True, **self.redactor.redact(item.public_dict())}

    async def connector_health(self) -> list[dict[str, Any]]:
        results = []
        for connector in self.connectors:
            try:
                results.append(await connector.health())
            except Exception as exc:  # noqa: BLE001
                results.append(
                    {
                        "name": connector.name,
                        "enabled": connector.enabled,
                        "ok": False,
                        "error": type(exc).__name__,
                    }
                )
        return results

    async def _execute(
        self,
        spec: ToolSpec,
        arguments: dict[str, Any],
        *,
        actor: str,
        source: str,
        risk: RiskTier,
    ) -> dict[str, Any]:
        try:
            result = await asyncio.wait_for(
                spec.handler(arguments),
                timeout=self.cfg.security.request_timeout_seconds,
            )
            safe = self.redactor.redact(result)
            self.audit.append(
                {
                    "actor": actor,
                    "source": source,
                    "tool": spec.name,
                    "risk": risk.value,
                    "arguments": arguments,
                    "result": "ok",
                    "response": safe,
                }
            )
            return {"ok": True, "status": "ok", "tool": spec.name, "risk": risk.value, "result": safe}
        except Exception as exc:  # noqa: BLE001
            detail = str(exc) if isinstance(exc, (ConnectorError, ValidationError)) else type(exc).__name__
            self.audit.append(
                {
                    "actor": actor,
                    "source": source,
                    "tool": spec.name,
                    "risk": risk.value,
                    "arguments": arguments,
                    "result": "error",
                    "detail": detail,
                }
            )
            return {"ok": False, "error": "connector_error", "detail": detail, "tool": spec.name}

    async def _resolve_risk(self, spec: ToolSpec, arguments: dict[str, Any]) -> RiskTier:
        if spec.risk_resolver is None:
            return spec.risk
        resolved = spec.risk_resolver(arguments)
        if inspect.isawaitable(resolved):
            resolved = await resolved
        return resolved

    def _register_core_tools(self) -> None:
        async def gateway_status(_args: dict[str, Any]) -> dict[str, Any]:
            enabled = [c.name for c in self.connectors if c.enabled]
            return {
                "name": "EEDS Operator Gateway",
                "version": "1.0.0",
                "enabled_connectors": enabled,
                "tool_count": len(self.tools),
                "pending_approvals": len(self.approvals.list_pending()),
            }

        async def gateway_list_connectors(_args: dict[str, Any]) -> dict[str, Any]:
            return {"connectors": await self.connector_health()}

        async def gateway_approval_status(args: dict[str, Any]) -> dict[str, Any]:
            return self.approval_status(args["approval_id"])

        from eeds_gateway.connectors.base import ToolParam

        self.tools["gateway_status"] = ToolSpec(
            name="gateway_status",
            description=(
                "Read gateway status: version, enabled connectors, tool count, and "
                "pending approval count. Always available. Read-only."
            ),
            risk=RiskTier.READ,
            handler=gateway_status,
            connector="core",
        )
        self.tools["gateway_list_connectors"] = ToolSpec(
            name="gateway_list_connectors",
            description=(
                "List every connector, whether it is enabled, and a short health result. "
                "Read-only. Does not change church systems."
            ),
            risk=RiskTier.READ,
            handler=gateway_list_connectors,
            connector="core",
        )
        self.tools["gateway_approval_status"] = ToolSpec(
            name="gateway_approval_status",
            description=(
                "Look up a pending, approved, denied, expired, or executed approval by ID. "
                "Read-only. The AI cannot approve or deny actions with this tool."
            ),
            risk=RiskTier.READ,
            handler=gateway_approval_status,
            connector="core",
            params=[
                ToolParam(
                    name="approval_id",
                    type="string",
                    description="Approval ID returned by a destructive tool call.",
                    max_length=64,
                )
            ],
        )
