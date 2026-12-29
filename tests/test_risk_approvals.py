from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from eeds_gateway.approvals import ApprovalStore
from eeds_gateway.audit import AuditLog
from eeds_gateway.config import load_config
from eeds_gateway.connectors import build_connectors
from eeds_gateway.redaction import Redactor
from eeds_gateway.runtime import GatewayRuntime
from eeds_gateway.slack import SlackNotifier
from tests.conftest import write_config


def make_runtime(config_path: Path, ttl: int = 60) -> GatewayRuntime:
    cfg = load_config(config_path)
    cfg.security.approval_ttl_seconds = ttl
    redactor = Redactor(["test-bearer-token-32chars-min"])
    audit = AuditLog(cfg.audit.path, redactor)
    approvals = ApprovalStore(ttl)
    slack = SlackNotifier(cfg.slack, redactor)
    connectors = build_connectors(cfg, redactor)
    return GatewayRuntime(cfg, connectors, redactor, audit, approvals, slack)


@pytest.mark.asyncio
async def test_read_and_safe_run_immediately(config_path: Path, gateway_env: Path):
    runtime = make_runtime(config_path)
    status = await runtime.invoke("mock_status", {}, actor="tester", source="test")
    assert status["ok"] is True
    assert status["result"]["state"] == "ready"

    echoed = await runtime.invoke(
        "mock_echo", {"message": "hello"}, actor="tester", source="test"
    )
    assert echoed["ok"] is True
    assert echoed["result"]["echo"] == "hello"
    assert runtime.approvals.list_pending() == []


@pytest.mark.asyncio
async def test_destructive_requires_approval(config_path: Path, gateway_env: Path):
    runtime = make_runtime(config_path)
    pending = await runtime.invoke(
        "mock_destroy", {"target": "lab"}, actor="tester", source="test"
    )
    assert pending["status"] == "pending_approval"
    approval_id = pending["approval_id"]
    status = await runtime.invoke("mock_status", {}, actor="tester", source="test")
    assert status["result"]["stopped"] is False

    denied = runtime.deny(approval_id, decided_by="human")
    assert denied["status"] == "denied"
    status = await runtime.invoke("mock_status", {}, actor="tester", source="test")
    assert status["result"]["stopped"] is False

    pending = await runtime.invoke(
        "mock_destroy", {"target": "lab"}, actor="tester", source="test"
    )
    executed = await runtime.approve(pending["approval_id"], decided_by="human")
    assert executed["status"] == "executed"
    status = await runtime.invoke("mock_status", {}, actor="tester", source="test")
    assert status["result"]["stopped"] is True


@pytest.mark.asyncio
async def test_approval_expires(config_path: Path, gateway_env: Path):
    runtime = make_runtime(config_path, ttl=30)
    pending = await runtime.invoke(
        "mock_destroy", {"target": "lab"}, actor="tester", source="test"
    )
    item = runtime.approvals.get(pending["approval_id"])
    item.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    result = await runtime.approve(pending["approval_id"], decided_by="human")
    assert result["ok"] is False
    assert result["error"] == "expired"
    status = await runtime.invoke("mock_status", {}, actor="tester", source="test")
    assert status["result"]["stopped"] is False


@pytest.mark.asyncio
async def test_unknown_tool_is_rejected(config_path: Path, gateway_env: Path):
    runtime = make_runtime(config_path)
    result = await runtime.invoke("not_a_real_tool", {}, actor="tester", source="test")
    assert result["ok"] is False
    assert result["error"] == "tool_not_allowlisted"


@pytest.mark.asyncio
async def test_audit_redacts_secrets(config_path: Path, gateway_env: Path):
    runtime = make_runtime(config_path)
    runtime.redactor.add_secret("leaked-secret-value")
    await runtime.invoke(
        "mock_echo",
        {"message": "leaked-secret-value"},
        actor="tester",
        source="test",
    )
    events = runtime.audit.recent(20)
    blob = str(events)
    assert "leaked-secret-value" not in blob


@pytest.mark.asyncio
async def test_disabled_connectors_register_only_core_tools(tmp_path: Path, gateway_env: Path):
    path = write_config(tmp_path, connectors={"mock": {"enabled": False}})
    # write_config merges connectors dict shallowly, so rebuild fully disabled
    path = write_config(tmp_path)
    cfg_text = path.read_text().replace("enabled: true", "enabled: false")
    path.write_text(cfg_text)
    runtime = make_runtime(path)
    names = {tool["name"] for tool in runtime.list_tools()}
    assert "gateway_status" in names
    assert "mock_status" not in names
    assert "proxmox_node_status" not in names
