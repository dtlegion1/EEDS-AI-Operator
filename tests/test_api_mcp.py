from __future__ import annotations

import socket
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from eeds_gateway.app import create_app
from tests.conftest import APPROVAL, TOKEN, write_config


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def live_server(config_path: Path, gateway_env: Path):
    app = create_app(config_path=str(config_path))
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            response = httpx.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
            if response.status_code == 200:
                break
        except Exception:
            time.sleep(0.05)
    else:
        raise RuntimeError("server did not start")
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5)


def test_health_is_public(live_server: str):
    response = httpx.get(f"{live_server}/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_rest_requires_bearer(live_server: str):
    response = httpx.get(f"{live_server}/api/v1/tools")
    assert response.status_code == 401


def test_rest_lists_and_calls_mock_tool(live_server: str):
    headers = {"Authorization": f"Bearer {TOKEN}"}
    listed = httpx.get(f"{live_server}/api/v1/tools", headers=headers)
    assert listed.status_code == 200
    names = {tool["name"] for tool in listed.json()["tools"]}
    assert "mock_status" in names
    assert "gateway_status" in names

    called = httpx.post(
        f"{live_server}/api/v1/tools/mock_status",
        headers=headers,
        json={},
    )
    assert called.status_code == 200
    body = called.json()
    assert body["ok"] is True
    assert body["result"]["state"] == "ready"


def test_destructive_rest_flow_and_approval_token(live_server: str):
    headers = {"Authorization": f"Bearer {TOKEN}"}
    pending = httpx.post(
        f"{live_server}/api/v1/tools/mock_destroy",
        headers=headers,
        json={"target": "lab"},
    )
    assert pending.status_code == 200
    approval_id = pending.json()["approval_id"]

    rejected = httpx.post(
        f"{live_server}/api/v1/approvals/{approval_id}/approve",
        headers=headers,
        json={},
    )
    assert rejected.status_code == 401

    approved = httpx.post(
        f"{live_server}/api/v1/approvals/{approval_id}/approve",
        headers={"Authorization": f"Bearer {APPROVAL}"},
        json={},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "executed"


def test_audit_page_and_redacted_log(live_server: str):
    page = httpx.get(f"{live_server}/audit")
    assert page.status_code == 200
    assert "recent actions" in page.text

    headers = {"Authorization": f"Bearer {TOKEN}"}
    httpx.post(
        f"{live_server}/api/v1/tools/mock_echo",
        headers=headers,
        json={"message": TOKEN},
    )
    audit = httpx.get(f"{live_server}/api/v1/audit", headers=headers)
    assert audit.status_code == 200
    assert TOKEN not in audit.text


@pytest.mark.asyncio
async def test_mcp_lists_and_calls_mock_tool(live_server: str):
    try:
        import httpx2
    except ImportError:
        httpx2 = httpx  # type: ignore

    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {TOKEN}"},
        timeout=httpx2.Timeout(30.0, read=60.0) if hasattr(httpx2, "Timeout") else 30.0,
    ) as http_client:
        transport = streamable_http_client(f"{live_server}/mcp", http_client=http_client)
        async with Client(transport) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert "gateway_status" in names
            assert "mock_status" in names
            result = await client.call_tool("mock_status", {})
            text = ""
            if result.content:
                text = getattr(result.content[0], "text", "") or str(result.content[0])
            assert "ready" in text or "mock" in text.lower() or result.isError is False


def test_all_connectors_disabled_still_serves_core(tmp_path: Path, gateway_env: Path):
    path = write_config(tmp_path)
    path.write_text(path.read_text().replace("enabled: true", "enabled: false"))
    app = create_app(config_path=str(path))
    from fastapi.testclient import TestClient

    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        tools = client.get("/api/v1/tools", headers={"Authorization": f"Bearer {TOKEN}"})
        names = {tool["name"] for tool in tools.json()["tools"]}
        assert names == {
            "gateway_status",
            "gateway_list_connectors",
            "gateway_approval_status",
        }
        called = client.post(
            "/api/v1/tools/gateway_status",
            headers={"Authorization": f"Bearer {TOKEN}"},
            json={},
        )
        assert called.json()["ok"] is True
