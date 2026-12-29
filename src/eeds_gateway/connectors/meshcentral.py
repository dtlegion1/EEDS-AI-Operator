"""MeshCentral read-only device listing over the control websocket."""

from __future__ import annotations

import asyncio
import base64
import json
import ssl
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
import websockets

from eeds_gateway.config import MeshCentralConfig, env_secret
from eeds_gateway.connectors.base import Connector, ConnectorError, ToolSpec
from eeds_gateway.risk import RiskTier


def _http_base(ws_url: str) -> str:
    parsed = urlparse(ws_url)
    scheme = "https" if parsed.scheme in {"wss", "https"} else "http"
    path = parsed.path if parsed.path not in {"", "/"} else ""
    if path.endswith("/control.ashx"):
        path = path[: -len("/control.ashx")]
    return urlunparse((scheme, parsed.netloc, path, "", "", "")).rstrip("/")


def _ws_url(ws_url: str) -> str:
    parsed = urlparse(ws_url)
    scheme = "wss" if parsed.scheme in {"wss", "https"} else "ws"
    path = parsed.path if parsed.path not in {"", "/"} else "/control.ashx"
    if not path.endswith("/control.ashx"):
        path = path.rstrip("/") + "/control.ashx"
    return urlunparse((scheme, parsed.netloc, path, "", "", ""))


class MeshCentralConnector(Connector):
    name = "meshcentral"

    def __init__(self, config: MeshCentralConfig) -> None:
        self.config = config
        self.enabled = config.enabled
        self.username = env_secret(config.username_env)
        self.password = env_secret(config.password_env)

    def tools(self) -> list[ToolSpec]:
        if not self.enabled:
            return []
        return [
            ToolSpec(
                name="meshcentral_list_devices",
                description=(
                    "List MeshCentral devices with name, group, online/connected status, "
                    "and power state. Read-only in v1: no remote control or commands."
                ),
                risk=RiskTier.READ,
                handler=self.list_devices,
                connector=self.name,
            )
        ]

    async def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {"name": self.name, "enabled": False, "ok": True}
        try:
            devices = await self.list_devices({})
            return {
                "name": self.name,
                "enabled": True,
                "ok": True,
                "device_count": len(devices.get("devices") or []),
            }
        except Exception as exc:  # noqa: BLE001
            return {"name": self.name, "enabled": True, "ok": False, "error": type(exc).__name__}

    async def list_devices(self, _args: dict[str, Any]) -> dict[str, Any]:
        if not self.username or not self.password:
            raise ConnectorError("MeshCentral credentials are not configured")
        cookie = await self._login_cookie()
        nodes_msg, meshes_msg = await self._fetch(cookie)
        mesh_names = {}
        for mesh in (meshes_msg.get("meshes") or []):
            mesh_names[mesh.get("_id")] = mesh.get("name")
        devices = []
        nodes = nodes_msg.get("nodes") or {}
        if isinstance(nodes, dict):
            iterable = []
            for mesh_id, group in nodes.items():
                for node in group or []:
                    node = dict(node)
                    node.setdefault("meshid", mesh_id)
                    iterable.append(node)
        else:
            iterable = list(nodes)
        for node in iterable:
            conn = node.get("conn")
            devices.append(
                {
                    "id": node.get("_id"),
                    "name": node.get("name"),
                    "group": mesh_names.get(node.get("meshid")),
                    "online": bool(conn),
                    "powered": node.get("pwr") == 1,
                    "ip": node.get("ip") or node.get("host"),
                    "os": node.get("osdesc"),
                }
            )
        devices.sort(key=lambda d: str(d.get("name") or ""))
        online = sum(1 for d in devices if d["online"])
        return {"count": len(devices), "online": online, "devices": devices}

    async def _login_cookie(self) -> str | None:
        base = _http_base(self.config.url)
        verify = not self.config.tls_insecure
        try:
            async with httpx.AsyncClient(
                timeout=self.config.timeout_seconds, verify=verify, follow_redirects=True
            ) as client:
                response = await client.post(
                    base + "/login",
                    data={"username": self.username, "password": self.password},
                )
        except httpx.HTTPError:
            return None
        cookie = response.cookies.get("xid") or response.cookies.get("_xid")
        if cookie:
            return cookie
        # Some MeshCentral setups authenticate the websocket with x-meshauth only.
        return None

    async def _fetch(self, cookie: str | None) -> tuple[dict[str, Any], dict[str, Any]]:
        uri = _ws_url(self.config.url)
        user_b64 = base64.b64encode(self.username.encode("utf-8")).decode("ascii")
        pass_b64 = base64.b64encode(self.password.encode("utf-8")).decode("ascii")
        headers = {
            "x-meshauth": f"{user_b64},{pass_b64}",
        }
        if cookie:
            headers["Cookie"] = f"xid={cookie}"
        ssl_ctx = None
        if uri.startswith("wss://") and self.config.tls_insecure:
            ssl_ctx = ssl._create_unverified_context()
        try:
            async with websockets.connect(
                uri,
                additional_headers=headers,
                open_timeout=self.config.timeout_seconds,
                ssl=ssl_ctx,
            ) as ws:
                await ws.send(json.dumps({"action": "meshes", "responseid": "eeds-meshes"}))
                await ws.send(json.dumps({"action": "nodes", "responseid": "eeds-nodes"}))
                meshes: dict[str, Any] | None = None
                nodes: dict[str, Any] | None = None
                deadline = asyncio.get_event_loop().time() + self.config.timeout_seconds
                while meshes is None or nodes is None:
                    remaining = deadline - asyncio.get_event_loop().time()
                    if remaining <= 0:
                        raise ConnectorError("MeshCentral timed out")
                    raw = await asyncio.wait_for(ws.recv(), remaining)
                    msg = json.loads(raw)
                    action = msg.get("action")
                    if action == "meshes":
                        meshes = msg
                    elif action == "nodes":
                        nodes = msg
                    elif action == "close":
                        raise ConnectorError("MeshCentral closed the session")
                return nodes, meshes
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"MeshCentral request failed: {type(exc).__name__}") from exc
