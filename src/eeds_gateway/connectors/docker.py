"""Docker connector that talks only to a docker-socket-proxy."""

from __future__ import annotations

import re
from typing import Any

import httpx

from eeds_gateway.config import DockerConfig
from eeds_gateway.connectors.base import Connector, ConnectorError, ToolParam, ToolSpec
from eeds_gateway.redaction import Redactor
from eeds_gateway.risk import RiskTier

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def demux_docker_logs(payload: bytes) -> str:
    if not payload:
        return ""
    # Multiplexed streams start with a header whose first byte is 0, 1, or 2.
    if payload[0] not in (0, 1, 2) or len(payload) < 8:
        return payload.decode("utf-8", errors="replace")
    chunks: list[str] = []
    offset = 0
    while offset + 8 <= len(payload):
        size = int.from_bytes(payload[offset + 4 : offset + 8], "big")
        offset += 8
        frame = payload[offset : offset + size]
        chunks.append(frame.decode("utf-8", errors="replace"))
        offset += size
        if size == 0:
            break
    return "".join(chunks)


class DockerConnector(Connector):
    name = "docker"

    def __init__(self, config: DockerConfig, redactor: Redactor | None = None) -> None:
        self.config = config
        self.enabled = config.enabled
        self.redactor = redactor or Redactor()
        self.allowlist = {name.lstrip("/") for name in config.restart_allowlist}

    def tools(self) -> list[ToolSpec]:
        if not self.enabled:
            return []
        return [
            ToolSpec(
                name="docker_list_containers",
                description=(
                    "List Docker containers visible through the socket proxy, including "
                    "name, image, state, status, and health when available. Read-only."
                ),
                risk=RiskTier.READ,
                handler=self.list_containers,
                connector=self.name,
                params=[
                    ToolParam(
                        name="all",
                        type="boolean",
                        description="Include stopped containers. Default true.",
                        required=False,
                        default=True,
                    )
                ],
            ),
            ToolSpec(
                name="docker_container_logs",
                description=(
                    "Tail logs for one named container. Secrets in log lines are redacted. "
                    "Read-only. Tail length is capped by config."
                ),
                risk=RiskTier.READ,
                handler=self.container_logs,
                connector=self.name,
                params=[
                    ToolParam(
                        name="name",
                        type="string",
                        description="Container name.",
                        max_length=128,
                    ),
                    ToolParam(
                        name="tail",
                        type="integer",
                        description="Number of log lines to return.",
                        required=False,
                        default=self.config.log_tail_default,
                        minimum=1,
                        maximum=self.config.log_tail_max,
                    ),
                ],
            ),
            ToolSpec(
                name="docker_restart_container",
                description=(
                    "Restart one container whose name is on the configured allowlist. "
                    "Safe operational action. Names not on the allowlist are rejected."
                ),
                risk=RiskTier.SAFE,
                handler=self.restart_container,
                connector=self.name,
                params=[
                    ToolParam(
                        name="name",
                        type="string",
                        description="Allowlisted container name to restart.",
                        max_length=128,
                    )
                ],
            ),
        ]

    async def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {"name": self.name, "enabled": False, "ok": True}
        try:
            await self._get("/_ping")
            return {"name": self.name, "enabled": True, "ok": True}
        except Exception as exc:  # noqa: BLE001
            return {"name": self.name, "enabled": True, "ok": False, "error": type(exc).__name__}

    async def list_containers(self, args: dict[str, Any]) -> dict[str, Any]:
        show_all = args.get("all", True)
        containers = await self._get("/containers/json", params={"all": str(bool(show_all)).lower()})
        result = []
        for item in containers or []:
            names = [n.lstrip("/") for n in item.get("Names") or []]
            health = None
            state = item.get("State")
            inspect = None
            cid = item.get("Id")
            if cid:
                try:
                    inspect = await self._get(f"/containers/{cid}/json")
                    health = ((inspect.get("State") or {}).get("Health") or {}).get("Status")
                    state = (inspect.get("State") or {}).get("Status") or state
                except ConnectorError:
                    inspect = None
            result.append(
                {
                    "id": (cid or "")[:12],
                    "names": names,
                    "image": item.get("Image"),
                    "state": state,
                    "status": item.get("Status"),
                    "health": health,
                    "restart_allowed": any(n in self.allowlist for n in names),
                }
            )
        return {"containers": result}

    async def container_logs(self, args: dict[str, Any]) -> dict[str, Any]:
        name = self._validate_name(args["name"])
        tail = int(args.get("tail") or self.config.log_tail_default)
        tail = min(tail, self.config.log_tail_max)
        raw = await self._get_bytes(
            f"/containers/{name}/logs",
            params={"stdout": "1", "stderr": "1", "tail": str(tail), "timestamps": "1"},
        )
        text = self.redactor.redact_text(demux_docker_logs(raw))
        return {"name": name, "tail": tail, "logs": text}

    async def restart_container(self, args: dict[str, Any]) -> dict[str, Any]:
        name = self._validate_name(args["name"])
        if name not in self.allowlist:
            raise ConnectorError(f"Container '{name}' is not on the restart allowlist")
        await self._post(f"/containers/{name}/restart")
        return {"name": name, "restarted": True}

    def _validate_name(self, name: str) -> str:
        cleaned = name.lstrip("/")
        if not _NAME_RE.match(cleaned):
            raise ConnectorError("Invalid container name")
        return cleaned

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        response = await self._request("GET", path, params=params)
        if path == "/_ping":
            return response.text
        if not response.content:
            return None
        return response.json()

    async def _get_bytes(self, path: str, params: dict[str, Any] | None = None) -> bytes:
        response = await self._request("GET", path, params=params)
        return response.content

    async def _post(self, path: str) -> None:
        await self._request("POST", path)

    async def _request(
        self, method: str, path: str, params: dict[str, Any] | None = None
    ) -> httpx.Response:
        url = self.config.url.rstrip("/") + path
        try:
            async with httpx.AsyncClient(timeout=self.config.timeout_seconds) as client:
                response = await client.request(method, url, params=params)
        except httpx.HTTPError as exc:
            raise ConnectorError(f"Docker proxy request failed: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            raise ConnectorError(f"Docker proxy HTTP {response.status_code}")
        return response
