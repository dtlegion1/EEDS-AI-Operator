"""Proxmox VE API connector with optional TLS pinning."""

from __future__ import annotations

import hashlib
import ssl
from typing import Any
from urllib.parse import urlparse

import httpx

from eeds_gateway.config import ProxmoxConfig, env_secret
from eeds_gateway.connectors.base import Connector, ConnectorError, ToolParam, ToolSpec
from eeds_gateway.risk import RiskTier


def _normalize_fingerprint(value: str) -> str:
    return value.replace(":", "").replace(" ", "").lower()


def fetch_peer_fingerprint(host: str, port: int, timeout: float) -> tuple[str, bytes]:
    context = ssl._create_unverified_context()
    with ssl.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True) or b""
    digest = hashlib.sha256(der).hexdigest()
    return digest, der


class ProxmoxConnector(Connector):
    name = "proxmox"

    def __init__(self, config: ProxmoxConfig) -> None:
        self.config = config
        self.enabled = config.enabled
        self.token_id = env_secret(config.token_id_env)
        self.token_secret = env_secret(config.token_secret_env)
        self._verify: Any = True
        self._pinned_pem: str | None = None

    def tools(self) -> list[ToolSpec]:
        if not self.enabled:
            return []
        vmid = ToolParam(
            name="vmid",
            type="integer",
            description="Proxmox VM or container ID.",
            minimum=1,
            maximum=999999999,
        )
        kind = ToolParam(
            name="kind",
            type="string",
            description="Guest type: qemu for a VM, lxc for a container. Auto-detected if omitted.",
            required=False,
            enum=["qemu", "lxc"],
        )
        return [
            ToolSpec(
                name="proxmox_node_status",
                description=(
                    "Read Proxmox node status and resource usage for the configured node: "
                    "CPU, memory, uptime, load, and kernel. Read-only."
                ),
                risk=RiskTier.READ,
                handler=self.node_status,
                connector=self.name,
            ),
            ToolSpec(
                name="proxmox_list_guests",
                description=(
                    "List VMs and LXC containers on the configured node with status, "
                    "CPU, memory, and uptime. Read-only."
                ),
                risk=RiskTier.READ,
                handler=self.list_guests,
                connector=self.name,
            ),
            ToolSpec(
                name="proxmox_start_guest",
                description=(
                    "Start a stopped VM or container. Safe operational action. "
                    "Does not change guest configuration."
                ),
                risk=RiskTier.SAFE,
                handler=self.start_guest,
                connector=self.name,
                params=[vmid, kind],
            ),
            ToolSpec(
                name="proxmox_shutdown_guest",
                description=(
                    "Shut down a VM or container. Destructive: the guest goes offline. "
                    "Requires human approval before it runs."
                ),
                risk=RiskTier.DESTRUCTIVE,
                handler=self.shutdown_guest,
                connector=self.name,
                params=[vmid, kind],
            ),
            ToolSpec(
                name="proxmox_reboot_guest",
                description=(
                    "Reboot a VM or container. Destructive: the guest is interrupted. "
                    "Requires human approval before it runs."
                ),
                risk=RiskTier.DESTRUCTIVE,
                handler=self.reboot_guest,
                connector=self.name,
                params=[vmid, kind],
            ),
            ToolSpec(
                name="proxmox_list_snapshots",
                description="List snapshots for a VM or container. Read-only.",
                risk=RiskTier.READ,
                handler=self.list_snapshots,
                connector=self.name,
                params=[vmid, kind],
            ),
            ToolSpec(
                name="proxmox_create_snapshot",
                description=(
                    "Create a snapshot of a VM or container. Safe and reversible. "
                    "Does not roll back or delete snapshots."
                ),
                risk=RiskTier.SAFE,
                handler=self.create_snapshot,
                connector=self.name,
                params=[
                    vmid,
                    kind,
                    ToolParam(
                        name="snapname",
                        type="string",
                        description="Snapshot name: letters, numbers, underscore, hyphen.",
                        max_length=40,
                    ),
                    ToolParam(
                        name="description",
                        type="string",
                        description="Optional snapshot description.",
                        required=False,
                        max_length=200,
                    ),
                ],
            ),
            ToolSpec(
                name="proxmox_storage_usage",
                description="Read storage usage on the configured node. Read-only.",
                risk=RiskTier.READ,
                handler=self.storage_usage,
                connector=self.name,
            ),
            ToolSpec(
                name="proxmox_list_backup_jobs",
                description="List configured Proxmox backup jobs. Read-only.",
                risk=RiskTier.READ,
                handler=self.list_backup_jobs,
                connector=self.name,
            ),
        ]

    async def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {"name": self.name, "enabled": False, "ok": True}
        try:
            await self.node_status({})
            return {"name": self.name, "enabled": True, "ok": True, "node": self.config.node}
        except Exception as exc:  # noqa: BLE001
            return {"name": self.name, "enabled": True, "ok": False, "error": type(exc).__name__}

    async def node_status(self, _args: dict[str, Any]) -> dict[str, Any]:
        data = await self._get(f"/nodes/{self.config.node}/status")
        memory = data.get("memory") or {}
        rootfs = data.get("rootfs") or {}
        return {
            "node": self.config.node,
            "uptime": data.get("uptime"),
            "cpu": data.get("cpu"),
            "loadavg": data.get("loadavg"),
            "memory": {
                "total": memory.get("total"),
                "used": memory.get("used"),
                "free": memory.get("free"),
            },
            "rootfs": {
                "total": rootfs.get("total"),
                "used": rootfs.get("used"),
                "free": rootfs.get("free"),
            },
            "pveversion": data.get("pveversion"),
            "kversion": data.get("kversion"),
        }

    async def list_guests(self, _args: dict[str, Any]) -> dict[str, Any]:
        qemu = await self._get(f"/nodes/{self.config.node}/qemu")
        lxc = await self._get(f"/nodes/{self.config.node}/lxc")
        guests = [self._guest_summary(item, "qemu") for item in qemu or []]
        guests.extend(self._guest_summary(item, "lxc") for item in lxc or [])
        guests.sort(key=lambda g: int(g.get("vmid") or 0))
        return {"node": self.config.node, "guests": guests}

    async def start_guest(self, args: dict[str, Any]) -> dict[str, Any]:
        kind = await self._resolve_kind(args)
        upid = await self._post(
            f"/nodes/{self.config.node}/{kind}/{args['vmid']}/status/start"
        )
        return {"vmid": args["vmid"], "kind": kind, "action": "start", "upid": upid}

    async def shutdown_guest(self, args: dict[str, Any]) -> dict[str, Any]:
        kind = await self._resolve_kind(args)
        upid = await self._post(
            f"/nodes/{self.config.node}/{kind}/{args['vmid']}/status/shutdown"
        )
        return {"vmid": args["vmid"], "kind": kind, "action": "shutdown", "upid": upid}

    async def reboot_guest(self, args: dict[str, Any]) -> dict[str, Any]:
        kind = await self._resolve_kind(args)
        upid = await self._post(
            f"/nodes/{self.config.node}/{kind}/{args['vmid']}/status/reboot"
        )
        return {"vmid": args["vmid"], "kind": kind, "action": "reboot", "upid": upid}

    async def list_snapshots(self, args: dict[str, Any]) -> dict[str, Any]:
        kind = await self._resolve_kind(args)
        snaps = await self._get(
            f"/nodes/{self.config.node}/{kind}/{args['vmid']}/snapshot"
        )
        cleaned = []
        for snap in snaps or []:
            cleaned.append(
                {
                    "name": snap.get("name"),
                    "description": snap.get("description"),
                    "snaptime": snap.get("snaptime"),
                    "vmstate": snap.get("vmstate"),
                    "parent": snap.get("parent"),
                }
            )
        return {"vmid": args["vmid"], "kind": kind, "snapshots": cleaned}

    async def create_snapshot(self, args: dict[str, Any]) -> dict[str, Any]:
        snapname = args["snapname"]
        if not snapname.replace("_", "").replace("-", "").isalnum():
            raise ConnectorError("snapname may contain only letters, numbers, _ and -")
        kind = await self._resolve_kind(args)
        payload = {"snapname": snapname}
        if args.get("description"):
            payload["description"] = args["description"]
        upid = await self._post(
            f"/nodes/{self.config.node}/{kind}/{args['vmid']}/snapshot",
            data=payload,
        )
        return {
            "vmid": args["vmid"],
            "kind": kind,
            "snapname": snapname,
            "upid": upid,
        }

    async def storage_usage(self, _args: dict[str, Any]) -> dict[str, Any]:
        stores = await self._get(f"/nodes/{self.config.node}/storage")
        usage = []
        for store in stores or []:
            name = store.get("storage")
            detail = store
            if name:
                try:
                    detail = await self._get(
                        f"/nodes/{self.config.node}/storage/{name}/status"
                    )
                except ConnectorError:
                    detail = store
            total = detail.get("total") or store.get("total") or 0
            used = detail.get("used") or store.get("used") or 0
            usage.append(
                {
                    "storage": name,
                    "type": store.get("type") or detail.get("type"),
                    "active": store.get("active"),
                    "enabled": store.get("enabled"),
                    "total": total,
                    "used": used,
                    "avail": detail.get("avail") or store.get("avail"),
                    "used_fraction": round(used / total, 4) if total else None,
                }
            )
        return {"node": self.config.node, "storage": usage}

    async def list_backup_jobs(self, _args: dict[str, Any]) -> dict[str, Any]:
        jobs = await self._get("/cluster/backup")
        cleaned = []
        for job in jobs or []:
            cleaned.append(
                {
                    "id": job.get("id"),
                    "enabled": job.get("enabled"),
                    "schedule": job.get("schedule"),
                    "storage": job.get("storage"),
                    "mode": job.get("mode"),
                    "vmid": job.get("vmid"),
                    "all": job.get("all"),
                    "next_run": job.get("next-run"),
                    "comment": job.get("comment"),
                }
            )
        return {"jobs": cleaned}

    def _guest_summary(self, item: dict[str, Any], kind: str) -> dict[str, Any]:
        return {
            "vmid": item.get("vmid"),
            "name": item.get("name"),
            "kind": kind,
            "status": item.get("status"),
            "cpu": item.get("cpu"),
            "mem": item.get("mem"),
            "maxmem": item.get("maxmem"),
            "uptime": item.get("uptime"),
        }

    async def _resolve_kind(self, args: dict[str, Any]) -> str:
        if args.get("kind"):
            return str(args["kind"])
        vmid = int(args["vmid"])
        guests = (await self.list_guests({}))["guests"]
        for guest in guests:
            if int(guest["vmid"]) == vmid:
                return str(guest["kind"])
        raise ConnectorError(f"Guest {vmid} was not found on node {self.config.node}")

    def _headers(self) -> dict[str, str]:
        if not self.token_id or not self.token_secret:
            raise ConnectorError("Proxmox API token is not configured")
        return {
            "Authorization": f"PVEAPIToken={self.token_id}={self.token_secret}",
        }

    def _client_verify(self) -> Any:
        tls = self.config.tls
        if tls.insecure:
            return False
        if tls.ca_cert:
            return tls.ca_cert
        if tls.fingerprint_sha256:
            parsed = urlparse(self.config.url)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            digest, der = fetch_peer_fingerprint(host, port, self.config.timeout_seconds)
            expected = _normalize_fingerprint(tls.fingerprint_sha256)
            if digest != expected:
                raise ConnectorError("Proxmox TLS fingerprint mismatch")
            pem = ssl.DER_cert_to_PEM_cert(der)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.load_verify_locations(cadata=pem)
            return context
        return True

    async def _get(self, path: str) -> Any:
        return await self._request("GET", path)

    async def _post(self, path: str, data: dict[str, Any] | None = None) -> Any:
        return await self._request("POST", path, data=data)

    async def _request(
        self, method: str, path: str, data: dict[str, Any] | None = None
    ) -> Any:
        url = self.config.url.rstrip("/") + "/api2/json" + path
        verify = self._client_verify()
        try:
            async with httpx.AsyncClient(
                timeout=self.config.timeout_seconds,
                verify=verify,
                headers=self._headers(),
            ) as client:
                response = await client.request(method, url, data=data)
        except httpx.HTTPError as exc:
            raise ConnectorError(f"Proxmox request failed: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            raise ConnectorError(f"Proxmox HTTP {response.status_code}")
        payload = response.json()
        return payload.get("data")
