"""OBS Studio connector using obs-websocket protocol v5."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import uuid
from typing import Any

import websockets

from eeds_gateway.config import ObsConfig, env_secret
from eeds_gateway.connectors.base import Connector, ConnectorError, ToolParam, ToolSpec
from eeds_gateway.risk import RiskTier


def obs_auth_string(password: str, salt: str, challenge: str) -> str:
    secret = base64.b64encode(hashlib.sha256((password + salt).encode("utf-8")).digest()).decode(
        "ascii"
    )
    return base64.b64encode(
        hashlib.sha256((secret + challenge).encode("utf-8")).digest()
    ).decode("ascii")


class ObsConnector(Connector):
    name = "obs"

    def __init__(self, config: ObsConfig) -> None:
        self.config = config
        self.enabled = config.enabled
        self.password = env_secret(config.password_env)

    def tools(self) -> list[ToolSpec]:
        if not self.enabled:
            return []
        return [
            ToolSpec(
                name="obs_status",
                description=(
                    "Read OBS status: current program scene, stream active, record active, "
                    "and websocket version. Read-only."
                ),
                risk=RiskTier.READ,
                handler=self.status,
                connector=self.name,
            ),
            ToolSpec(
                name="obs_list_scenes",
                description="List OBS scenes and identify the current program scene. Read-only.",
                risk=RiskTier.READ,
                handler=self.list_scenes,
                connector=self.name,
            ),
            ToolSpec(
                name="obs_current_scene",
                description="Return the current OBS program scene name. Read-only.",
                risk=RiskTier.READ,
                handler=self.current_scene,
                connector=self.name,
            ),
            ToolSpec(
                name="obs_switch_scene",
                description=(
                    "Switch the OBS program scene to an existing scene name. "
                    "Safe and reversible by switching back."
                ),
                risk=RiskTier.SAFE,
                handler=self.switch_scene,
                connector=self.name,
                params=[
                    ToolParam(
                        name="scene",
                        type="string",
                        description="Exact OBS scene name.",
                        max_length=128,
                    )
                ],
            ),
            ToolSpec(
                name="obs_start_stream",
                description="Start the OBS stream output if it is not already live. Safe operational action.",
                risk=RiskTier.SAFE,
                handler=self.start_stream,
                connector=self.name,
            ),
            ToolSpec(
                name="obs_stop_stream",
                description=(
                    "Stop the OBS stream. If the stream is live this is destructive and "
                    "requires human approval. If the stream is already idle, it returns immediately."
                ),
                risk=RiskTier.DESTRUCTIVE,
                handler=self.stop_stream,
                connector=self.name,
                risk_resolver=self._stop_stream_risk,
            ),
            ToolSpec(
                name="obs_start_record",
                description="Start OBS recording if it is not already recording. Safe operational action.",
                risk=RiskTier.SAFE,
                handler=self.start_record,
                connector=self.name,
            ),
            ToolSpec(
                name="obs_stop_record",
                description=(
                    "Stop OBS recording. If recording is active this is destructive and "
                    "requires human approval. If recording is already idle, it returns immediately."
                ),
                risk=RiskTier.DESTRUCTIVE,
                handler=self.stop_record,
                connector=self.name,
                risk_resolver=self._stop_record_risk,
            ),
            ToolSpec(
                name="obs_screenshot_program",
                description=(
                    "Capture a JPEG screenshot of the current OBS program output. "
                    "Returns image metadata and base64 image data. Read-only."
                ),
                risk=RiskTier.READ,
                handler=self.screenshot_program,
                connector=self.name,
            ),
        ]

    async def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {"name": self.name, "enabled": False, "ok": True}
        try:
            version = await self._request("GetVersion")
            return {
                "name": self.name,
                "enabled": True,
                "ok": True,
                "obs_version": version.get("obsVersion"),
            }
        except Exception as exc:  # noqa: BLE001
            return {"name": self.name, "enabled": True, "ok": False, "error": type(exc).__name__}

    async def status(self, _args: dict[str, Any]) -> dict[str, Any]:
        version = await self._request("GetVersion")
        scene = await self._request("GetCurrentProgramScene")
        stream = await self._request("GetStreamStatus")
        record = await self._request("GetRecordStatus")
        return {
            "obs_version": version.get("obsVersion"),
            "websocket_version": version.get("obsWebSocketVersion"),
            "current_scene": scene.get("sceneName") or scene.get("currentProgramSceneName"),
            "streaming": bool(stream.get("outputActive")),
            "recording": bool(record.get("outputActive")),
            "stream_timecode": stream.get("outputTimecode"),
            "record_timecode": record.get("outputTimecode"),
        }

    async def list_scenes(self, _args: dict[str, Any]) -> dict[str, Any]:
        data = await self._request("GetSceneList")
        scenes = [
            {"name": s.get("sceneName"), "index": s.get("sceneIndex")}
            for s in data.get("scenes") or []
        ]
        return {
            "current_program_scene": data.get("currentProgramSceneName"),
            "scenes": scenes,
        }

    async def current_scene(self, _args: dict[str, Any]) -> dict[str, Any]:
        data = await self._request("GetCurrentProgramScene")
        return {"scene": data.get("sceneName") or data.get("currentProgramSceneName")}

    async def switch_scene(self, args: dict[str, Any]) -> dict[str, Any]:
        scene = args["scene"]
        listed = await self.list_scenes({})
        names = {s["name"] for s in listed["scenes"]}
        if scene not in names:
            raise ConnectorError(f"Unknown OBS scene: {scene}")
        await self._request("SetCurrentProgramScene", {"sceneName": scene})
        return {"scene": scene, "switched": True}

    async def start_stream(self, _args: dict[str, Any]) -> dict[str, Any]:
        status = await self._request("GetStreamStatus")
        if status.get("outputActive"):
            return {"streaming": True, "already_active": True}
        await self._request("StartStream")
        return {"streaming": True, "already_active": False}

    async def stop_stream(self, _args: dict[str, Any]) -> dict[str, Any]:
        status = await self._request("GetStreamStatus")
        if not status.get("outputActive"):
            return {"streaming": False, "already_idle": True}
        await self._request("StopStream")
        return {"streaming": False, "already_idle": False}

    async def start_record(self, _args: dict[str, Any]) -> dict[str, Any]:
        status = await self._request("GetRecordStatus")
        if status.get("outputActive"):
            return {"recording": True, "already_active": True}
        await self._request("StartRecord")
        return {"recording": True, "already_active": False}

    async def stop_record(self, _args: dict[str, Any]) -> dict[str, Any]:
        status = await self._request("GetRecordStatus")
        if not status.get("outputActive"):
            return {"recording": False, "already_idle": True}
        data = await self._request("StopRecord")
        return {
            "recording": False,
            "already_idle": False,
            "output_path": data.get("outputPath"),
        }

    async def screenshot_program(self, _args: dict[str, Any]) -> dict[str, Any]:
        scene = await self.current_scene({})
        source = scene.get("scene")
        if not source:
            raise ConnectorError("OBS did not report a current program scene")
        data = await self._request(
            "GetSourceScreenshot",
            {
                "sourceName": source,
                "imageFormat": "jpg",
                "imageWidth": self.config.screenshot_width,
                "imageHeight": self.config.screenshot_height,
                "imageCompressionQuality": 60,
            },
        )
        image = data.get("imageData") or ""
        return {
            "scene": source,
            "format": "jpg",
            "width": self.config.screenshot_width,
            "height": self.config.screenshot_height,
            "image_base64": image,
        }

    async def _stop_stream_risk(self, _args: dict[str, Any]) -> RiskTier:
        status = await self._request("GetStreamStatus")
        return RiskTier.DESTRUCTIVE if status.get("outputActive") else RiskTier.SAFE

    async def _stop_record_risk(self, _args: dict[str, Any]) -> RiskTier:
        status = await self._request("GetRecordStatus")
        return RiskTier.DESTRUCTIVE if status.get("outputActive") else RiskTier.SAFE

    async def _request(
        self, request_type: str, request_data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        uri = f"ws://{self.config.host}:{self.config.port}"
        try:
            async with websockets.connect(
                uri, open_timeout=self.config.timeout_seconds, close_timeout=2
            ) as ws:
                hello = json.loads(await asyncio.wait_for(ws.recv(), self.config.timeout_seconds))
                if hello.get("op") != 0:
                    raise ConnectorError("OBS did not send Hello")
                identify: dict[str, Any] = {"rpcVersion": 1}
                auth = (hello.get("d") or {}).get("authentication")
                if auth:
                    if not self.password:
                        raise ConnectorError("OBS websocket password is not configured")
                    identify["authentication"] = obs_auth_string(
                        self.password, auth["salt"], auth["challenge"]
                    )
                await ws.send(json.dumps({"op": 1, "d": identify}))
                identified = json.loads(
                    await asyncio.wait_for(ws.recv(), self.config.timeout_seconds)
                )
                if identified.get("op") != 2:
                    raise ConnectorError("OBS authentication failed")
                request_id = uuid.uuid4().hex
                payload = {
                    "op": 6,
                    "d": {
                        "requestType": request_type,
                        "requestId": request_id,
                        "requestData": request_data or {},
                    },
                }
                await ws.send(json.dumps(payload))
                while True:
                    message = json.loads(
                        await asyncio.wait_for(ws.recv(), self.config.timeout_seconds)
                    )
                    if message.get("op") != 7:
                        continue
                    body = message.get("d") or {}
                    if body.get("requestId") != request_id:
                        continue
                    status = body.get("requestStatus") or {}
                    if not status.get("result"):
                        comment = status.get("comment") or "OBS request failed"
                        raise ConnectorError(str(comment))
                    return body.get("responseData") or {}
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"OBS request failed: {type(exc).__name__}") from exc
