"""Connector plugin registry."""

from __future__ import annotations

from eeds_gateway.config import GatewayConfig
from eeds_gateway.connectors.adguard import AdGuardConnector
from eeds_gateway.connectors.base import Connector
from eeds_gateway.connectors.docker import DockerConnector
from eeds_gateway.connectors.http_health import HttpHealthConnector
from eeds_gateway.connectors.meshcentral import MeshCentralConnector
from eeds_gateway.connectors.mock import MockConnector
from eeds_gateway.connectors.obs import ObsConnector
from eeds_gateway.connectors.proxmox import ProxmoxConnector
from eeds_gateway.connectors.stubs import homeassistant_stub, uptimekuma_stub, x32_stub
from eeds_gateway.redaction import Redactor


def build_connectors(cfg: GatewayConfig, redactor: Redactor) -> list[Connector]:
    c = cfg.connectors
    return [
        ProxmoxConnector(c.proxmox),
        DockerConnector(c.docker, redactor=redactor),
        ObsConnector(c.obs),
        MeshCentralConnector(c.meshcentral),
        AdGuardConnector(c.adguard),
        HttpHealthConnector(c.http_health),
        MockConnector(enabled=c.mock.enabled),
        x32_stub(c.x32.enabled),
        homeassistant_stub(c.homeassistant.enabled),
        uptimekuma_stub(c.uptimekuma.enabled),
    ]
