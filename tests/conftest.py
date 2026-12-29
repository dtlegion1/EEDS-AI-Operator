from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from eeds_gateway.config import GatewayConfig


TOKEN = "test-bearer-token-32chars-min"
APPROVAL = "test-approval-token-32chars-min"


@pytest.fixture
def token() -> str:
    return TOKEN


@pytest.fixture
def approval_token() -> str:
    return APPROVAL


@pytest.fixture
def gateway_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("GATEWAY_BEARER_TOKEN", TOKEN)
    monkeypatch.setenv("GATEWAY_APPROVAL_TOKEN", APPROVAL)
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("GATEWAY_AUDIT_PATH", str(audit_path))
    return tmp_path


def write_config(tmp_path: Path, **overrides) -> Path:
    data = {
        "server": {
            "host": "127.0.0.1",
            "port": 8710,
            "public_hosts": ["localhost", "127.0.0.1", "testserver"],
            "disable_dns_rebinding_protection": True,
        },
        "security": {
            "approval_ttl_seconds": 60,
            "rate_limit_per_minute": 1000,
            "request_timeout_seconds": 5,
        },
        "audit": {"path": str(tmp_path / "audit.jsonl"), "recent_limit": 200},
        "slack": {"enabled": False},
        "connectors": {
            "proxmox": {"enabled": False},
            "docker": {"enabled": False},
            "obs": {"enabled": False},
            "meshcentral": {"enabled": False},
            "adguard": {"enabled": False},
            "http_health": {"enabled": False},
            "mock": {"enabled": True},
            "x32": {"enabled": False},
            "homeassistant": {"enabled": False},
            "uptimekuma": {"enabled": False},
        },
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(data.get(key), dict):
            data[key].update(value)
        else:
            data[key] = value
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


@pytest.fixture
def config_path(gateway_env: Path) -> Path:
    return write_config(gateway_env)


@pytest.fixture
def gateway_config(config_path: Path) -> GatewayConfig:
    from eeds_gateway.config import load_config

    return load_config(config_path)
