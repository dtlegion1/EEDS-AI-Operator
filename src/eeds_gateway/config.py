"""YAML config plus environment-backed secrets."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator


class TlsConfig(BaseModel):
    insecure: bool = False
    ca_cert: str = ""
    fingerprint_sha256: str = ""


class ServerConfig(BaseModel):
    host: str = "0.0.0.0"
    port: int = 8710
    public_hosts: list[str] = Field(
        default_factory=lambda: [
            "localhost",
            "127.0.0.1",
            "192.168.1.148",
            "100.81.213.66",
            "eeds-docker",
        ]
    )
    disable_dns_rebinding_protection: bool = False
    public_url: str = ""


class SecurityConfig(BaseModel):
    approval_ttl_seconds: int = 900
    rate_limit_per_minute: int = 60
    request_timeout_seconds: float = 15.0
    max_request_bytes: int = 1_048_576


class AuditConfig(BaseModel):
    path: str = "/data/audit.jsonl"
    recent_limit: int = 200


class SlackConfig(BaseModel):
    enabled: bool = False
    webhook_url_env: str = "SLACK_WEBHOOK_URL"
    bot_token_env: str = "SLACK_BOT_TOKEN"
    channel_id_env: str = "SLACK_CHANNEL_ID"
    channel_id: str = ""


class ProxmoxConfig(BaseModel):
    enabled: bool = False
    url: str = "https://192.168.1.254:8006"
    node: str = "eeds-server"
    token_id_env: str = "PROXMOX_TOKEN_ID"
    token_secret_env: str = "PROXMOX_TOKEN_SECRET"
    tls: TlsConfig = Field(default_factory=TlsConfig)
    timeout_seconds: float = 15.0


class DockerConfig(BaseModel):
    enabled: bool = False
    url: str = "http://socket-proxy:2375"
    restart_allowlist: list[str] = Field(default_factory=list)
    log_tail_default: int = 100
    log_tail_max: int = 500
    timeout_seconds: float = 15.0


class ObsConfig(BaseModel):
    enabled: bool = False
    host: str = "192.168.1.15"
    port: int = 4455
    password_env: str = "OBS_WEBSOCKET_PASSWORD"
    timeout_seconds: float = 10.0
    screenshot_width: int = 1280
    screenshot_height: int = 720


class MeshCentralConfig(BaseModel):
    enabled: bool = False
    url: str = "ws://meshcentral:8086"
    username_env: str = "MESHCENTRAL_USERNAME"
    password_env: str = "MESHCENTRAL_PASSWORD"
    timeout_seconds: float = 15.0
    tls_insecure: bool = False


class AdGuardConfig(BaseModel):
    enabled: bool = False
    url: str = "http://192.168.1.148"
    username_env: str = "ADGUARD_USERNAME"
    password_env: str = "ADGUARD_PASSWORD"
    timeout_seconds: float = 10.0
    querylog_limit: int = 100


class HttpHealthTarget(BaseModel):
    name: str
    url: str
    expected_status: int | None = None


class HttpHealthConfig(BaseModel):
    enabled: bool = False
    timeout_seconds: float = 8.0
    targets: list[HttpHealthTarget] = Field(default_factory=list)


class ToggleConfig(BaseModel):
    enabled: bool = False


class ConnectorsConfig(BaseModel):
    proxmox: ProxmoxConfig = Field(default_factory=ProxmoxConfig)
    docker: DockerConfig = Field(default_factory=DockerConfig)
    obs: ObsConfig = Field(default_factory=ObsConfig)
    meshcentral: MeshCentralConfig = Field(default_factory=MeshCentralConfig)
    adguard: AdGuardConfig = Field(default_factory=AdGuardConfig)
    http_health: HttpHealthConfig = Field(default_factory=HttpHealthConfig)
    mock: ToggleConfig = Field(default_factory=ToggleConfig)
    x32: ToggleConfig = Field(default_factory=ToggleConfig)
    homeassistant: ToggleConfig = Field(default_factory=ToggleConfig)
    uptimekuma: ToggleConfig = Field(default_factory=ToggleConfig)


class GatewayConfig(BaseModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    slack: SlackConfig = Field(default_factory=SlackConfig)
    connectors: ConnectorsConfig = Field(default_factory=ConnectorsConfig)

    @field_validator("server")
    @classmethod
    def _port_range(cls, value: ServerConfig) -> ServerConfig:
        if not 1 <= value.port <= 65535:
            raise ValueError("server.port must be between 1 and 65535")
        return value


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):
        return os.path.expandvars(value)
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    return value


def load_config(path: str | Path | None = None) -> GatewayConfig:
    config_path = Path(path or os.environ.get("GATEWAY_CONFIG", "config.yaml"))
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError("Config root must be a mapping")
    data = _expand_env(raw)
    cfg = GatewayConfig.model_validate(data)
    env_port = os.environ.get("GATEWAY_PORT")
    if env_port:
        cfg.server.port = int(env_port)
    env_host = os.environ.get("GATEWAY_HOST")
    if env_host:
        cfg.server.host = env_host
    env_audit = os.environ.get("GATEWAY_AUDIT_PATH")
    if env_audit:
        cfg.audit.path = env_audit
    return cfg


def env_secret(name: str) -> str:
    return os.environ.get(name, "").strip()


def require_bearer_token() -> str:
    token = env_secret("GATEWAY_BEARER_TOKEN")
    if len(token) < 16:
        raise RuntimeError(
            "GATEWAY_BEARER_TOKEN must be set to a random value of at least 16 characters. "
            "Generate one with: python3 -c \"import secrets; print(secrets.token_urlsafe(32))\""
        )
    return token


def approval_token(bearer: str) -> str:
    dedicated = env_secret("GATEWAY_APPROVAL_TOKEN")
    return dedicated or bearer


def collect_secrets(cfg: GatewayConfig, bearer: str, approve: str) -> list[str]:
    names = [
        cfg.connectors.proxmox.token_id_env,
        cfg.connectors.proxmox.token_secret_env,
        cfg.connectors.obs.password_env,
        cfg.connectors.meshcentral.username_env,
        cfg.connectors.meshcentral.password_env,
        cfg.connectors.adguard.username_env,
        cfg.connectors.adguard.password_env,
        cfg.slack.webhook_url_env,
        cfg.slack.bot_token_env,
        "GATEWAY_BEARER_TOKEN",
        "GATEWAY_APPROVAL_TOKEN",
    ]
    secrets = [bearer, approve]
    for name in names:
        value = env_secret(name)
        if value:
            secrets.append(value)
    return secrets
