"""FastAPI application: REST, MCP, audit UI."""

from __future__ import annotations

import hmac
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from mcp.server.transport_security import TransportSecuritySettings
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from eeds_gateway.approvals import ApprovalStore
from eeds_gateway.audit import AuditLog
from eeds_gateway.config import (
    GatewayConfig,
    approval_token,
    collect_secrets,
    load_config,
    require_bearer_token,
)
from eeds_gateway.connectors import build_connectors
from eeds_gateway.mcp_setup import build_mcp_server
from eeds_gateway.rate_limit import RateLimiter
from eeds_gateway.redaction import Redactor
from eeds_gateway.runtime import GatewayRuntime
from eeds_gateway.slack import SlackNotifier
from eeds_gateway.web import AUDIT_PAGE, approval_page

log = logging.getLogger("eeds_gateway")


class RedactingFilter(logging.Filter):
    def __init__(self, redactor: Redactor) -> None:
        super().__init__()
        self.redactor = redactor

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.redactor.redact_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = self.redactor.redact(record.args)
            elif isinstance(record.args, tuple):
                record.args = tuple(self.redactor.redact(a) for a in record.args)
        return True


def _extract_bearer(header: str | None) -> str:
    if not header:
        return ""
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer":
        return ""
    return value.strip()


def _tokens_match(provided: str, expected: str) -> bool:
    if not provided or not expected:
        return False
    if len(provided) != len(expected):
        return False
    return hmac.compare_digest(provided, expected)


class GatewayState:
    def __init__(self, cfg: GatewayConfig) -> None:
        self.cfg = cfg
        self.bearer = require_bearer_token()
        self.approval = approval_token(self.bearer)
        self.redactor = Redactor(collect_secrets(cfg, self.bearer, self.approval))
        self.audit = AuditLog(cfg.audit.path, self.redactor)
        self.approvals = ApprovalStore(cfg.security.approval_ttl_seconds)
        self.slack = SlackNotifier(cfg.slack, self.redactor, cfg.server.public_url)
        connectors = build_connectors(cfg, self.redactor)
        self.runtime = GatewayRuntime(
            cfg, connectors, self.redactor, self.audit, self.approvals, self.slack
        )
        self.limiter = RateLimiter(cfg.security.rate_limit_per_minute)
        self.mcp = build_mcp_server(self.runtime)


class AuthRateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path in {"/health", "/audit"} or path.startswith("/approvals/"):
            return await call_next(request)

        state: GatewayState | None = getattr(request.app.state, "gateway", None)
        if state is None:
            return JSONResponse({"error": "starting"}, status_code=503)

        client = request.client.host if request.client else "unknown"
        if not state.limiter.allow(client):
            return JSONResponse({"error": "rate_limited"}, status_code=429)

        token = _extract_bearer(request.headers.get("authorization"))
        needs_approval = path.startswith("/api/v1/approvals/") and (
            path.endswith("/approve") or path.endswith("/deny")
        )
        expected = state.approval if needs_approval else state.bearer
        if not _tokens_match(token, expected):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)


def _transport_security(cfg: GatewayConfig) -> TransportSecuritySettings:
    if cfg.server.disable_dns_rebinding_protection or "*" in cfg.server.public_hosts:
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)
    hosts: list[str] = []
    for host in cfg.server.public_hosts:
        hosts.append(host)
        hosts.append(f"{host}:*")
    for extra in ("localhost", "127.0.0.1", "[::1]"):
        hosts.append(extra)
        hosts.append(f"{extra}:*")
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=sorted(set(hosts)),
        allowed_origins=["*"],
        validate_origin=False,
    )


def create_app(config_path: str | None = None, cfg: GatewayConfig | None = None) -> FastAPI:
    loaded = cfg or load_config(config_path)
    state = GatewayState(loaded)
    logging.getLogger().addFilter(RedactingFilter(state.redactor))

    mcp_app = state.mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=_transport_security(loaded),
        host=loaded.server.host,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.gateway = state
        async with state.mcp.session_manager.run():
            yield

    app = FastAPI(title="EEDS Operator Gateway", version="1.0.0", lifespan=lifespan)
    app.state.gateway = state
    app.add_middleware(AuthRateLimitMiddleware)

    def gw(request: Request) -> GatewayState:
        current = getattr(request.app.state, "gateway", None)
        if current is None:
            raise HTTPException(status_code=503, detail="starting")
        return current

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/audit", response_class=HTMLResponse)
    async def audit_page() -> str:
        return AUDIT_PAGE

    @app.get("/approvals/{approval_id}", response_class=HTMLResponse)
    async def approval_confirm(approval_id: str, intent: str = "approve") -> str:
        if intent not in {"approve", "deny"}:
            intent = "approve"
        cleaned = approval_id.replace("-", "").replace("_", "")
        if not cleaned.isalnum():
            raise HTTPException(status_code=400, detail="invalid approval id")
        return approval_page(approval_id, intent)

    @app.get("/api/v1/tools")
    async def list_tools(request: Request) -> dict[str, Any]:
        return {"tools": gw(request).runtime.list_tools()}

    @app.post("/api/v1/tools/{tool_name}")
    async def call_tool(
        tool_name: str,
        request: Request,
        x_actor: str | None = Header(default="api"),
    ) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            body = {}
        if body is None:
            body = {}
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="JSON object required")
        actor = (x_actor or "api")[:64]
        result = await gw(request).runtime.invoke(
            tool_name, body, actor=actor, source="rest"
        )
        return gw(request).redactor.redact(result)

    @app.get("/api/v1/approvals")
    async def list_approvals(request: Request) -> dict[str, Any]:
        items = [item.public_dict() for item in gw(request).approvals.list_pending()]
        return {"pending": gw(request).redactor.redact(items)}

    @app.get("/api/v1/approvals/{approval_id}")
    async def get_approval(approval_id: str, request: Request) -> dict[str, Any]:
        return gw(request).runtime.approval_status(approval_id)

    @app.post("/api/v1/approvals/{approval_id}/approve")
    async def approve(
        approval_id: str,
        request: Request,
        x_actor: str | None = Header(default="approver"),
    ) -> dict[str, Any]:
        return await gw(request).runtime.approve(
            approval_id, decided_by=(x_actor or "approver")[:64]
        )

    @app.post("/api/v1/approvals/{approval_id}/deny")
    async def deny(
        approval_id: str,
        request: Request,
        x_actor: str | None = Header(default="approver"),
    ) -> dict[str, Any]:
        return gw(request).runtime.deny(approval_id, decided_by=(x_actor or "approver")[:64])

    @app.get("/api/v1/audit")
    async def audit_api(
        request: Request, limit: int = Query(default=200, ge=1, le=1000)
    ) -> dict[str, Any]:
        current = gw(request)
        cap = min(limit, current.cfg.audit.recent_limit)
        return {"events": current.audit.recent(cap)}

    app.mount("/", mcp_app)
    return app
