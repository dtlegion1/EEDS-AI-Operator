"""Pending approval store for destructive actions."""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Awaitable

from eeds_gateway.risk import RiskTier


class ApprovalError(Exception):
    def __init__(self, message: str, code: str = "approval_error") -> None:
        super().__init__(message)
        self.code = code


@dataclass
class PendingApproval:
    approval_id: str
    tool: str
    arguments: dict[str, Any]
    actor: str
    risk: RiskTier
    created_at: datetime
    expires_at: datetime
    status: str = "pending"
    result: Any = None
    decided_by: str | None = None
    decided_at: datetime | None = None
    execute: Callable[[], Awaitable[Any]] | None = field(default=None, repr=False)

    def is_expired(self, now: datetime | None = None) -> bool:
        current = now or datetime.now(timezone.utc)
        return current >= self.expires_at

    def public_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "tool": self.tool,
            "arguments": self.arguments,
            "actor": self.actor,
            "risk": self.risk.value,
            "status": self.status,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "decided_by": self.decided_by,
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
            "result": self.result,
        }


class ApprovalStore:
    def __init__(self, ttl_seconds: int = 900) -> None:
        self.ttl_seconds = max(30, ttl_seconds)
        self._items: dict[str, PendingApproval] = {}
        self._lock = threading.Lock()

    def create(
        self,
        *,
        tool: str,
        arguments: dict[str, Any],
        actor: str,
        risk: RiskTier,
        execute: Callable[[], Awaitable[Any]],
    ) -> PendingApproval:
        now = datetime.now(timezone.utc)
        item = PendingApproval(
            approval_id=secrets.token_urlsafe(12),
            tool=tool,
            arguments=arguments,
            actor=actor,
            risk=risk,
            created_at=now,
            expires_at=now + timedelta(seconds=self.ttl_seconds),
            execute=execute,
        )
        with self._lock:
            self._expire_locked(now)
            self._items[item.approval_id] = item
        return item

    def get(self, approval_id: str) -> PendingApproval:
        with self._lock:
            self._expire_locked()
            item = self._items.get(approval_id)
            if item is None:
                raise ApprovalError("Unknown approval ID", "not_found")
            return item

    def list_pending(self) -> list[PendingApproval]:
        with self._lock:
            self._expire_locked()
            return [item for item in self._items.values() if item.status == "pending"]

    def deny(self, approval_id: str, decided_by: str) -> PendingApproval:
        with self._lock:
            self._expire_locked()
            item = self._require_pending_locked(approval_id)
            item.status = "denied"
            item.decided_by = decided_by
            item.decided_at = datetime.now(timezone.utc)
            item.execute = None
            return item

    def take_for_execution(self, approval_id: str, decided_by: str) -> PendingApproval:
        with self._lock:
            self._expire_locked()
            item = self._require_pending_locked(approval_id)
            item.status = "approved"
            item.decided_by = decided_by
            item.decided_at = datetime.now(timezone.utc)
            return item

    def mark_executed(self, approval_id: str, result: Any, failed: bool = False) -> PendingApproval:
        with self._lock:
            item = self._items.get(approval_id)
            if item is None:
                raise ApprovalError("Unknown approval ID", "not_found")
            item.status = "failed" if failed else "executed"
            item.result = result
            item.execute = None
            return item

    def _require_pending_locked(self, approval_id: str) -> PendingApproval:
        item = self._items.get(approval_id)
        if item is None:
            raise ApprovalError("Unknown approval ID", "not_found")
        if item.status == "expired" or item.is_expired():
            item.status = "expired"
            item.execute = None
            raise ApprovalError("Approval ID has expired", "expired")
        if item.status != "pending":
            raise ApprovalError(f"Approval is already {item.status}", "not_pending")
        return item

    def _expire_locked(self, now: datetime | None = None) -> None:
        current = now or datetime.now(timezone.utc)
        for item in self._items.values():
            if item.status == "pending" and item.is_expired(current):
                item.status = "expired"
                item.execute = None
