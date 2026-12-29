"""Risk tiers for gateway actions."""

from __future__ import annotations

from enum import Enum


class RiskTier(str, Enum):
    READ = "read"
    SAFE = "safe"
    DESTRUCTIVE = "destructive"


IMMEDIATE_TIERS = {RiskTier.READ, RiskTier.SAFE}
