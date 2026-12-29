"""Optional Slack notifications for pending approvals."""

from __future__ import annotations

from typing import Any

import httpx

from eeds_gateway.config import SlackConfig, env_secret
from eeds_gateway.redaction import Redactor


class SlackNotifier:
    def __init__(self, config: SlackConfig, redactor: Redactor, public_url: str = "") -> None:
        self.config = config
        self.redactor = redactor
        self.public_url = public_url.rstrip("/")
        self.webhook = env_secret(config.webhook_url_env)
        self.bot_token = env_secret(config.bot_token_env)
        self.channel = config.channel_id or env_secret(config.channel_id_env)

    @property
    def enabled(self) -> bool:
        if not self.config.enabled:
            return False
        return bool(self.webhook or (self.bot_token and self.channel))

    async def notify_pending(self, approval: dict[str, Any]) -> None:
        if not self.enabled:
            return
        text = (
            f"EEDS gateway approval required: `{approval['tool']}` "
            f"(ID `{approval['approval_id']}`). "
            f"Expires {approval['expires_at']}. "
            "Approve or deny from the gateway REST API or audit page."
        )
        blocks = self._blocks(approval, text)
        payload_text = self.redactor.redact_text(text)
        try:
            if self.bot_token and self.channel:
                await self._post_bot(payload_text, blocks)
            elif self.webhook:
                await self._post_webhook(payload_text, blocks)
        except Exception:
            # Notification failure must not block the approval workflow.
            return

    def _blocks(self, approval: dict[str, Any], text: str) -> list[dict[str, Any]]:
        approve_url = ""
        deny_url = ""
        if self.public_url:
            approve_url = f"{self.public_url}/approvals/{approval['approval_id']}?intent=approve"
            deny_url = f"{self.public_url}/approvals/{approval['approval_id']}?intent=deny"
        elements: list[dict[str, Any]] = []
        if approve_url:
            elements.extend(
                [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Approve"},
                        "style": "primary",
                        "url": approve_url,
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Deny"},
                        "style": "danger",
                        "url": deny_url,
                    },
                ]
            )
        blocks: list[dict[str, Any]] = [
            {"type": "section", "text": {"type": "mrkdwn", "text": self.redactor.redact_text(text)}},
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": self.redactor.redact_text(
                        f"*Arguments:* `{approval.get('arguments')}`\n"
                        f"*Requested by:* `{approval.get('actor')}`"
                    ),
                },
            },
        ]
        if elements:
            blocks.append({"type": "actions", "elements": elements})
        return blocks

    async def _post_webhook(self, text: str, blocks: list[dict[str, Any]]) -> None:
        async with httpx.AsyncClient(timeout=8.0) as client:
            await client.post(self.webhook, json={"text": text, "blocks": blocks})

    async def _post_bot(self, text: str, blocks: list[dict[str, Any]]) -> None:
        async with httpx.AsyncClient(timeout=8.0) as client:
            await client.post(
                "https://slack.com/api/chat.postMessage",
                headers={"Authorization": f"Bearer {self.bot_token}"},
                json={"channel": self.channel, "text": text, "blocks": blocks},
            )
