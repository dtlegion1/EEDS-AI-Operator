#!/usr/bin/env python3
"""List MCP tools and call gateway_status or mock_status."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

from mcp import Client
from mcp.client.streamable_http import streamable_http_client


async def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8710/mcp")
    parser.add_argument("--tool", default="gateway_status")
    args = parser.parse_args()
    token = os.environ.get("GATEWAY_BEARER_TOKEN", "")
    if not token:
        print("GATEWAY_BEARER_TOKEN is required", file=sys.stderr)
        return 2

    try:
        import httpx2 as httpx_mod
    except ImportError:
        import httpx as httpx_mod

    async with httpx_mod.AsyncClient(
        headers={"Authorization": f"Bearer {token}"},
        timeout=httpx_mod.Timeout(30.0, read=60.0),
    ) as http_client:
        transport = streamable_http_client(args.url, http_client=http_client)
        async with Client(transport) as client:
            tools = await client.list_tools()
            names = sorted(tool.name for tool in tools.tools)
            print("tools:", ", ".join(names))
            result = await client.call_tool(args.tool, {})
            print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
