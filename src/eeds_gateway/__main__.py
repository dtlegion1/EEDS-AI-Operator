"""Run the gateway with uvicorn."""

from __future__ import annotations

import logging
import os

import uvicorn

from eeds_gateway.app import create_app
from eeds_gateway.config import load_config


def main() -> None:
    logging.basicConfig(level=os.environ.get("GATEWAY_LOG_LEVEL", "INFO"))
    cfg = load_config()
    app = create_app(cfg=cfg)
    uvicorn.run(
        app,
        host=cfg.server.host,
        port=cfg.server.port,
        log_level=os.environ.get("GATEWAY_LOG_LEVEL", "info").lower(),
        timeout_keep_alive=15,
    )


if __name__ == "__main__":
    main()
