"""Real Estate MCP Server -- main entry point.

A comprehensive Model Context Protocol server for real estate data
management. Initializes a FastMCP server, registers all enabled tools,
resources, and prompts, and runs the selected transport. A module-level
``mcp`` instance is exposed so the MCP Inspector / CLI can load it directly::

    mcp dev main.py:mcp

Transport, host, and port are configurable via CLI flags or the
``MCP_TRANSPORT`` / ``HOST`` / ``PORT`` environment variables. The default
transport is ``stdio`` (for Claude Desktop compatibility); pass ``sse`` (or
``--transport sse``) or ``streamable-http`` for remote/web access.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from typing import Literal, cast

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp

from auth_context import WebAuthMiddleware
from feature_flags import enabled_categories, is_web_safe_mode
from prompts import register_all_prompts
from resources import register_all_resources
from tools import register_all_tools
from utils import audit, get_data_manager

SERVER_NAME = "Real Estate MCP Server"
SERVER_VERSION = "2.0.0"
INSTRUCTIONS = (
    "Comprehensive real estate workflow tools for property search and "
    "insights, agent and client management, market and area intelligence, "
    "mortgage/affordability math, comparable-based valuation, and investment "
    "analysis. Operates on local seed data or configured PostgreSQL backend "
    "with optional opt-in live integrations. Provides workflow augmentation, "
    "not financial or legal advice."
)
TRANSPORTS = ["stdio", "sse", "streamable-http"]

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
    handlers=[logging.StreamHandler(sys.stderr)],
)
logger = logging.getLogger("real_estate_mcp")


def create_server(host: str = "127.0.0.1", port: int = 8000) -> FastMCP:
    """Build and fully configure the FastMCP server instance."""

    external_host = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "").strip()
    transport_security = None
    if external_host:
        transport_security = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=[external_host, f"{external_host}:*"],
            allowed_origins=[f"https://{external_host}", f"http://{external_host}"],
        )

    server = FastMCP(
        SERVER_NAME,
        instructions=INSTRUCTIONS,
        host=host,
        port=port,
        transport_security=transport_security,
    )
    register_all_tools(server)
    register_all_resources(server)
    register_all_prompts(server)

    stats = get_data_manager().stats()
    categories = enabled_categories()
    logger.info("%s v%s starting", SERVER_NAME, SERVER_VERSION)
    logger.info("Loaded real estate data: %s", stats)
    logger.info("Enabled tool categories: %s", categories)
    audit(
        "server_initialized",
        version=SERVER_VERSION,
        enabled_categories=categories,
        web_safe=is_web_safe_mode(),
        **stats,
    )
    return server


def build_http_app(
    server: FastMCP, transport: Literal["sse", "streamable-http"]
) -> ASGIApp:
    """Return the Starlette ASGI app wrapped with :class:`WebAuthMiddleware`."""

    starlette_app = (
        server.sse_app() if transport == "sse" else server.streamable_http_app()
    )
    if is_web_safe_mode() or os.environ.get("REALESTATE_MCP_AUTH_SECRET", "").strip():
        return WebAuthMiddleware(starlette_app)
    return starlette_app


# Module-level instance for `mcp dev main.py:mcp` and imports.
mcp = create_server(
    host=os.environ.get("HOST", "127.0.0.1"),
    port=int(os.environ.get("PORT", "8000")),
)


def _resolve_transport(args: argparse.Namespace) -> str:
    """Resolve the transport from --transport, a positional arg, or env."""

    return (
        args.transport
        or args.transport_positional
        or os.environ.get("MCP_TRANSPORT")
        or "stdio"
    )


def main() -> None:
    """Parse arguments and run the Real Estate MCP Server."""

    parser = argparse.ArgumentParser(description=f"{SERVER_NAME} v{SERVER_VERSION}")
    parser.add_argument(
        "transport_positional",
        nargs="?",
        choices=TRANSPORTS,
        default=None,
        help="Transport protocol (legacy positional form, e.g. 'sse').",
    )
    parser.add_argument(
        "--transport",
        choices=TRANSPORTS,
        default=None,
        help="Transport protocol (overrides positional and MCP_TRANSPORT).",
    )
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    args = parser.parse_args()

    transport = _resolve_transport(args)
    mcp.settings.host = args.host
    mcp.settings.port = args.port

    logger.info(
        "Running %s (transport=%s, host=%s, port=%s, web_safe=%s)",
        SERVER_NAME,
        transport,
        args.host,
        args.port,
        is_web_safe_mode(),
    )
    if transport in {"sse", "streamable-http"} and (
        is_web_safe_mode() or os.environ.get("REALESTATE_MCP_AUTH_SECRET", "").strip()
    ):
        import uvicorn

        http_transport = cast(Literal["sse", "streamable-http"], transport)
        app = build_http_app(mcp, http_transport)
        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            log_level=mcp.settings.log_level.lower(),
        )
        return

    mcp.run(transport=cast(Literal["stdio", "sse", "streamable-http"], transport))


if __name__ == "__main__":
    main()
