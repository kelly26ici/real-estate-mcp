"""Server configuration resources (admin-only in web-safe mode)."""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from auth_context import get_caller_identity
from feature_flags import TOOL_CATEGORIES, enabled_categories, is_web_safe_mode
from utils import audit, get_data_manager


def register_config_resources(mcp: FastMCP) -> None:
    """Register always-on configuration resources."""

    @mcp.resource("realestate://server-config")
    def server_config() -> str:
        """Report enabled tool categories and their environment variable names."""
        if is_web_safe_mode() and not get_caller_identity().is_admin():
            return json.dumps(
                {"error": "Unauthorized: server config requires admin role."},
                indent=2,
            )
        audit("resource_server_config")
        categories = enabled_categories()
        return json.dumps(
            {
                "enabled_categories": categories,
                "disabled_categories": [
                    name for name, enabled in categories.items() if not enabled
                ],
                "environment_variables": TOOL_CATEGORIES,
                "data_stats": get_data_manager().stats(),
                "note": (
                    "All categories default to enabled. Set "
                    "REALESTATE_MCP_ENABLE_*=false to disable a category before "
                    "server startup."
                ),
            },
            indent=2,
        )
