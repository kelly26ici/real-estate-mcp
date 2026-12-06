"""
System and data management MCP tools
"""

import json

from mcp.server.fastmcp import FastMCP

from auth_context import get_caller_identity
from feature_flags import enabled_categories, is_web_safe_mode
from utils import audit, data_manager, resolve_data_manager


def _admin_required_error() -> str:
    return json.dumps(
        {"error": "Unauthorized: system tools require admin role."}, indent=2
    )


def register_system_tools(mcp: FastMCP):
    """Register all system and data management tools with the MCP server"""

    @mcp.tool()
    def refresh_data() -> str:
        """Refresh all cached data from files"""
        if is_web_safe_mode() and not get_caller_identity().is_admin():
            return _admin_required_error()
        audit("refresh_data")
        resolve_data_manager(data_manager).refresh_data()
        return "Data cache refreshed successfully"

    @mcp.tool()
    def get_server_info() -> str:
        """Get server version, data statistics, and enabled tool categories."""
        if is_web_safe_mode() and not get_caller_identity().is_admin():
            return _admin_required_error()
        audit("get_server_info")
        return json.dumps(
            {
                "server": "Real Estate MCP Server",
                "version": "2.0.0",
                "data_stats": resolve_data_manager(data_manager).stats(),
                "enabled_categories": enabled_categories(),
            },
            indent=2,
        )

    @mcp.tool()
    def get_data_summary() -> str:
        """Get summary statistics of all data in the system"""
        if is_web_safe_mode() and not get_caller_identity().is_admin():
            return _admin_required_error()
        dm = resolve_data_manager(data_manager)
        summary = {
            "properties": {
                "total_active_listings": len(dm.get_all_properties()),
                "price_range": dm.properties.get("price_range", {}),
            },
            "agents": {"total_agents": len(dm.get_all_agents())},
            "clients": {
                "total_clients": len(dm.get_all_clients()),
                "lead_sources": dm.clients.get("lead_sources", {}),
            },
            "sales": {
                "total_recent_sales": len(dm.get_recent_sales()),
                "sales_summary": dm.transactions.get("sales_summary", {}),
            },
            "areas": {
                "total_areas": len(dm.get_all_areas()),
                "city_info": {
                    "name": dm.areas.get("city_name"),
                    "population": dm.areas.get("population"),
                },
            },
            "market": {
                "current_market_type": dm.market.get("market_overview", {}).get(
                    "market_type"
                ),
                "avg_days_on_market": dm.market.get("market_overview", {}).get(
                    "avg_days_on_market"
                ),
            },
        }

        return json.dumps(summary, indent=2)
