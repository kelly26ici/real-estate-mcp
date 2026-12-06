"""
Market resources for the Real Estate MCP Server
"""

import json

from mcp.server.fastmcp import FastMCP

from auth_context import get_caller_identity
from feature_flags import is_web_safe_mode, max_query_results
from sanitizers import cap_results, sanitize_sale
from utils import data_manager, resolve_data_manager


def register_market_resources(mcp: FastMCP):
    """Register all market-related resources with the MCP server"""

    @mcp.resource("realestate://market-overview")
    def get_market_overview_resource() -> str:
        """Current market overview and trends"""
        overview = resolve_data_manager(data_manager).get_market_overview()
        return json.dumps(overview, indent=2)

    @mcp.resource("realestate://market/area/{area}")
    def get_area_market_resource(area: str) -> str:
        """Market analysis for a specific area"""
        dm = resolve_data_manager(data_manager)
        market_data = dm.get_area_market_data(area)
        area_info = dm.get_area_info(area)
        sales = dm.get_sales_by_area(area)
        if is_web_safe_mode():
            identity = get_caller_identity()
            sales = cap_results(
                [sanitize_sale(s, role=identity.role) for s in sales],
                max_query_results(),
            )

        return json.dumps(
            {
                "area": area,
                "area_info": area_info,
                "market_data": market_data,
                "recent_sales_count": len(sales),
                "recent_sales": sales,
            },
            indent=2,
        )
