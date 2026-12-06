"""
Market analysis MCP tools
"""

import json

from mcp.server.fastmcp import FastMCP

from auth_context import get_caller_identity
from feature_flags import is_web_safe_mode, max_query_results
from sanitizers import cap_results, sanitize_sale
from utils import data_manager, resolve_data_manager


def register_market_tools(mcp: FastMCP):
    """Register all market analysis tools with the MCP server"""

    @mcp.tool()
    def get_market_overview() -> str:
        """Get overall market overview and trends"""
        overview = resolve_data_manager(data_manager).get_market_overview()
        return json.dumps(overview, indent=2)

    @mcp.tool()
    def get_price_analytics() -> str:
        """Get comprehensive price analytics and market data"""
        analytics = resolve_data_manager(data_manager).get_price_analytics()
        return json.dumps(analytics, indent=2)

    @mcp.tool()
    def get_area_market_data(area: str) -> str:
        """Get market performance data for a specific area"""
        market_data = resolve_data_manager(data_manager).get_area_market_data(area)
        if market_data:
            return json.dumps({"area": area, "market_data": market_data}, indent=2)
        return f"Market data for area '{area}' not found"

    @mcp.tool()
    def compare_areas(areas: str) -> str:
        """Compare market data across multiple areas (comma-separated list)"""
        area_list = [area.strip() for area in areas.split(",")]
        comparison = resolve_data_manager(data_manager).compare_areas(area_list)

        return json.dumps(
            {"areas_compared": area_list, "comparison": comparison}, indent=2
        )

    @mcp.tool()
    def get_investment_opportunities() -> str:
        """Get investment opportunities and rental market data"""
        opportunities = resolve_data_manager(
            data_manager
        ).get_investment_opportunities()
        return json.dumps(opportunities, indent=2)

    @mcp.tool()
    def get_recent_sales() -> str:
        """Get all recent sales transactions"""
        sales = resolve_data_manager(data_manager).get_recent_sales()
        if is_web_safe_mode():
            identity = get_caller_identity()
            sales = cap_results(
                [sanitize_sale(s, role=identity.role) for s in sales],
                max_query_results(),
            )
        return json.dumps(sales, indent=2)

    @mcp.tool()
    def get_sales_by_area(area: str) -> str:
        """Get recent sales in a specific area"""
        sales = resolve_data_manager(data_manager).get_sales_by_area(area)
        if is_web_safe_mode():
            identity = get_caller_identity()
            sales = cap_results(
                [sanitize_sale(s, role=identity.role) for s in sales],
                max_query_results(),
            )
        return json.dumps(
            {"area": area, "sales_count": len(sales), "sales": sales}, indent=2
        )
