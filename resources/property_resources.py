"""
Property resources for the Real Estate MCP Server
"""

import json

from mcp.server.fastmcp import FastMCP

from feature_flags import is_web_safe_mode, max_query_results
from sanitizers import build_property_insights_payload, cap_results, sanitize_property
from utils import data_manager, resolve_data_manager


def register_property_resources(mcp: FastMCP):
    """Register all property-related resources with the MCP server"""

    @mcp.resource("realestate://all-properties")
    def get_all_properties_resource() -> str:
        """Complete listing of all active properties"""
        properties = resolve_data_manager(data_manager).get_all_properties()
        if is_web_safe_mode():
            properties = cap_results(
                [sanitize_property(p) for p in properties], max_query_results()
            )
        return json.dumps(properties, indent=2)

    @mcp.resource("realestate://properties/area/{area}")
    def get_area_properties_resource(area: str) -> str:
        """Properties in a specific area"""
        properties = resolve_data_manager(data_manager).get_properties_by_area(area)
        if is_web_safe_mode():
            properties = cap_results(
                [sanitize_property(p) for p in properties], max_query_results()
            )
        return json.dumps(
            {
                "area": area,
                "properties_count": len(properties),
                "properties": properties,
            },
            indent=2,
        )

    @mcp.resource("realestate://property/{property_id}/insights")
    def get_property_insights_resource(property_id: str) -> str:
        """Comprehensive property insights including market context"""
        dm = resolve_data_manager(data_manager)
        prop = dm.get_property_by_id(property_id)
        if not prop:
            return json.dumps(
                {"error": f"Property with ID {property_id} not found"}, indent=2
            )

        area = prop.get("area", "")
        insights = build_property_insights_payload(
            prop=prop,
            agent=dm.get_agent_by_id(prop.get("agent_id", "")),
            area_info=dm.get_area_info(area),
            area_market=dm.get_area_market_data(area),
            comparable_sales=dm.get_sales_by_area(area),
            amenities=dm.get_area_amenities(area),
        )
        return json.dumps(insights, indent=2)
