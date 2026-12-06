"""
Property-related MCP tools
"""

import json
from typing import Any, Dict, List, Optional

from mcp.server.fastmcp import FastMCP

from feature_flags import is_web_safe_mode, max_query_results
from sanitizers import build_property_insights_payload, cap_results, sanitize_property
from utils import PropertyFilter, audit, data_manager, resolve_data_manager


def _build_comparison_card(prop: Dict[str, Any]) -> Dict[str, Any]:
    price = prop.get("price")
    sqft = prop.get("square_feet")
    ppsf = round(price / sqft, 2) if price and sqft else None
    return {
        "id": prop.get("id"),
        "address": prop.get("address"),
        "area": prop.get("area"),
        "property_type": prop.get("property_type"),
        "style": prop.get("style"),
        "price": price,
        "bedrooms": prop.get("bedrooms"),
        "bathrooms": prop.get("bathrooms"),
        "square_feet": sqft,
        "price_per_sqft": ppsf,
        "year_built": prop.get("year_built"),
        "lot_size": prop.get("lot_size"),
        "status": prop.get("status"),
        "open_house": prop.get("open_house"),
        "features": prop.get("features") or [],
    }


def register_property_tools(mcp: FastMCP):
    """Register all property-related tools with the MCP server"""

    @mcp.tool()
    def get_all_properties() -> str:
        """Get all active property listings"""
        properties = resolve_data_manager(data_manager).get_all_properties()
        if is_web_safe_mode():
            properties = cap_results(
                [sanitize_property(p) for p in properties], max_query_results()
            )
        return json.dumps(properties, indent=2)

    @mcp.tool()
    def get_property_details(property_id: str) -> str:
        """Get detailed information about a specific property by ID"""
        property_data = resolve_data_manager(data_manager).get_property_by_id(
            property_id
        )
        if property_data:
            if is_web_safe_mode():
                property_data = sanitize_property(property_data)
            return json.dumps(property_data, indent=2)
        return f"Property with ID {property_id} not found"

    @mcp.tool()
    def search_properties(query: str) -> str:
        """Search properties by text query (address, description, features, etc.)"""
        results = resolve_data_manager(data_manager).search_properties(query)
        if is_web_safe_mode():
            results = cap_results(
                [sanitize_property(p) for p in results], max_query_results()
            )
        return json.dumps(
            {"query": query, "results_count": len(results), "properties": results},
            indent=2,
        )

    @mcp.tool()
    def filter_properties(
        min_price: Optional[int] = None,
        max_price: Optional[int] = None,
        min_bedrooms: Optional[int] = None,
        max_bedrooms: Optional[int] = None,
        areas: Optional[str] = None,
        property_types: Optional[str] = None,
    ) -> str:
        """Filter properties by criteria. Areas and property_types should be comma-separated strings."""
        filters = PropertyFilter(
            min_price=min_price,
            max_price=max_price,
            min_bedrooms=min_bedrooms,
            max_bedrooms=max_bedrooms,
            areas=areas.split(",") if areas else None,
            property_types=property_types.split(",") if property_types else None,
        )

        results = resolve_data_manager(data_manager).filter_properties(filters)
        if is_web_safe_mode():
            results = cap_results(
                [sanitize_property(p) for p in results], max_query_results()
            )
        return json.dumps(
            {
                "filters_applied": {
                    "min_price": min_price,
                    "max_price": max_price,
                    "min_bedrooms": min_bedrooms,
                    "max_bedrooms": max_bedrooms,
                    "areas": areas.split(",") if areas else None,
                    "property_types": (
                        property_types.split(",") if property_types else None
                    ),
                },
                "results_count": len(results),
                "properties": results,
            },
            indent=2,
        )

    @mcp.tool()
    def get_properties_by_area(area: str) -> str:
        """Get all properties in a specific area"""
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

    @mcp.tool()
    def get_property_insights(property_id: str) -> str:
        """Get comprehensive insights for a property including market context and comparables"""
        dm = resolve_data_manager(data_manager)
        prop = dm.get_property_by_id(property_id)
        if not prop:
            return f"Property with ID {property_id} not found"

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

    @mcp.tool()
    def compare_properties(property_ids: str) -> str:
        """Compare 2 to 5 properties side-by-side (comma-separated property IDs)."""
        raw_ids = [pid.strip() for pid in property_ids.split(",") if pid.strip()]
        seen: List[str] = []
        for pid in raw_ids:
            if pid not in seen:
                seen.append(pid)

        if len(seen) < 2 or len(seen) > 5:
            return json.dumps(
                {"error": "Provide 2 to 5 unique property IDs separated by commas."},
                indent=2,
            )

        audit("compare_properties", property_ids=seen)
        dm = resolve_data_manager(data_manager)
        found: List[Dict[str, Any]] = []
        missing_ids: List[str] = []
        for pid in seen:
            prop = dm.get_property_by_id(pid)
            if prop is None:
                missing_ids.append(pid)
            else:
                if is_web_safe_mode():
                    prop = sanitize_property(prop)
                found.append(prop)

        if len(found) < 2:
            return json.dumps(
                {
                    "error": "At least 2 valid properties are required for comparison.",
                    "missing_ids": missing_ids,
                },
                indent=2,
            )

        cards = [_build_comparison_card(p) for p in found]
        prices = [c["price"] for c in cards if isinstance(c.get("price"), (int, float))]
        sqfts = [
            c["square_feet"]
            for c in cards
            if isinstance(c.get("square_feet"), (int, float))
        ]
        feature_sets = [{str(f) for f in (c.get("features") or [])} for c in cards]
        shared_features = (
            sorted(set.intersection(*feature_sets)) if feature_sets else []
        )
        shared_set = set(shared_features)
        unique_features = {
            str(c["id"]): sorted(fset - shared_set)
            for c, fset in zip(cards, feature_sets)
        }

        summary = {
            "lowest_price": min(prices) if prices else None,
            "highest_price": max(prices) if prices else None,
            "price_spread": (max(prices) - min(prices)) if prices else None,
            "smallest_sqft": min(sqfts) if sqfts else None,
            "largest_sqft": max(sqfts) if sqfts else None,
        }

        return json.dumps(
            {
                "compared_count": len(cards),
                "missing_ids": missing_ids,
                "properties": cards,
                "summary": summary,
                "shared_features": shared_features,
                "unique_features_by_id": unique_features,
            },
            indent=2,
        )
