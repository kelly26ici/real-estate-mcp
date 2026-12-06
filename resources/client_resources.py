"""
Client resources for the Real Estate MCP Server
"""

import json

from mcp.server.fastmcp import FastMCP

from auth_context import get_caller_identity
from feature_flags import is_web_safe_mode, max_query_results
from sanitizers import cap_results, sanitize_property
from utils import PropertyFilter, audit, data_manager, resolve_data_manager


def register_client_resources(mcp: FastMCP):
    """Register all client-related resources with the MCP server"""

    @mcp.resource("realestate://client/{client_id}/matches")
    def get_client_matches_resource(client_id: str) -> str:
        """Properties matching a client's preferences"""
        if is_web_safe_mode():
            identity = get_caller_identity()
            audit(
                "resource_client_matches",
                client_id=client_id,
                role=identity.role,
                agent_id=identity.agent_id,
            )
            if identity.role == "public":
                return json.dumps(
                    {
                        "error": (
                            "Unauthorized: client data requires authenticated "
                            "agent or admin role."
                        )
                    },
                    indent=2,
                )

        dm = resolve_data_manager(data_manager)
        client = dm.get_client_by_id(client_id)
        if not client:
            return json.dumps(
                {"error": f"Client with ID {client_id} not found"}, indent=2
            )

        if is_web_safe_mode():
            identity = get_caller_identity()
            if not identity.can_access_agent_clients(client.get("agent_id")):
                return json.dumps(
                    {"error": "Client not found or access denied."}, indent=2
                )

        if client.get("type") != "Buyer":
            return json.dumps(
                {
                    "client_id": client_id,
                    "client_name": client.get("name"),
                    "message": f"Client is not a buyer (type: {client.get('type')})",
                    "matching_properties": [],
                },
                indent=2,
            )

        preferences = client.get("preferences", {})
        budget = preferences.get("budget_range", {})

        filters = PropertyFilter(
            min_price=budget.get("min"),
            max_price=budget.get("max"),
            areas=preferences.get("desired_areas"),
            property_types=(
                [preferences.get("property_type")]
                if preferences.get("property_type")
                else None
            ),
        )

        matching_properties = dm.filter_properties(filters)
        if is_web_safe_mode():
            matching_properties = cap_results(
                [sanitize_property(p) for p in matching_properties],
                max_query_results(),
            )

        return json.dumps(
            {
                "client_id": client_id,
                "client_name": client.get("name"),
                "preferences": preferences,
                "matching_properties_count": len(matching_properties),
                "matching_properties": matching_properties,
            },
            indent=2,
        )
