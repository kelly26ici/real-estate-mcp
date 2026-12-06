"""
Client management MCP tools with role-scoped access control.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Optional

from mcp.server.fastmcp import FastMCP

from auth_context import get_caller_identity
from feature_flags import is_web_safe_mode, max_query_results
from sanitizers import cap_results, sanitize_client, sanitize_property
from utils import PropertyFilter, audit, data_manager, resolve_data_manager


def _unauthorized_error() -> str:
    return json.dumps(
        {
            "error": (
                "Unauthorized: client data requires an authenticated agent or "
                "admin role."
            )
        },
        indent=2,
    )


def register_client_tools(mcp: FastMCP):
    """Register all client management tools with the MCP server"""

    @mcp.tool()
    def get_all_clients() -> str:
        """Get client records (scoped to caller role when web-safe mode is enabled)."""
        dm = resolve_data_manager(data_manager)
        if not is_web_safe_mode():
            clients = dm.get_all_clients()
            return json.dumps(clients, indent=2)

        identity = get_caller_identity()
        audit("get_all_clients", role=identity.role, agent_id=identity.agent_id)
        if identity.role == "public":
            return _unauthorized_error()
        if identity.is_agent() and identity.agent_id:
            scoped = dm.get_clients_by_agent(identity.agent_id)
            sanitized = [sanitize_client(c) for c in scoped]
            return json.dumps(cap_results(sanitized, max_query_results()), indent=2)
        if identity.is_admin():
            sanitized = [sanitize_client(c) for c in dm.get_all_clients()]
            return json.dumps(cap_results(sanitized, max_query_results()), indent=2)
        return _unauthorized_error()

    @mcp.tool()
    def get_client_details(client_id: str) -> str:
        """Get detailed information about a specific client by ID."""
        dm = resolve_data_manager(data_manager)
        if not is_web_safe_mode():
            client = dm.get_client_by_id(client_id)
            if client:
                return json.dumps(client, indent=2)
            return f"Client with ID {client_id} not found"

        identity = get_caller_identity()
        audit(
            "get_client_details",
            client_id=client_id,
            role=identity.role,
            agent_id=identity.agent_id,
        )
        if identity.role == "public":
            return _unauthorized_error()

        client = dm.get_client_by_id(client_id)
        if not client or not identity.can_access_agent_clients(client.get("agent_id")):
            return json.dumps({"error": "Client not found or access denied."}, indent=2)
        return json.dumps(sanitize_client(client), indent=2)

    @mcp.tool()
    def get_agent_client_summary(agent_id: Optional[str] = None) -> str:
        """Return customer counts and breakdowns scoped to the caller's role.

        For logged-in agents, automatically scopes to the verified caller
        ``agent_id`` (answering e.g. 'how many customers have I had?').
        For admins, returns the requested agent's summary or all clients.
        """
        dm = resolve_data_manager(data_manager)
        identity = get_caller_identity()
        audit(
            "get_agent_client_summary",
            requested_agent_id=agent_id,
            role=identity.role,
            caller_agent_id=identity.agent_id,
        )

        if is_web_safe_mode():
            if identity.role == "public":
                return _unauthorized_error()
            if identity.is_agent():
                if agent_id and agent_id != identity.agent_id:
                    return json.dumps(
                        {
                            "error": (
                                "Forbidden: agents can only view their own "
                                "customer summary."
                            )
                        },
                        indent=2,
                    )
                target_agent_id = identity.agent_id
                clients = (
                    dm.get_clients_by_agent(target_agent_id) if target_agent_id else []
                )
            elif identity.is_admin():
                target_agent_id = agent_id or None
                clients = (
                    dm.get_clients_by_agent(target_agent_id)
                    if target_agent_id
                    else dm.get_all_clients()
                )
            else:
                return _unauthorized_error()
        else:
            target_agent_id = agent_id or None
            clients = (
                dm.get_clients_by_agent(target_agent_id)
                if target_agent_id
                else dm.get_all_clients()
            )

        status_counts = dict(Counter(c.get("status", "Unknown") for c in clients))
        type_counts = dict(Counter(c.get("type", "Unknown") for c in clients))
        return json.dumps(
            {
                "agent_id": target_agent_id or "ALL",
                "total_clients": len(clients),
                "by_status": status_counts,
                "by_type": type_counts,
            },
            indent=2,
        )

    @mcp.tool()
    def match_client_preferences(client_id: str) -> str:
        """Match properties to a client's preferences and budget."""
        dm = resolve_data_manager(data_manager)
        if is_web_safe_mode():
            identity = get_caller_identity()
            audit(
                "match_client_preferences",
                client_id=client_id,
                role=identity.role,
                agent_id=identity.agent_id,
            )
            if identity.role == "public":
                return _unauthorized_error()
            client = dm.get_client_by_id(client_id)
            if not client or not identity.can_access_agent_clients(
                client.get("agent_id")
            ):
                return json.dumps(
                    {"error": "Client not found or access denied."}, indent=2
                )
        else:
            client = dm.get_client_by_id(client_id)
            if not client:
                return f"Client with ID {client_id} not found"

        if client.get("type") != "Buyer":
            return f"Client {client_id} is not a buyer (type: {client.get('type')})"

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
