"""
Agent-related MCP tools with public directory support and role-scoped clients.
"""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from auth_context import CallerRole, get_caller_identity
from feature_flags import is_web_safe_mode, max_query_results
from sanitizers import (
    build_agent_dashboard_payload,
    cap_results,
    sanitize_agent,
    sanitize_client,
    sanitize_property,
    sanitize_sale,
)
from utils import audit, data_manager, resolve_data_manager


def register_agent_tools(mcp: FastMCP):
    """Register all agent-related tools with the MCP server"""

    @mcp.tool()
    def get_all_agents() -> str:
        """Get all real estate agent profiles"""
        agents = resolve_data_manager(data_manager).get_all_agents()
        if is_web_safe_mode():
            identity = get_caller_identity()
            agents = cap_results(
                [sanitize_agent(a, caller=identity) for a in agents],
                max_query_results(),
            )
        return json.dumps(agents, indent=2)

    @mcp.tool()
    def get_agent_details(agent_id: str) -> str:
        """Get detailed information about a specific agent by ID"""
        agent = resolve_data_manager(data_manager).get_agent_by_id(agent_id)
        if agent:
            if is_web_safe_mode():
                identity = get_caller_identity()
                agent = sanitize_agent(agent, caller=identity)
            return json.dumps(agent, indent=2)
        return f"Agent with ID {agent_id} not found"

    @mcp.tool()
    def search_agents(query: str) -> str:
        """Search agents by name, specialization, or expertise area"""
        results = resolve_data_manager(data_manager).search_agents(query)
        if is_web_safe_mode():
            identity = get_caller_identity()
            results = cap_results(
                [sanitize_agent(a, caller=identity) for a in results],
                max_query_results(),
            )
        return json.dumps(
            {"query": query, "results_count": len(results), "agents": results}, indent=2
        )

    @mcp.tool()
    def get_agent_properties(agent_id: str) -> str:
        """Get all properties handled by a specific agent"""
        dm = resolve_data_manager(data_manager)
        properties = dm.get_properties_by_agent(agent_id)
        agent = dm.get_agent_by_id(agent_id)
        if is_web_safe_mode():
            properties = cap_results(
                [sanitize_property(p) for p in properties], max_query_results()
            )

        return json.dumps(
            {
                "agent_id": agent_id,
                "agent_name": agent.get("name", "Unknown") if agent else "Unknown",
                "properties_count": len(properties),
                "properties": properties,
            },
            indent=2,
        )

    @mcp.tool()
    def get_agent_sales(agent_id: str) -> str:
        """Get recent sales by a specific agent"""
        dm = resolve_data_manager(data_manager)
        sales = dm.get_sales_by_agent(agent_id)
        agent = dm.get_agent_by_id(agent_id)
        if is_web_safe_mode():
            identity = get_caller_identity()
            sale_role: CallerRole = (
                identity.role
                if identity.can_access_agent_clients(agent_id)
                else "public"
            )
            sales = cap_results(
                [sanitize_sale(s, role=sale_role) for s in sales],
                max_query_results(),
            )

        return json.dumps(
            {
                "agent_id": agent_id,
                "agent_name": agent.get("name", "Unknown") if agent else "Unknown",
                "sales_count": len(sales),
                "sales": sales,
            },
            indent=2,
        )

    @mcp.tool()
    def get_agent_clients(agent_id: str = "") -> str:
        """Get all clients for a specific agent (role-scoped in web-safe mode)."""
        dm = resolve_data_manager(data_manager)
        if not is_web_safe_mode():
            clients = dm.get_clients_by_agent(agent_id)
            agent = dm.get_agent_by_id(agent_id)
            return json.dumps(
                {
                    "agent_id": agent_id,
                    "agent_name": agent.get("name", "Unknown") if agent else "Unknown",
                    "clients_count": len(clients),
                    "clients": clients,
                },
                indent=2,
            )

        identity = get_caller_identity()
        audit(
            "get_agent_clients",
            requested_agent_id=agent_id,
            role=identity.role,
            caller_agent_id=identity.agent_id,
        )
        if identity.role == "public":
            return json.dumps(
                {
                    "error": (
                        "Unauthorized: client lists require authenticated agent "
                        "or admin role."
                    )
                },
                indent=2,
            )
        if identity.is_agent():
            target_id = agent_id.strip() or (identity.agent_id or "")
            if target_id != identity.agent_id:
                return json.dumps(
                    {"error": "Forbidden: agents can only view their own clients."},
                    indent=2,
                )
        elif identity.is_admin():
            target_id = agent_id.strip()
        else:
            return json.dumps({"error": "Unauthorized."}, indent=2)

        clients = (
            dm.get_clients_by_agent(target_id) if target_id else dm.get_all_clients()
        )
        sanitized_clients = cap_results(
            [sanitize_client(c) for c in clients], max_query_results()
        )
        agent = dm.get_agent_by_id(target_id) if target_id else None
        return json.dumps(
            {
                "agent_id": target_id or "ALL",
                "agent_name": agent.get("name", "Unknown") if agent else "ALL",
                "clients_count": len(sanitized_clients),
                "clients": sanitized_clients,
            },
            indent=2,
        )

    @mcp.tool()
    def get_agent_dashboard(agent_id: str) -> str:
        """Get dashboard for an agent (clients included only for owner/admin)."""
        dm = resolve_data_manager(data_manager)
        agent = dm.get_agent_by_id(agent_id)
        if not agent:
            return f"Agent with ID {agent_id} not found"

        dashboard = build_agent_dashboard_payload(
            agent_id=agent_id,
            agent=agent,
            properties=dm.get_properties_by_agent(agent_id),
            clients=dm.get_clients_by_agent(agent_id),
            sales=dm.get_sales_by_agent(agent_id),
        )
        return json.dumps(dashboard, indent=2)
