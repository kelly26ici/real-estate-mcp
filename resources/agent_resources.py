"""
Agent resources for the Real Estate MCP Server
"""

import json

from mcp.server.fastmcp import FastMCP

from auth_context import get_caller_identity
from feature_flags import is_web_safe_mode, max_query_results
from sanitizers import build_agent_dashboard_payload, cap_results, sanitize_agent
from utils import data_manager, resolve_data_manager


def register_agent_resources(mcp: FastMCP):
    """Register all agent-related resources with the MCP server"""

    @mcp.resource("realestate://all-agents")
    def get_all_agents_resource() -> str:
        """Complete listing of all real estate agents"""
        agents = resolve_data_manager(data_manager).get_all_agents()
        if is_web_safe_mode():
            identity = get_caller_identity()
            agents = cap_results(
                [sanitize_agent(a, role=identity.role) for a in agents],
                max_query_results(),
            )
        return json.dumps(agents, indent=2)

    @mcp.resource("realestate://agent/{agent_id}/dashboard")
    def get_agent_dashboard_resource(agent_id: str) -> str:
        """Agent dashboard with performance metrics and listings"""
        dm = resolve_data_manager(data_manager)
        agent = dm.get_agent_by_id(agent_id)
        if not agent:
            return json.dumps(
                {"error": f"Agent with ID {agent_id} not found"}, indent=2
            )

        dashboard = build_agent_dashboard_payload(
            agent_id=agent_id,
            agent=agent,
            properties=dm.get_properties_by_agent(agent_id),
            clients=dm.get_clients_by_agent(agent_id),
            sales=dm.get_sales_by_agent(agent_id),
        )
        return json.dumps(dashboard, indent=2)
