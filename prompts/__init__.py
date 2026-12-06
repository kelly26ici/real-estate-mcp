"""
Central prompt registration for the Real Estate MCP Server

This module imports and registers all prompt categories with the MCP server.
Provides a single entry point for prompt initialization.
"""

from mcp.server.fastmcp import FastMCP

from feature_flags import is_category_enabled

from .agent_prompts import register_agent_prompts
from .client_prompts import register_client_prompts
from .finance_prompts import register_finance_prompts
from .market_prompts import register_market_prompts
from .property_prompts import register_property_prompts


def register_all_prompts(mcp: FastMCP):
    """
    Register enabled prompt templates with the MCP server.

    Categories follow ``feature_flags.is_category_enabled`` so disabling a
    domain suppresses its matching workflow prompt templates as well.
    """

    if is_category_enabled("property"):
        register_property_prompts(mcp)
    if is_category_enabled("client"):
        register_client_prompts(mcp)
    if is_category_enabled("market"):
        register_market_prompts(mcp)
    if is_category_enabled("agent"):
        register_agent_prompts(mcp)
    if is_category_enabled("mortgage") or is_category_enabled("valuation"):
        register_finance_prompts(mcp)


# Export the main registration function
__all__ = ["register_all_prompts"]
