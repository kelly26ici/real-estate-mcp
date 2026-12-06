"""Category-level feature flags for Real Estate MCP Server tool groups.

Every tool category is enabled by default. Set the corresponding
``REALESTATE_MCP_ENABLE_*`` environment variable to ``false`` to disable an
entire category (its tools and matching resources will not be registered).

When ``REALESTATE_MCP_WEB_SAFE=true``, unsafe local-disk and SQLite-write
categories (``document``, ``analysis_queue``) are forcibly disabled so website
deployments never read/write arbitrary server files or shared local SQLite jobs.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional

TOOL_CATEGORIES: Dict[str, str] = {
    "property": "REALESTATE_MCP_ENABLE_PROPERTY",
    "agent": "REALESTATE_MCP_ENABLE_AGENT",
    "market": "REALESTATE_MCP_ENABLE_MARKET",
    "client": "REALESTATE_MCP_ENABLE_CLIENT",
    "area": "REALESTATE_MCP_ENABLE_AREA",
    "mortgage": "REALESTATE_MCP_ENABLE_MORTGAGE",
    "valuation": "REALESTATE_MCP_ENABLE_VALUATION",
    "document": "REALESTATE_MCP_ENABLE_DOCUMENT",
    "analysis_queue": "REALESTATE_MCP_ENABLE_ANALYSIS_QUEUE",
    "integrations": "REALESTATE_MCP_ENABLE_INTEGRATIONS",
    "system": "REALESTATE_MCP_ENABLE_SYSTEM",
}

WEB_SAFE_BLOCKED_CATEGORIES = frozenset({"document", "analysis_queue"})
DEFAULT_WEB_SAFE_MAX_RESULTS = 25


def _bool_env(name: str, default: bool = True) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def is_web_safe_mode() -> bool:
    """Return whether web-safe role-scoped hardening is enabled."""
    return _bool_env("REALESTATE_MCP_WEB_SAFE", default=False)


def max_query_results() -> Optional[int]:
    """Return optional max-row cap for list/search tools.

    Defaults to ``25`` in web-safe mode and ``None`` (uncapped) otherwise,
    overridable via ``REALESTATE_MCP_MAX_RESULTS``.
    """
    raw = os.environ.get("REALESTATE_MCP_MAX_RESULTS")
    if raw is not None and raw.strip():
        try:
            parsed = int(raw.strip())
            return max(1, parsed)
        except ValueError:
            pass
    if is_web_safe_mode():
        return DEFAULT_WEB_SAFE_MAX_RESULTS
    return None


def is_category_enabled(category: str) -> bool:
    """Return whether a tool category is enabled."""

    env_name = TOOL_CATEGORIES.get(category)
    if env_name is None:
        raise KeyError(f"Unknown tool category: {category}")
    if is_web_safe_mode() and category in WEB_SAFE_BLOCKED_CATEGORIES:
        return False
    return _bool_env(env_name, default=True)


def enabled_categories() -> Dict[str, bool]:
    """Return the enabled/disabled state of every tool category."""

    return {category: is_category_enabled(category) for category in TOOL_CATEGORIES}


def disabled_categories() -> List[str]:
    """Return names of categories that are currently disabled."""

    return [name for name, enabled in enabled_categories().items() if not enabled]
