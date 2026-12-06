"""Strict allowlist field sanitizers for public vs. authenticated callers.

Explicit allowlists guarantee that unexpected or sensitive database columns
(such as seller contact info, internal deal notes, or client PII) are dropped
before tool or resource payloads leave the MCP server.
"""

from __future__ import annotations

from typing import AbstractSet, Any, Dict, List, Mapping, Optional, TypeVar

from auth_context import CallerIdentity, CallerRole, get_caller_identity
from feature_flags import is_web_safe_mode, max_query_results

T = TypeVar("T")

PUBLIC_PROPERTY_FIELDS = frozenset(
    {
        "id",
        "address",
        "city",
        "state",
        "zip_code",
        "area",
        "property_type",
        "style",
        "year_built",
        "price",
        "bedrooms",
        "bathrooms",
        "square_feet",
        "lot_size",
        "description",
        "features",
        "images",
        "agent_id",
        "list_date",
        "status",
        "open_house",
    }
)

PUBLIC_AGENT_FIELDS = frozenset(
    {
        "id",
        "name",
        "title",
        "phone",
        "email",
        "photo",
        "license_number",
        "years_experience",
        "specializations",
        "expertise_areas",
        "certifications",
        "languages",
        "bio",
        "achievements",
        "recent_sales",
    }
)

# For authenticated agent/admin callers, agent profiles may keep testimonials.
INTERNAL_AGENT_FIELDS = PUBLIC_AGENT_FIELDS | frozenset({"client_testimonials"})

PUBLIC_SALE_FIELDS = frozenset(
    {
        "id",
        "property_address",
        "area",
        "property_type",
        "style",
        "bedrooms",
        "bathrooms",
        "square_feet",
        "lot_size",
        "list_price",
        "sale_price",
        "list_date",
        "sale_date",
        "days_on_market",
        "agent_id",
        "price_per_sqft",
    }
)

# For authenticated agent/admin callers, sales can include non-PII transaction terms.
INTERNAL_SALE_FIELDS = PUBLIC_SALE_FIELDS | frozenset(
    {"buyer_type", "financing", "appraisal_value", "concessions", "notes"}
)

# Nested agent summary sales in seed data use `address` instead of `property_address`.
NESTED_AGENT_SALE_EXTRA = frozenset({"address"})
TESTIMONIAL_FIELDS = frozenset({"client_name", "rating", "comment"})

ALLOWED_CLIENT_FIELDS = frozenset(
    {
        "id",
        "name",
        "type",
        "status",
        "contact_info",
        "preferences",
        "property_to_sell",
        "motivation",
        "timeline",
        "financing",
        "agent_id",
        "notes",
        "last_contact",
        "next_follow_up",
        "viewed_properties",
        "listing_status",
    }
)


def sanitize_record(
    record: Mapping[str, Any], allowed_fields: AbstractSet[str]
) -> Dict[str, Any]:
    """Return a shallow copy containing only keys in ``allowed_fields``."""
    return {key: val for key, val in record.items() if key in allowed_fields}


def sanitize_property(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Return only allowlisted public listing fields."""
    return sanitize_record(record, PUBLIC_PROPERTY_FIELDS)


def sanitize_agent(
    record: Mapping[str, Any],
    role: CallerRole = "public",
    *,
    caller: Optional[CallerIdentity] = None,
) -> Dict[str, Any]:
    """Return allowlisted agent profile fields for ``caller`` / ``role``.

    ``client_testimonials`` (which may contain client names) are retained only
    for admins or the owning agent (``agent['id'] == caller.agent_id``).
    Nested ``recent_sales`` entries are recursively sanitized.
    """
    effective_caller = caller or CallerIdentity(role=role)
    is_owner_or_admin = effective_caller.can_access_agent_clients(record.get("id"))
    fields = INTERNAL_AGENT_FIELDS if is_owner_or_admin else PUBLIC_AGENT_FIELDS
    sanitized = sanitize_record(record, fields)

    raw_sales = sanitized.get("recent_sales")
    if isinstance(raw_sales, list):
        nested_sale_role: CallerRole = (
            effective_caller.role if is_owner_or_admin else "public"
        )
        sanitized["recent_sales"] = [
            sanitize_sale(
                item, role=nested_sale_role, extra_fields=NESTED_AGENT_SALE_EXTRA
            )
            for item in raw_sales
            if isinstance(item, Mapping)
        ]

    raw_testimonials = sanitized.get("client_testimonials")
    if isinstance(raw_testimonials, list):
        sanitized["client_testimonials"] = [
            sanitize_record(item, TESTIMONIAL_FIELDS)
            for item in raw_testimonials
            if isinstance(item, Mapping)
        ]

    return sanitized


def sanitize_sale(
    record: Mapping[str, Any],
    role: CallerRole = "public",
    *,
    extra_fields: AbstractSet[str] = frozenset(),
) -> Dict[str, Any]:
    """Return allowlisted recent-sale fields for ``role``.

    Public website visitors receive market metrics only (no internal deal notes,
    buyer types, financing, or concessions).
    """
    base = PUBLIC_SALE_FIELDS if role == "public" else INTERNAL_SALE_FIELDS
    return sanitize_record(record, base | extra_fields)


def sanitize_client(record: Mapping[str, Any]) -> Dict[str, Any]:
    """Return allowlisted customer fields (callers must still enforce role/scope)."""
    return sanitize_record(record, ALLOWED_CLIENT_FIELDS)


def cap_results(items: List[T], limit: Optional[int]) -> List[T]:
    """Slice ``items`` to ``limit`` when a positive cap is configured."""
    if limit is None or limit <= 0:
        return items
    return items[:limit]


def build_agent_dashboard_payload(
    agent_id: str,
    agent: Dict[str, Any],
    properties: List[Dict[str, Any]],
    clients: List[Dict[str, Any]],
    sales: List[Dict[str, Any]],
    identity: Optional[CallerIdentity] = None,
) -> Dict[str, Any]:
    """Format an agent dashboard payload respecting ``is_web_safe_mode()``."""

    recent_sales = agent.get("recent_sales", [])
    total_sales_volume = sum(sale.get("sale_price", 0) for sale in recent_sales)
    avg_days_on_market = (
        sum(sale.get("days_on_market", 0) for sale in recent_sales) / len(recent_sales)
        if recent_sales
        else 0
    )

    if not is_web_safe_mode():
        return {
            "agent_info": agent,
            "performance_metrics": {
                "active_listings": len(properties),
                "total_clients": len(clients),
                "recent_sales_count": len(recent_sales),
                "total_sales_volume": total_sales_volume,
                "avg_days_on_market": avg_days_on_market,
            },
            "active_listings": properties,
            "clients": clients,
            "recent_sales": sales,
        }

    caller = identity or get_caller_identity()
    limit = max_query_results()
    include_clients = caller.can_access_agent_clients(agent_id)
    sale_role: CallerRole = caller.role if include_clients else "public"
    metrics: Dict[str, Any] = {
        "active_listings": len(properties),
        "recent_sales_count": len(recent_sales),
        "total_sales_volume": total_sales_volume,
        "avg_days_on_market": avg_days_on_market,
    }
    dashboard: Dict[str, Any] = {
        "agent_info": sanitize_agent(agent, caller=caller),
        "performance_metrics": metrics,
        "active_listings": cap_results(
            [sanitize_property(p) for p in properties], limit
        ),
        "recent_sales": cap_results(
            [sanitize_sale(s, role=sale_role) for s in sales], limit
        ),
    }
    if include_clients:
        metrics["total_clients"] = len(clients)
        dashboard["clients"] = cap_results([sanitize_client(c) for c in clients], limit)
    return dashboard


def build_property_insights_payload(
    prop: Dict[str, Any],
    agent: Optional[Dict[str, Any]],
    area_info: Optional[Dict[str, Any]],
    area_market: Optional[Dict[str, Any]],
    comparable_sales: List[Dict[str, Any]],
    amenities: Dict[str, Any],
    identity: Optional[CallerIdentity] = None,
) -> Dict[str, Any]:
    """Format property insights payload respecting ``is_web_safe_mode()``."""

    if not is_web_safe_mode():
        return {
            "property": prop,
            "listing_agent": agent,
            "area_context": {
                "area_info": area_info,
                "market_data": area_market,
                "amenities": amenities,
            },
            "comparable_sales": {
                "count": len(comparable_sales),
                "sales": comparable_sales,
            },
        }

    caller = identity or get_caller_identity()
    limit = max_query_results()
    sanitized_sales = cap_results(
        [sanitize_sale(s, role=caller.role) for s in comparable_sales], limit
    )
    return {
        "property": sanitize_property(prop),
        "listing_agent": sanitize_agent(agent, caller=caller) if agent else None,
        "area_context": {
            "area_info": area_info,
            "market_data": area_market,
            "amenities": amenities,
        },
        "comparable_sales": {
            "count": len(sanitized_sales),
            "sales": sanitized_sales,
        },
    }
