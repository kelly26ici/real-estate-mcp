"""Reusable, project-agnostic read-only PostgreSQL / Supabase backend.

Maps arbitrary PostgreSQL tables or views to the MCP data interface via
``REALESTATE_MCP_PG_CONFIG`` (a JSON file path or inline JSON string). Every
mapped identifier is strictly validated, ``SELECT *`` is never issued, all
filters use parameterized ``%s`` bindings, and every session runs in
``default_transaction_read_only=on`` mode.
"""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from feature_flags import max_query_results
from sanitizers import (
    ALLOWED_CLIENT_FIELDS,
    INTERNAL_AGENT_FIELDS,
    INTERNAL_SALE_FIELDS,
    PUBLIC_PROPERTY_FIELDS,
)

logger = logging.getLogger("real_estate_mcp.db_backend")

_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$")

AREA_FIELDS = frozenset(
    {
        "name",
        "description",
        "median_home_price",
        "price_per_sqft",
        "market_trend",
        "population",
        "average_income",
        "school_rating",
        "walk_score",
        "highlights",
        "zip_codes",
        "demographics",
    }
)

MARKET_FIELDS = frozenset({"section", "area", "data"})
AMENITY_FIELDS = frozenset({"category", "area", "name", "rating", "details"})

DOMAIN_ALLOWLISTS: Dict[str, frozenset[str]] = {
    "properties": PUBLIC_PROPERTY_FIELDS,
    "agents": INTERNAL_AGENT_FIELDS,
    "clients": ALLOWED_CLIENT_FIELDS,
    "sales": INTERNAL_SALE_FIELDS,
    "areas": AREA_FIELDS,
    "market": MARKET_FIELDS,
    "amenities": AMENITY_FIELDS,
}

DEFAULT_PG_MAPPING: Dict[str, Dict[str, Any]] = {
    "properties": {
        "table": "public_listings",
        "columns": {k: k for k in sorted(PUBLIC_PROPERTY_FIELDS)},
    },
    "agents": {
        "table": "public_agents",
        "columns": {k: k for k in sorted(INTERNAL_AGENT_FIELDS)},
    },
    "clients": {
        "table": "public_clients",
        "columns": {k: k for k in sorted(ALLOWED_CLIENT_FIELDS)},
    },
    "sales": {
        "table": "public_recent_sales",
        "columns": {k: k for k in sorted(INTERNAL_SALE_FIELDS)},
    },
}


class DatabaseBackendError(RuntimeError):
    """Sanitized database failure that never leaks DSNs, credentials, or SQL."""


def validate_identifier(ident: str) -> str:
    """Validate a SQL table or column identifier against ``_IDENT_RE``."""
    cleaned = ident.strip()
    if not _IDENT_RE.match(cleaned):
        raise ValueError(f"Unsafe SQL identifier: {ident!r}")
    return cleaned


def quote_identifier(ident: str) -> str:
    """Safely double-quote a validated identifier (supports ``schema.table``)."""
    validated = validate_identifier(ident)
    return ".".join(f'"{part}"' for part in validated.split("."))


def load_pg_mapping(raw_config: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Load per-project PostgreSQL table/column mapping config."""
    raw = (
        raw_config
        if raw_config is not None
        else os.environ.get("REALESTATE_MCP_PG_CONFIG", "").strip()
    )
    if not raw:
        return dict(DEFAULT_PG_MAPPING)

    if raw.startswith("{"):
        parsed = json.loads(raw)
    else:
        parsed = json.loads(Path(raw).read_text(encoding="utf-8"))

    if not isinstance(parsed, dict):
        raise ValueError("REALESTATE_MCP_PG_CONFIG must decode to a JSON object.")
    return parsed


def _parse_json_like(value: Any) -> Any:
    if isinstance(value, str):
        stripped = value.strip()
        if (stripped.startswith("[") and stripped.endswith("]")) or (
            stripped.startswith("{") and stripped.endswith("}")
        ):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                return value
    return value


class _DomainConfig:
    """Validated table, column mapping, and static equality filters for a domain."""

    def __init__(self, domain: str, raw_cfg: Mapping[str, Any]) -> None:
        self.domain = domain
        table = raw_cfg.get("table")
        if not isinstance(table, str) or not table.strip():
            raise ValueError(f"Domain {domain!r} requires a non-empty 'table' string.")
        self.table_sql = quote_identifier(table)

        allowed = DOMAIN_ALLOWLISTS[domain]
        raw_cols = raw_cfg.get("columns")
        if not isinstance(raw_cols, Mapping) or not raw_cols:
            raise ValueError(f"Domain {domain!r} requires a non-empty 'columns' map.")

        self.columns: Dict[str, str] = {}
        for std_key, db_col in raw_cols.items():
            if std_key not in allowed:
                continue
            if not isinstance(db_col, str) or not db_col.strip():
                raise ValueError(
                    f"Invalid column mapping for {domain}.{std_key}: {db_col!r}"
                )
            validate_identifier(db_col)
            self.columns[std_key] = db_col.strip()

        if not self.columns:
            raise ValueError(
                f"Domain {domain!r} has no allowlisted columns after filtering."
            )

        raw_filters = raw_cfg.get("filters") or {}
        if not isinstance(raw_filters, Mapping):
            raise ValueError(f"Domain {domain!r} 'filters' must be a mapping.")
        self.static_filters: List[Tuple[str, Any]] = []
        for col_or_key, value in raw_filters.items():
            if not isinstance(col_or_key, str) or not col_or_key.strip():
                raise ValueError(f"Invalid filter key for {domain}: {col_or_key!r}")
            db_col_name = self.columns.get(col_or_key) or col_or_key
            validate_identifier(db_col_name)
            self.static_filters.append((quote_identifier(db_col_name), value))

    def select_clause(self) -> str:
        """Return ``"db_col" AS "std_key"`` list for mapped allowlisted columns."""
        parts = [
            f"{quote_identifier(db_col)} AS {quote_identifier(std_key)}"
            for std_key, db_col in self.columns.items()
        ]
        return ", ".join(parts)

    def db_col(self, std_key: str) -> Optional[str]:
        col = self.columns.get(std_key)
        return quote_identifier(col) if col else None

    def base_where(self) -> Tuple[List[str], List[Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        for col_sql, val in self.static_filters:
            if val is None:
                clauses.append(f"{col_sql} IS NULL")
            else:
                clauses.append(f"{col_sql} = %s")
                params.append(val)
        return clauses, params


class PostgresDataManager:
    """Read-only, schema-configurable PostgreSQL / Supabase data manager."""

    def __init__(
        self,
        database_url: Optional[str] = None,
        mapping: Optional[Mapping[str, Any]] = None,
        *,
        pool: Any = None,
        timeout_ms: Optional[int] = None,
    ) -> None:
        self._database_url = (
            database_url
            if database_url is not None
            else os.environ.get("DATABASE_URL", "").strip()
        )
        raw_mapping = dict(mapping) if mapping is not None else load_pg_mapping()
        self._domains: Dict[str, _DomainConfig] = {}
        for domain in DOMAIN_ALLOWLISTS:
            cfg = raw_mapping.get(domain)
            if isinstance(cfg, Mapping):
                self._domains[domain] = _DomainConfig(domain, cfg)

        self._pool = pool
        raw_timeout = os.environ.get("REALESTATE_MCP_PG_TIMEOUT_MS", "5000")
        self._timeout_ms = timeout_ms if timeout_ms is not None else int(raw_timeout)

    def _get_pool(self) -> Any:
        if self._pool is not None:
            return self._pool
        if not self._database_url:
            raise DatabaseBackendError("Database connection is not configured.")

        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool

        max_size = max(1, int(os.environ.get("REALESTATE_MCP_PG_POOL_MAX", "5")))
        options = (
            f"-c default_transaction_read_only=on "
            f"-c statement_timeout={int(self._timeout_ms)}"
        )
        self._pool = ConnectionPool(
            conninfo=self._database_url,
            min_size=1,
            max_size=max_size,
            kwargs={"options": options, "row_factory": dict_row},
            open=True,
        )
        return self._pool

    def _query_rows(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        try:
            pool = self._get_pool()
            with pool.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(sql, tuple(params))
                    rows = cur.fetchall()
        except DatabaseBackendError:
            raise
        except Exception:
            logger.exception("PostgreSQL query failed")
            raise DatabaseBackendError("Database query unavailable.")

        results: List[Dict[str, Any]] = []
        for row in rows:
            normalized = {k: _parse_json_like(v) for k, v in dict(row).items()}
            results.append(normalized)
        return results

    def _query_scalar_int(self, sql: str, params: Sequence[Any] = ()) -> int:
        rows = self._query_rows(sql, params)
        if not rows:
            return 0
        first_val = next(iter(rows[0].values()), 0)
        return int(first_val or 0)

    def _effective_limit(self, explicit_limit: Optional[int] = None) -> int:
        configured = max_query_results() or 500
        if explicit_limit is not None:
            return max(1, min(explicit_limit, configured))
        return configured

    def _select_domain(
        self,
        domain: str,
        extra_clauses: Iterable[str] = (),
        extra_params: Sequence[Any] = (),
        *,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        cfg = self._domains.get(domain)
        if cfg is None:
            return []
        clauses, params = cfg.base_where()
        clauses.extend(extra_clauses)
        params.extend(extra_params)

        sql = f"SELECT {cfg.select_clause()} FROM {cfg.table_sql}"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        row_limit = self._effective_limit(limit)
        sql += " LIMIT %s"
        params.append(row_limit)
        return self._query_rows(sql, params)

    def refresh_data(self) -> None:
        """Refresh backend metadata (PostgreSQL queries are live; no-op)."""
        return None

    def stats(self) -> Dict[str, int]:
        """Return row counts for configured domains (0 if unavailable)."""
        mapping = {
            "properties": "properties",
            "agents": "agents",
            "clients": "clients",
            "recent_sales": "sales",
            "areas": "areas",
        }
        counts: Dict[str, int] = {}
        for stat_key, domain in mapping.items():
            cfg = self._domains.get(domain)
            if cfg is None:
                counts[stat_key] = 0
                continue
            clauses, params = cfg.base_where()
            sql = f"SELECT COUNT(*) AS cnt FROM {cfg.table_sql}"
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            try:
                counts[stat_key] = self._query_scalar_int(sql, params)
            except DatabaseBackendError:
                counts[stat_key] = 0
        return counts

    # Compatibility attributes accessed by system/area tools when present
    @property
    def properties(self) -> Dict[str, Any]:
        return {"active_listings": self.get_all_properties()}

    @property
    def agents(self) -> Dict[str, Any]:
        return {"agents": self.get_all_agents()}

    @property
    def clients(self) -> Dict[str, Any]:
        return {"clients": self.get_all_clients()}

    @property
    def transactions(self) -> Dict[str, Any]:
        return {"recent_sales": self.get_recent_sales()}

    @property
    def areas(self) -> Dict[str, Any]:
        return {"areas": self.get_all_areas()}

    @property
    def market(self) -> Dict[str, Any]:
        if "market" not in self._domains:
            return {}
        rows = self._select_domain("market")
        payload: Dict[str, Any] = {}
        for row in rows:
            section = row.get("section")
            area = row.get("area")
            data = row.get("data")
            if section == "area_performance" and area:
                payload.setdefault("area_performance", {})[area] = data
            elif section:
                payload[section] = data
        return payload

    @property
    def amenities(self) -> Dict[str, Any]:
        if "amenities" not in self._domains:
            return {}
        rows = self._select_domain("amenities")
        grouped: Dict[str, Any] = {}
        for row in rows:
            cat = row.get("category") or "general"
            grouped.setdefault(cat, []).append(row)
        return grouped

    # Property operations
    def get_all_properties(self) -> List[Dict[str, Any]]:
        return self._select_domain("properties")

    def get_property_by_id(self, property_id: str) -> Optional[Dict[str, Any]]:
        cfg = self._domains.get("properties")
        if cfg is None or not cfg.db_col("id"):
            return None
        col = cfg.db_col("id")
        rows = self._select_domain(
            "properties", [f"{col} = %s"], [property_id], limit=1
        )
        return rows[0] if rows else None

    def filter_properties(self, filters: Any) -> List[Dict[str, Any]]:
        cfg = self._domains.get("properties")
        if cfg is None:
            return []

        clauses: List[str] = []
        params: List[Any] = []

        numeric_ops = [
            ("min_price", "price", ">="),
            ("max_price", "price", "<="),
            ("min_bedrooms", "bedrooms", ">="),
            ("max_bedrooms", "bedrooms", "<="),
            ("min_bathrooms", "bathrooms", ">="),
            ("max_bathrooms", "bathrooms", "<="),
            ("min_sqft", "square_feet", ">="),
            ("max_sqft", "square_feet", "<="),
        ]
        for attr, std_key, op in numeric_ops:
            val = getattr(filters, attr, None)
            col = cfg.db_col(std_key)
            if val is not None and col:
                clauses.append(f"{col} {op} %s")
                params.append(val)

        if getattr(filters, "areas", None) and cfg.db_col("area"):
            area_col = cfg.db_col("area")
            lowered = [a.strip().lower() for a in filters.areas if a and a.strip()]
            if lowered:
                placeholders = ", ".join(["%s"] * len(lowered))
                clauses.append(f"LOWER({area_col}) IN ({placeholders})")
                params.extend(lowered)

        if getattr(filters, "property_types", None) and cfg.db_col("property_type"):
            ptype_col = cfg.db_col("property_type")
            lowered_types = [
                t.strip().lower() for t in filters.property_types if t and t.strip()
            ]
            if lowered_types:
                placeholders = ", ".join(["%s"] * len(lowered_types))
                clauses.append(f"LOWER({ptype_col}) IN ({placeholders})")
                params.extend(lowered_types)

        req_features = getattr(filters, "features", None)
        if req_features:
            features_col = cfg.db_col("features")
            if not features_col:
                return []

            # Filter in PostgreSQL before LIMIT. Filtering after _select_domain()
            # could miss matches beyond the first page of rows.
            for feature in req_features:
                escaped = (
                    str(feature)
                    .replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                clauses.append(
                    f"CAST({features_col} AS TEXT) ILIKE %s ESCAPE E'\\\\'"
                )
                params.append(f"%{escaped}%")

        return self._select_domain("properties", clauses, params)

    def search_properties(self, query: str) -> List[Dict[str, Any]]:
        cfg = self._domains.get("properties")
        if cfg is None:
            return []
        search_keys = (
            "address",
            "description",
            "area",
            "features",
            "property_type",
            "style",
        )
        or_clauses: List[str] = []
        params: List[Any] = []
        pattern = f"%{query}%"
        for key in search_keys:
            col = cfg.db_col(key)
            if col:
                or_clauses.append(f"CAST({col} AS TEXT) ILIKE %s")
                params.append(pattern)
        if not or_clauses:
            return []
        return self._select_domain(
            "properties", ["(" + " OR ".join(or_clauses) + ")"], params
        )

    def get_properties_by_agent(self, agent_id: str) -> List[Dict[str, Any]]:
        cfg = self._domains.get("properties")
        if cfg is None or not cfg.db_col("agent_id"):
            return []
        col = cfg.db_col("agent_id")
        return self._select_domain("properties", [f"{col} = %s"], [agent_id])

    def get_properties_by_area(self, area: str) -> List[Dict[str, Any]]:
        cfg = self._domains.get("properties")
        if cfg is None or not cfg.db_col("area"):
            return []
        col = cfg.db_col("area")
        return self._select_domain("properties", [f"LOWER({col}) = LOWER(%s)"], [area])

    # Agent operations
    def get_all_agents(self) -> List[Dict[str, Any]]:
        return self._select_domain("agents")

    def get_agent_by_id(self, agent_id: str) -> Optional[Dict[str, Any]]:
        cfg = self._domains.get("agents")
        if cfg is None or not cfg.db_col("id"):
            return None
        col = cfg.db_col("id")
        rows = self._select_domain("agents", [f"{col} = %s"], [agent_id], limit=1)
        return rows[0] if rows else None

    def search_agents(self, query: str) -> List[Dict[str, Any]]:
        cfg = self._domains.get("agents")
        if cfg is None:
            return []
        or_clauses: List[str] = []
        params: List[Any] = []
        pattern = f"%{query}%"
        for key in ("name", "specializations", "expertise_areas", "bio"):
            col = cfg.db_col(key)
            if col:
                or_clauses.append(f"CAST({col} AS TEXT) ILIKE %s")
                params.append(pattern)
        if not or_clauses:
            return []
        return self._select_domain(
            "agents", ["(" + " OR ".join(or_clauses) + ")"], params
        )

    def get_agent_performance(self, agent_id: str) -> Dict[str, Any]:
        agent = self.get_agent_by_id(agent_id)
        if not agent:
            return {}
        properties = self.get_properties_by_agent(agent_id)
        recent_sales = agent.get("recent_sales") or []
        days = [s.get("days_on_market", 0) for s in recent_sales]
        return {
            "agent_id": agent_id,
            "name": agent.get("name"),
            "active_listings": len(properties),
            "recent_sales_count": len(recent_sales),
            "avg_days_on_market": sum(days) / len(days) if days else 0,
            "total_sales_volume": sum(s.get("sale_price", 0) for s in recent_sales),
            "specializations": agent.get("specializations", []),
        }

    # Client operations
    def get_all_clients(self) -> List[Dict[str, Any]]:
        return self._select_domain("clients")

    def get_client_by_id(self, client_id: str) -> Optional[Dict[str, Any]]:
        cfg = self._domains.get("clients")
        if cfg is None or not cfg.db_col("id"):
            return None
        col = cfg.db_col("id")
        rows = self._select_domain("clients", [f"{col} = %s"], [client_id], limit=1)
        return rows[0] if rows else None

    def get_clients_by_agent(self, agent_id: str) -> List[Dict[str, Any]]:
        cfg = self._domains.get("clients")
        if cfg is None or not cfg.db_col("agent_id"):
            return []
        col = cfg.db_col("agent_id")
        return self._select_domain("clients", [f"{col} = %s"], [agent_id])

    def match_clients_to_properties(self, client_id: str) -> List[Dict[str, Any]]:
        from utils import PropertyFilter

        client = self.get_client_by_id(client_id)
        if not client or client.get("type") != "Buyer":
            return []
        prefs = client.get("preferences") or {}
        budget = prefs.get("budget_range") or {}
        ptype = prefs.get("property_type")
        filters = PropertyFilter(
            min_price=budget.get("min"),
            max_price=budget.get("max"),
            areas=prefs.get("desired_areas"),
            property_types=[ptype] if isinstance(ptype, str) and ptype else None,
        )
        return self.filter_properties(filters)

    # Sales operations
    def get_recent_sales(self) -> List[Dict[str, Any]]:
        return self._select_domain("sales")

    def get_sales_by_area(self, area: str) -> List[Dict[str, Any]]:
        cfg = self._domains.get("sales")
        if cfg is None or not cfg.db_col("area"):
            return []
        col = cfg.db_col("area")
        return self._select_domain("sales", [f"LOWER({col}) = LOWER(%s)"], [area])

    def get_sales_by_agent(self, agent_id: str) -> List[Dict[str, Any]]:
        cfg = self._domains.get("sales")
        if cfg is None or not cfg.db_col("agent_id"):
            return []
        col = cfg.db_col("agent_id")
        return self._select_domain("sales", [f"{col} = %s"], [agent_id])

    def calculate_market_trends(self, area: Optional[str] = None) -> Dict[str, Any]:
        sales = self.get_sales_by_area(area) if area else self.get_recent_sales()
        if not sales:
            return {}
        total = len(sales)
        return {
            "total_sales": total,
            "average_sale_price": sum(s.get("sale_price", 0) for s in sales) / total,
            "average_days_on_market": (
                sum(s.get("days_on_market", 0) for s in sales) / total
            ),
            "average_price_per_sqft": (
                sum(s.get("price_per_sqft", 0) for s in sales) / total
            ),
            "area": area or "All Areas",
        }

    # Area & market operations (optional domains in Postgres)
    def get_all_areas(self) -> List[Dict[str, Any]]:
        return self._select_domain("areas")

    def get_area_info(self, area_name: str) -> Optional[Dict[str, Any]]:
        cfg = self._domains.get("areas")
        if cfg is None or not cfg.db_col("name"):
            return None
        col = cfg.db_col("name")
        rows = self._select_domain(
            "areas", [f"LOWER({col}) = LOWER(%s)"], [area_name], limit=1
        )
        return rows[0] if rows else None

    def get_city_overview(self) -> Dict[str, Any]:
        return self.market.get("city_overview", {})

    def get_schools_by_area(self, area: str) -> List[Dict[str, Any]]:
        cfg = self._domains.get("amenities")
        if cfg is None or not cfg.db_col("category"):
            return []
        cat_col = cfg.db_col("category")
        area_col = cfg.db_col("area")
        clauses = [f"LOWER({cat_col}) = 'schools'"]
        params: List[Any] = []
        if area_col:
            clauses.append(f"LOWER({area_col}) = LOWER(%s)")
            params.append(area)
        return self._select_domain("amenities", clauses, params)

    def get_amenities_by_type(self, amenity_type: str) -> Any:
        return self.amenities.get(amenity_type, {})

    def get_area_amenities(self, area: str) -> Dict[str, Any]:
        cfg = self._domains.get("amenities")
        if cfg is None or not cfg.db_col("area"):
            return {}
        area_col = cfg.db_col("area")
        rows = self._select_domain(
            "amenities", [f"LOWER({area_col}) = LOWER(%s)"], [area]
        )
        grouped: Dict[str, Any] = {}
        for row in rows:
            cat = row.get("category") or "general"
            grouped.setdefault(cat, []).append(row)
        return grouped

    def get_market_overview(self) -> Dict[str, Any]:
        return self.market.get("market_overview", {})

    def get_area_market_data(self, area: str) -> Optional[Dict[str, Any]]:
        return self.market.get("area_performance", {}).get(area)

    def get_price_analytics(self) -> Dict[str, Any]:
        return self.market.get("price_analytics", {})

    def get_investment_opportunities(self) -> Dict[str, Any]:
        return self.market.get("investment_opportunities", {})

    def compare_areas(self, areas: List[str]) -> Dict[str, Any]:
        perf = self.market.get("area_performance", {})
        return {area: perf[area] for area in areas if area in perf}

    def get_comprehensive_area_report(self, area: str) -> Dict[str, Any]:
        return {
            "area_info": self.get_area_info(area),
            "market_data": self.get_area_market_data(area),
            "active_properties": self.get_properties_by_area(area),
            "recent_sales": self.get_sales_by_area(area),
            "amenities": self.get_area_amenities(area),
            "market_trends": self.calculate_market_trends(area),
        }

    def get_agent_dashboard(self, agent_id: str) -> Dict[str, Any]:
        agent = self.get_agent_by_id(agent_id)
        if not agent:
            return {}
        return {
            "agent_info": agent,
            "performance": self.get_agent_performance(agent_id),
            "active_listings": self.get_properties_by_agent(agent_id),
            "clients": self.get_clients_by_agent(agent_id),
            "recent_sales": self.get_sales_by_agent(agent_id),
        }

    def get_property_insights(self, property_id: str) -> Dict[str, Any]:
        prop = self.get_property_by_id(property_id)
        if not prop:
            return {}
        area = prop.get("area", "")
        return {
            "property": prop,
            "agent": self.get_agent_by_id(prop.get("agent_id", "")),
            "area_info": self.get_area_info(area),
            "area_market_data": self.get_area_market_data(area),
            "comparable_sales": self.get_sales_by_area(area),
            "area_amenities": self.get_area_amenities(area),
        }


def get_allowed_fields_for_domain(domain: str) -> Set[str]:
    """Return allowed standard field names for ``domain``."""
    return set(DOMAIN_ALLOWLISTS[domain])
