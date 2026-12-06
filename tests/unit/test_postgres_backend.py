"""Unit tests for the reusable project-agnostic PostgreSQL backend."""

from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any, Dict, List, Tuple

import pytest

import utils
from auth_context import CallerIdentity, caller_identity_context
from db_backend import (
    DatabaseBackendError,
    PostgresDataManager,
    load_pg_mapping,
    quote_identifier,
    validate_identifier,
)
from main import create_server
from tests.conftest import call_tool_json
from utils import PropertyFilter


class _FakeCursor:
    def __init__(self, handler) -> None:
        self._handler = handler
        self._rows: List[Dict[str, Any]] = []

    def __enter__(self) -> "_FakeCursor":
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> None:
        self._rows = self._handler(sql, params)

    def fetchall(self) -> List[Dict[str, Any]]:
        return self._rows


class _FakeConn:
    def __init__(self, handler) -> None:
        self._handler = handler

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self._handler)


class _FakePool:
    def __init__(self, handler) -> None:
        self.queries: List[Tuple[str, Tuple[Any, ...]]] = []
        self._handler = handler

    @contextmanager
    def connection(self):
        def _wrapped(sql: str, params: Tuple[Any, ...]):
            self.queries.append((sql, params))
            return self._handler(sql, params)

        yield _FakeConn(_wrapped)


class TestIdentifierAndMappingValidation:
    def test_valid_and_invalid_identifiers(self):
        assert validate_identifier("listings") == "listings"
        assert quote_identifier("public.my_listings") == '"public"."my_listings"'

        for bad in [
            "listings; DROP TABLE users;--",
            "*",
            "public.*",
            "bad col",
            'col"name',
            "1starts_with_digit",
        ]:
            with pytest.raises(ValueError):
                validate_identifier(bad)

    def test_load_pg_mapping_inline_and_file(self, tmp_path, monkeypatch):
        inline = json.dumps(
            {
                "properties": {
                    "table": "app.homes",
                    "columns": {"id": "home_id", "price": "asking_price"},
                }
            }
        )
        monkeypatch.setenv("REALESTATE_MCP_PG_CONFIG", inline)
        loaded = load_pg_mapping()
        assert loaded["properties"]["table"] == "app.homes"

        cfg_file = tmp_path / "mapping.json"
        cfg_file.write_text(inline, encoding="utf-8")
        monkeypatch.setenv("REALESTATE_MCP_PG_CONFIG", str(cfg_file))
        loaded_file = load_pg_mapping()
        assert loaded_file["properties"]["columns"]["price"] == "asking_price"


class TestPostgresDataManager:
    def test_custom_schema_mapping_never_selects_star_or_unallowlisted(self):
        mapping = {
            "properties": {
                "table": "custom.homes",
                "filters": {"status": "Active"},
                "columns": {
                    "id": "home_id",
                    "address": "street",
                    "price": "asking_price",
                    "bedrooms": "beds",
                    "area": "district",
                    "features": "amenities_json",
                    "agent_id": "owner_agent_id",
                    "status": "listing_state",
                    "secret_seller_ssn": "seller_ssn",
                },
            }
        }

        def handler(sql: str, params: Tuple[Any, ...]):
            assert "SELECT *" not in sql
            assert "secret_seller_ssn" not in sql
            assert "seller_ssn" not in sql
            assert '"custom"."homes"' in sql
            return [
                {
                    "id": "H1",
                    "address": "10 Sunset Blvd",
                    "price": 550000,
                    "bedrooms": 3,
                    "area": "Westside",
                    "features": '["Pool", "Solar"]',
                    "agent_id": "A1",
                    "status": "Active",
                }
            ]

        pool = _FakePool(handler)
        dm = PostgresDataManager(mapping=mapping, pool=pool)
        results = dm.filter_properties(
            PropertyFilter(min_price=400000, max_price=600000, areas=["Westside"])
        )
        assert len(results) == 1
        assert results[0]["features"] == ["Pool", "Solar"]

        executed_sql, executed_params = pool.queries[-1]
        assert '"listing_state" = %s' in executed_sql
        assert '"asking_price" >= %s' in executed_sql
        assert '"asking_price" <= %s' in executed_sql
        assert 'LOWER("district") IN (%s)' in executed_sql
        assert "LIMIT %s" in executed_sql
        assert executed_params == ("Active", 400000, 600000, "westside", 500)

    def test_feature_filters_run_before_limit_and_escape_like_values(
        self, monkeypatch
    ):
        monkeypatch.setenv("REALESTATE_MCP_MAX_RESULTS", "1")
        mapping = {
            "properties": {
                "table": "homes",
                "columns": {
                    "id": "id",
                    "features": "amenities_json",
                },
            }
        }

        def handler(sql: str, params: Tuple[Any, ...]):
            assert sql.count("ILIKE %s") == 2
            assert sql.count("ESCAPE E'\\\\'") == 2
            assert "LIMIT %s" in sql
            assert params == ("%Pool\\%%", "%Garden\\_\\\\%", 1)
            return [
                {
                    "id": "H1",
                    "features": ["Pool%", "Garden_\\\\"],
                }
            ]

        pool = _FakePool(handler)
        dm = PostgresDataManager(mapping=mapping, pool=pool)
        results = dm.filter_properties(
            PropertyFilter(features=["Pool%", "Garden_\\"])
        )

        assert [row["id"] for row in results] == ["H1"]
        assert len(pool.queries) == 1

    def test_feature_filter_without_mapped_column_returns_no_results(self):
        mapping = {
            "properties": {
                "table": "homes",
                "columns": {"id": "id"},
            }
        }
        pool = _FakePool(lambda sql, params: [])
        dm = PostgresDataManager(mapping=mapping, pool=pool)

        assert dm.filter_properties(PropertyFilter(features=["Pool"])) == []
        assert pool.queries == []

    def test_unconfigured_optional_domains_return_empty_cleanly(self):
        mapping = {
            "properties": {
                "table": "homes",
                "columns": {"id": "id", "address": "address"},
            }
        }
        pool = _FakePool(lambda sql, params: [])
        dm = PostgresDataManager(mapping=mapping, pool=pool)
        assert dm.get_all_agents() == []
        assert dm.get_all_clients() == []
        assert dm.get_recent_sales() == []
        assert dm.get_all_areas() == []
        assert dm.get_market_overview() == {}
        assert dm.get_area_amenities("Downtown") == {}
        assert dm.calculate_market_trends() == {}

    def test_database_errors_are_redacted_and_stats_safe(self):
        mapping = {
            "properties": {
                "table": "homes",
                "columns": {"id": "id"},
            }
        }

        def failing_handler(sql: str, params: Tuple[Any, ...]):
            raise RuntimeError(
                "FATAL: password authentication failed for postgresql://secret:pw@db"
            )

        pool = _FakePool(failing_handler)
        dm = PostgresDataManager(mapping=mapping, pool=pool)
        with pytest.raises(DatabaseBackendError) as exc_info:
            dm.get_all_properties()
        assert "postgresql://" not in str(exc_info.value)
        assert "secret" not in str(exc_info.value)
        assert str(exc_info.value) == "Database query unavailable."

        # Startup stats degrades gracefully to 0 instead of crashing import.
        assert dm.stats()["properties"] == 0

    async def test_tools_use_postgres_backend_with_role_scoping(self, monkeypatch):
        mapping = {
            "properties": {
                "table": "listings",
                "columns": {
                    "id": "id",
                    "address": "address",
                    "area": "area",
                    "price": "price",
                    "square_feet": "sqft",
                    "agent_id": "agent_id",
                },
            },
            "clients": {
                "table": "clients",
                "columns": {
                    "id": "id",
                    "name": "name",
                    "type": "type",
                    "status": "status",
                    "agent_id": "agent_id",
                },
            },
            "sales": {
                "table": "recent_sales",
                "columns": {
                    "id": "id",
                    "area": "area",
                    "sale_price": "sale_price",
                    "square_feet": "sqft",
                    "price_per_sqft": "ppsf",
                },
            },
        }

        def handler(sql: str, params: Tuple[Any, ...]):
            if "COUNT(*)" in sql:
                return [{"cnt": 1}]
            if 'FROM "listings"' in sql:
                return [
                    {
                        "id": "PG1",
                        "address": "99 Postgres Way",
                        "area": "Midtown",
                        "price": 450000,
                        "square_feet": 1800,
                        "agent_id": "AGENT001",
                    }
                ]
            if 'FROM "clients"' in sql:
                return [
                    {
                        "id": "C1",
                        "name": "Alice",
                        "type": "Buyer",
                        "status": "Active",
                        "agent_id": "AGENT001",
                    }
                ]
            if 'FROM "recent_sales"' in sql:
                return [
                    {
                        "id": "S1",
                        "area": "Midtown",
                        "sale_price": 460000,
                        "square_feet": 1840,
                        "price_per_sqft": 250,
                    }
                ]
            return []

        pg_dm = PostgresDataManager(mapping=mapping, pool=_FakePool(handler))
        monkeypatch.setenv("DATA_BACKEND", "postgres")
        monkeypatch.setenv("REALESTATE_MCP_WEB_SAFE", "true")
        monkeypatch.setattr(utils, "get_data_manager", lambda: pg_dm)
        # Patch local imports bound inside tool modules to pick up fake pg_dm.
        monkeypatch.setattr(
            "tools.property_tools.resolve_data_manager", lambda _: pg_dm
        )
        monkeypatch.setattr("tools.client_tools.resolve_data_manager", lambda _: pg_dm)
        monkeypatch.setattr("tools.valuation_tools.get_data_manager", lambda: pg_dm)

        server = create_server()
        with caller_identity_context(CallerIdentity(role="public")):
            search_res = await call_tool_json(
                server, "search_properties", {"query": "Postgres"}
            )
            assert search_res["results_count"] == 1
            assert search_res["properties"][0]["id"] == "PG1"

            val_res = await call_tool_json(
                server, "estimate_property_value", {"property_id": "PG1"}
            )
            assert val_res["estimated_value"] == 450000.0

        with caller_identity_context(CallerIdentity(role="agent", agent_id="AGENT001")):
            summary = await call_tool_json(server, "get_agent_client_summary", {})
            assert summary["agent_id"] == "AGENT001"
            assert summary["total_clients"] == 1

    def test_invalid_data_backend_raises(self, monkeypatch):
        monkeypatch.setenv("DATA_BACKEND", "mongodb")
        utils.get_data_manager.cache_clear()
        with pytest.raises(ValueError, match="Unsupported DATA_BACKEND"):
            utils.get_data_manager()
        monkeypatch.delenv("DATA_BACKEND", raising=False)
        utils.get_data_manager.cache_clear()
