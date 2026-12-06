"""Unit tests for the side-by-side ``compare_properties`` MCP tool."""

from __future__ import annotations

import json
from unittest.mock import Mock, patch

from auth_context import CallerIdentity, caller_identity_context
from tools.property_tools import register_property_tools


def _build_tools():
    mcp = Mock()
    tools = {}

    def mock_tool():
        def decorator(func):
            tools[func.__name__] = func
            return func

        return decorator

    mcp.tool = mock_tool
    register_property_tools(mcp)
    return tools


class TestCompareProperties:
    def test_compares_two_properties_with_metrics_and_features(self, test_data_manager):
        tools = _build_tools()
        with patch("tools.property_tools.data_manager", test_data_manager):
            payload = json.loads(tools["compare_properties"]("TEST001, TEST002"))

        assert payload["compared_count"] == 2
        assert payload["missing_ids"] == []
        assert payload["summary"]["lowest_price"] == 350000
        assert payload["summary"]["highest_price"] == 500000
        assert payload["summary"]["price_spread"] == 150000
        assert payload["summary"]["smallest_sqft"] == 1500
        assert payload["summary"]["largest_sqft"] == 2000
        assert payload["properties"][0]["price_per_sqft"] == 250.0
        assert payload["shared_features"] == []
        assert payload["unique_features_by_id"]["TEST001"] == ["Garage", "Garden"]
        assert payload["unique_features_by_id"]["TEST002"] == ["Gym", "Pool"]

    def test_validates_count_and_missing_ids(self, test_data_manager):
        tools = _build_tools()
        with patch("tools.property_tools.data_manager", test_data_manager):
            too_few = json.loads(tools["compare_properties"]("TEST001"))
            assert "error" in too_few

            too_many = json.loads(tools["compare_properties"]("A,B,C,D,E,F"))
            assert "error" in too_many

            only_one_valid = json.loads(tools["compare_properties"]("TEST001,NOPE"))
            assert "error" in only_one_valid
            assert only_one_valid["missing_ids"] == ["NOPE"]

    def test_web_safe_mode_sanitizes_before_comparing(
        self, monkeypatch, test_data_manager
    ):
        monkeypatch.setenv("REALESTATE_MCP_WEB_SAFE", "true")
        tools = _build_tools()
        props = test_data_manager.get_all_properties()
        props[0]["seller_private_email"] = "secret@example.com"

        with (
            patch("tools.property_tools.data_manager", test_data_manager),
            caller_identity_context(CallerIdentity(role="public")),
        ):
            payload = json.loads(tools["compare_properties"]("TEST001,TEST002"))

        for card in payload["properties"]:
            assert "seller_private_email" not in card
