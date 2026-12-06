"""Integration tests for web-safe mode and role-scoped access control."""

from __future__ import annotations

import json

import httpx

from auth_context import CallerIdentity, caller_identity_context, mint_auth_token
from main import build_http_app, create_server
from tests.conftest import call_tool_json, read_resource_json


class TestWebSafeRegistration:
    async def test_blocks_disk_and_queue_tools_and_client_prompts(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_WEB_SAFE", "true")
        server = create_server()
        tool_names = {t.name for t in await server.list_tools()}
        prompt_names = {p.name for p in await server.list_prompts()}

        # Disk/SQLite write tools must never be registered in web-safe mode.
        assert "ingest_listing_document" not in tool_names
        assert "export_property_report" not in tool_names
        assert "queue_property_analysis" not in tool_names
        assert "list_analysis_jobs" not in tool_names

        # Public & role-gated domain tools remain available.
        assert "search_properties" in tool_names
        assert "get_all_agents" in tool_names
        assert "get_agent_client_summary" in tool_names
        assert "lookup_live_zestimate" in tool_names
        assert "calculate_mortgage_payment" in tool_names

        # Client prompts stay registered when client category is enabled, or vanish if disabled.
        assert "property_analysis_prompt" in prompt_names

        monkeypatch.setenv("REALESTATE_MCP_ENABLE_CLIENT", "false")
        server_no_client = create_server()
        no_client_prompts = {p.name for p in await server_no_client.list_prompts()}
        assert "client_matching_prompt" not in no_client_prompts


class TestRoleScopedAccess:
    async def test_public_visitor_sees_public_agents_without_client_pii(
        self, monkeypatch
    ):
        monkeypatch.setenv("REALESTATE_MCP_WEB_SAFE", "true")
        server = create_server()

        with caller_identity_context(CallerIdentity(role="public")):
            agents = await call_tool_json(server, "get_all_agents", {})
            assert isinstance(agents, list) and len(agents) > 0
            assert "client_testimonials" not in agents[0]

            dashboard = await call_tool_json(
                server, "get_agent_dashboard", {"agent_id": "AGENT001"}
            )
            assert "agent_info" in dashboard
            assert "clients" not in dashboard
            assert "total_clients" not in dashboard["performance_metrics"]

            insights = await call_tool_json(
                server, "get_property_insights", {"property_id": "PROP001"}
            )
            assert "client_testimonials" not in insights["listing_agent"]
            for sale in insights["comparable_sales"]["sales"]:
                assert "notes" not in sale
                assert "concessions" not in sale

            # Client and system endpoints must deny public callers.
            for tool_name, args in [
                ("get_all_clients", {}),
                ("get_client_details", {"client_id": "CLIENT001"}),
                ("match_client_preferences", {"client_id": "CLIENT001"}),
                ("get_agent_clients", {"agent_id": "AGENT001"}),
                ("get_agent_client_summary", {}),
                ("get_server_info", {}),
                ("get_data_summary", {}),
            ]:
                resp = await call_tool_json(server, tool_name, args)
                assert "error" in resp
                assert "Unauthorized" in resp["error"]

            cfg = await read_resource_json(server, "realestate://server-config")
            assert "Unauthorized" in cfg["error"]

            cli_res = await read_resource_json(
                server, "realestate://client/CLIENT001/matches"
            )
            assert "Unauthorized" in cli_res["error"]

    async def test_agent_scoped_strictly_to_own_clients(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_WEB_SAFE", "true")
        server = create_server()

        with caller_identity_context(CallerIdentity(role="agent", agent_id="AGENT001")):
            summary = await call_tool_json(server, "get_agent_client_summary", {})
            assert summary["agent_id"] == "AGENT001"
            assert summary["total_clients"] == 3
            assert summary["by_type"]["Buyer"] == 1
            assert summary["by_type"]["Seller"] == 2

            # Cross-agent summary query must be forbidden.
            forbidden_summary = await call_tool_json(
                server, "get_agent_client_summary", {"agent_id": "AGENT002"}
            )
            assert "Forbidden" in forbidden_summary["error"]

            own_clients = await call_tool_json(server, "get_agent_clients", {})
            assert own_clients["agent_id"] == "AGENT001"
            assert own_clients["clients_count"] == 3
            assert all(c["agent_id"] == "AGENT001" for c in own_clients["clients"])

            # Cross-agent client list must be forbidden.
            other_clients = await call_tool_json(
                server, "get_agent_clients", {"agent_id": "AGENT002"}
            )
            assert "Forbidden" in other_clients["error"]

            # Can read own client, cannot read AGENT002's client.
            own_detail = await call_tool_json(
                server, "get_client_details", {"client_id": "CLIENT001"}
            )
            assert own_detail["id"] == "CLIENT001"

            denied_detail = await call_tool_json(
                server, "get_client_details", {"client_id": "CLIENT002"}
            )
            assert "error" in denied_detail

            own_dash = await call_tool_json(
                server, "get_agent_dashboard", {"agent_id": "AGENT001"}
            )
            assert own_dash["performance_metrics"]["total_clients"] == 3
            assert len(own_dash["clients"]) == 3
            assert "client_testimonials" in own_dash["agent_info"]

            other_dash = await call_tool_json(
                server, "get_agent_dashboard", {"agent_id": "AGENT002"}
            )
            assert "clients" not in other_dash
            assert "client_testimonials" not in other_dash["agent_info"]

            # Endpoint-level checks for owner-only testimonials across agent tools/resources.
            all_agents = await call_tool_json(server, "get_all_agents", {})
            by_id = {a["id"]: a for a in all_agents}
            assert "client_testimonials" in by_id["AGENT001"]
            assert "client_testimonials" not in by_id["AGENT002"]

            own_detail_agent = await call_tool_json(
                server, "get_agent_details", {"agent_id": "AGENT001"}
            )
            other_detail_agent = await call_tool_json(
                server, "get_agent_details", {"agent_id": "AGENT002"}
            )
            assert "client_testimonials" in own_detail_agent
            assert "client_testimonials" not in other_detail_agent

            searched = await call_tool_json(
                server, "search_agents", {"query": "Riverside"}
            )
            searched_by_id = {a["id"]: a for a in searched["agents"]}
            assert "client_testimonials" in searched_by_id["AGENT001"]
            assert "client_testimonials" not in searched_by_id["AGENT002"]

            all_agents_res = await read_resource_json(server, "realestate://all-agents")
            res_by_id = {a["id"]: a for a in all_agents_res}
            assert "client_testimonials" in res_by_id["AGENT001"]
            assert "client_testimonials" not in res_by_id["AGENT002"]

            other_dash_res = await read_resource_json(
                server, "realestate://agent/AGENT002/dashboard"
            )
            assert "client_testimonials" not in other_dash_res["agent_info"]
            assert "clients" not in other_dash_res

            sys_resp = await call_tool_json(server, "get_server_info", {})
            assert "Unauthorized" in sys_resp["error"]

    async def test_admin_can_access_all_summaries_and_config(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_WEB_SAFE", "true")
        server = create_server()

        with caller_identity_context(CallerIdentity(role="admin")):
            all_summary = await call_tool_json(server, "get_agent_client_summary", {})
            assert all_summary["agent_id"] == "ALL"
            assert all_summary["total_clients"] == 6

            agent2_summary = await call_tool_json(
                server, "get_agent_client_summary", {"agent_id": "AGENT002"}
            )
            assert agent2_summary["total_clients"] == 2

            info = await call_tool_json(server, "get_server_info", {})
            assert info["server"] == "Real Estate MCP Server"

            cfg = await read_resource_json(server, "realestate://server-config")
            assert "enabled_categories" in cfg

            admin_agents = await call_tool_json(server, "get_all_agents", {})
            assert all("client_testimonials" in a for a in admin_agents)

    async def test_max_results_cap_and_deep_analysis_web_safe(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_WEB_SAFE", "true")
        monkeypatch.setenv("REALESTATE_MCP_MAX_RESULTS", "2")
        server = create_server()

        with caller_identity_context(CallerIdentity(role="public")):
            props = await call_tool_json(server, "get_all_properties", {})
            assert len(props) <= 2

            deep = await call_tool_json(
                server, "deep_analyze_property", {"property_id": "PROP001"}
            )
            assert deep["llm_reasoning"] is None
            assert "Web-safe mode" in deep["note"]


class TestHttpTransportAuthWrapper:
    async def test_streamable_http_rejects_bad_token(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_WEB_SAFE", "true")
        monkeypatch.setenv("REALESTATE_MCP_AUTH_SECRET", "http-test-secret")
        server = create_server()
        app = build_http_app(server, "streamable-http")

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            bad = await client.post(
                "/mcp",
                headers={"Authorization": "Bearer tampered.token"},
                content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            )
            assert bad.status_code == 401

        valid_token = mint_auth_token("agent", "AGENT001", secret="http-test-secret")
        assert isinstance(valid_token, str) and "." in valid_token
