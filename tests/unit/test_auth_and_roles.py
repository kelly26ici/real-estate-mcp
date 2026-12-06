"""Unit tests for signed caller identity tokens, middleware, and sanitizers."""

from __future__ import annotations

import json
import time

import httpx
import pytest
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.applications import Starlette

from auth_context import (
    AuthTokenError,
    CallerIdentity,
    WebAuthMiddleware,
    caller_identity_context,
    get_caller_identity,
    mint_auth_token,
    verify_auth_token,
)
from sanitizers import (
    cap_results,
    sanitize_agent,
    sanitize_property,
    sanitize_sale,
)


class TestTokenSigning:
    def test_round_trip_agent_token(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_AUTH_SECRET", "super-secret-test-key")
        token = mint_auth_token("agent", "AGENT001", ttl_seconds=120, now=1_000_000)
        identity = verify_auth_token(token, now=1_000_050)
        assert identity == CallerIdentity(role="agent", agent_id="AGENT001")

    def test_round_trip_public_and_admin_tokens(self):
        pub_token = mint_auth_token("public", secret="s3cr3t", now=100)
        adm_token = mint_auth_token("admin", secret="s3cr3t", now=100)
        assert verify_auth_token(pub_token, secret="s3cr3t", now=120) == CallerIdentity(
            role="public", agent_id=None
        )
        assert verify_auth_token(adm_token, secret="s3cr3t", now=120) == CallerIdentity(
            role="admin", agent_id=None
        )

    def test_agent_role_requires_agent_id(self):
        with pytest.raises(AuthTokenError):
            mint_auth_token("agent", None, secret="s3cr3t")

    def test_rejects_expired_tampered_and_bad_tokens(self):
        token = mint_auth_token(
            "agent", "AGENT001", secret="s3cr3t", ttl_seconds=10, now=100
        )
        with pytest.raises(AuthTokenError, match="expired"):
            verify_auth_token(token, secret="s3cr3t", now=200)

        payload_b64, sig = token.split(".")
        tampered = f"{payload_b64}.{sig[:-1]}{'0' if sig[-1] != '0' else '1'}"
        with pytest.raises(AuthTokenError, match="signature"):
            verify_auth_token(tampered, secret="s3cr3t", now=105)

        with pytest.raises(AuthTokenError, match="Malformed"):
            verify_auth_token("not-a-valid-token", secret="s3cr3t", now=105)

    def test_env_fallback_fails_closed_for_invalid_agent_role(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_CALLER_ROLE", "agent")
        monkeypatch.delenv("REALESTATE_MCP_CALLER_AGENT_ID", raising=False)
        assert get_caller_identity() == CallerIdentity(role="public", agent_id=None)

        monkeypatch.setenv("REALESTATE_MCP_CALLER_AGENT_ID", "AGENT002")
        assert get_caller_identity() == CallerIdentity(
            role="agent", agent_id="AGENT002"
        )


class TestWebAuthMiddleware:
    def _make_app(self):
        async def whoami(request):
            identity = get_caller_identity()
            user = request.scope.get("user")
            return JSONResponse(
                {
                    "role": identity.role,
                    "agent_id": identity.agent_id,
                    "has_sdk_user": user is not None,
                    "client_id": getattr(user, "display_name", None),
                }
            )

        return WebAuthMiddleware(Starlette(routes=[Route("/whoami", whoami)]))

    async def test_anonymous_public_default_and_signed_agent_header(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_AUTH_SECRET", "top-secret")
        monkeypatch.setenv("REALESTATE_MCP_ALLOW_ANONYMOUS_PUBLIC", "true")
        app = self._make_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            anon_resp = await client.get("/whoami")
            assert anon_resp.status_code == 200
            assert anon_resp.json() == {
                "role": "public",
                "agent_id": None,
                "has_sdk_user": False,
                "client_id": None,
            }

            agent_token = mint_auth_token("agent", "AGENT001", secret="top-secret")
            agent_resp = await client.get(
                "/whoami", headers={"Authorization": f"Bearer {agent_token}"}
            )
            assert agent_resp.status_code == 200
            assert agent_resp.json() == {
                "role": "agent",
                "agent_id": "AGENT001",
                "has_sdk_user": True,
                "client_id": "agent:AGENT001",
            }

            x_header_resp = await client.get(
                "/whoami", headers={"X-MCP-Auth": agent_token}
            )
            assert x_header_resp.status_code == 200
            assert x_header_resp.json()["agent_id"] == "AGENT001"

            bad_resp = await client.get(
                "/whoami", headers={"Authorization": "Bearer bogus.sig"}
            )
            assert bad_resp.status_code == 401
            assert bad_resp.json()["error"] == "unauthorized"

    async def test_rejects_anonymous_when_disabled(self, monkeypatch):
        monkeypatch.setenv("REALESTATE_MCP_AUTH_SECRET", "top-secret")
        monkeypatch.setenv("REALESTATE_MCP_ALLOW_ANONYMOUS_PUBLIC", "false")
        app = self._make_app()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            resp = await client.get("/whoami")
            assert resp.status_code == 401


class TestSanitizers:
    def test_strips_sensitive_and_unlisted_fields(self):
        prop = {
            "id": "PROP1",
            "address": "123 Main",
            "price": 500000,
            "seller_phone": "555-9999",
            "internal_commission": 0.06,
        }
        cleaned_prop = sanitize_property(prop)
        assert set(cleaned_prop) == {"id", "address", "price"}

        agent = {
            "id": "AGENT001",
            "name": "Sarah",
            "bio": "Top agent",
            "client_testimonials": [
                {"client_name": "Secret Client", "rating": 5, "extra_pii": "x"}
            ],
            "recent_sales": [
                {
                    "address": "100 Main St",
                    "sale_price": 450000,
                    "notes": "Private seller note",
                    "concessions": "$3000",
                    "secret_col": "hidden",
                }
            ],
            "ssn_last4": "1234",
        }
        public_agent = sanitize_agent(agent, role="public")
        assert "client_testimonials" not in public_agent
        assert "ssn_last4" not in public_agent
        assert public_agent["name"] == "Sarah"
        assert public_agent["recent_sales"] == [
            {"address": "100 Main St", "sale_price": 450000}
        ]

        # Non-owning agent cannot view AGENT001's testimonials or internal nested sales.
        other_agent_view = sanitize_agent(
            agent, caller=CallerIdentity(role="agent", agent_id="AGENT002")
        )
        assert "client_testimonials" not in other_agent_view
        assert "notes" not in other_agent_view["recent_sales"][0]

        # Owning agent and admin retain testimonials (with testimonial allowlist) & internal nested sales.
        owner_view = sanitize_agent(
            agent, caller=CallerIdentity(role="agent", agent_id="AGENT001")
        )
        assert owner_view["client_testimonials"] == [
            {"client_name": "Secret Client", "rating": 5}
        ]
        assert owner_view["recent_sales"][0]["notes"] == "Private seller note"
        assert "secret_col" not in owner_view["recent_sales"][0]

        admin_view = sanitize_agent(agent, caller=CallerIdentity(role="admin"))
        assert "client_testimonials" in admin_view
        assert "ssn_last4" not in admin_view

        sale = {
            "id": "SALE001",
            "sale_price": 475000,
            "notes": "Divorce sale",
            "buyer_type": "Cash",
            "concessions": "$5000 credit",
            "financing": "Cash",
        }
        public_sale = sanitize_sale(sale, role="public")
        assert set(public_sale) == {"id", "sale_price"}

    def test_cap_results_and_context_reset(self):
        assert cap_results([1, 2, 3, 4], 2) == [1, 2]
        assert cap_results([1, 2, 3], None) == [1, 2, 3]
        assert get_caller_identity() == CallerIdentity(role="public")
        with caller_identity_context(CallerIdentity(role="admin")):
            assert get_caller_identity().is_admin()
        assert get_caller_identity() == CallerIdentity(role="public")
        assert json.loads(json.dumps({"ts": int(time.time())}))["ts"] > 0
