"""Role-scoped caller identity and signed HTTP token verification.

Provides a tamper-proof ``CallerIdentity`` backed by a ``contextvars.ContextVar``
so MCP tools know whether the current caller is an anonymous website visitor
(``public``), a verified real-estate agent (``agent`` scoped to ``agent_id``),
or an organization administrator (``admin``).

Identity is **never** accepted from LLM tool arguments. Over HTTP transports
(``sse`` / ``streamable-http``), :class:`WebAuthMiddleware` verifies a signed
HMAC-SHA256 bearer token from ``Authorization: Bearer <token>`` or
``X-MCP-Auth: <token>``. Over ``stdio``, identity defaults to ``public`` unless
trusted subprocess environment variables are set.
"""

from __future__ import annotations

import base64
import contextvars
import hashlib
import hmac
import json
import os
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Literal, Mapping, Optional

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from starlette.types import ASGIApp, Receive, Scope, Send

CallerRole = Literal["public", "agent", "admin"]
VALID_ROLES = frozenset({"public", "agent", "admin"})


class AuthTokenError(ValueError):
    """Raised when an auth token is missing, malformed, expired, or invalid."""


@dataclass(frozen=True)
class CallerIdentity:
    """Verified caller role and optional scoped agent identifier."""

    role: CallerRole = "public"
    agent_id: Optional[str] = None

    def is_admin(self) -> bool:
        return self.role == "admin"

    def is_agent(self) -> bool:
        return self.role == "agent" and bool(self.agent_id)

    def can_access_agent_clients(self, agent_id: Optional[str]) -> bool:
        """Return whether the caller may view private clients of ``agent_id``."""
        if self.role == "admin":
            return True
        if self.role == "agent" and self.agent_id:
            return bool(agent_id) and agent_id == self.agent_id
        return False


_identity_var: contextvars.ContextVar[Optional[CallerIdentity]] = (
    contextvars.ContextVar("realestate_caller_identity", default=None)
)


def _auth_secret() -> Optional[str]:
    secret = os.environ.get("REALESTATE_MCP_AUTH_SECRET", "").strip()
    return secret or None


def allow_anonymous_public() -> bool:
    """Whether unauthenticated HTTP requests default to ``role='public'``."""
    raw = os.environ.get("REALESTATE_MCP_ALLOW_ANONYMOUS_PUBLIC")
    if raw is None:
        return True
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def mint_auth_token(
    role: CallerRole,
    agent_id: Optional[str] = None,
    *,
    secret: Optional[str] = None,
    ttl_seconds: int = 3600,
    now: Optional[int] = None,
) -> str:
    """Create a signed HMAC-SHA256 token for backend-to-MCP authentication."""

    if role not in VALID_ROLES:
        raise AuthTokenError(f"Invalid role: {role!r}")
    if role == "agent" and not (agent_id and agent_id.strip()):
        raise AuthTokenError("agent role requires a non-empty agent_id")
    if ttl_seconds <= 0:
        raise AuthTokenError("ttl_seconds must be positive")

    resolved_secret = secret or _auth_secret()
    if not resolved_secret:
        raise AuthTokenError("REALESTATE_MCP_AUTH_SECRET is not configured")

    issued_at = int(time.time()) if now is None else int(now)
    payload = {
        "role": role,
        "agent_id": agent_id.strip() if agent_id else None,
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
    }
    encoded_payload = _b64u_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    sig = hmac.new(
        resolved_secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"{encoded_payload}.{sig}"


def verify_auth_token(
    token: str,
    *,
    secret: Optional[str] = None,
    now: Optional[int] = None,
) -> CallerIdentity:
    """Verify a signed HMAC-SHA256 token and return :class:`CallerIdentity`."""

    resolved_secret = secret or _auth_secret()
    if not resolved_secret:
        raise AuthTokenError("REALESTATE_MCP_AUTH_SECRET is not configured")

    if "." not in token:
        raise AuthTokenError("Malformed token")
    encoded_payload, sig = token.split(".", 1)
    if not encoded_payload or not sig:
        raise AuthTokenError("Malformed token")

    expected_sig = hmac.new(
        resolved_secret.encode("utf-8"),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise AuthTokenError("Invalid token signature")

    try:
        payload = json.loads(_b64u_decode(encoded_payload).decode("utf-8"))
    except Exception as exc:
        raise AuthTokenError("Invalid token payload") from exc

    if not isinstance(payload, dict):
        raise AuthTokenError("Invalid token payload")

    exp = payload.get("exp")
    current_ts = int(time.time()) if now is None else int(now)
    if not isinstance(exp, int) or exp < current_ts:
        raise AuthTokenError("Token expired")

    role = payload.get("role")
    if role not in VALID_ROLES:
        raise AuthTokenError("Invalid role in token")

    agent_id = payload.get("agent_id")
    if agent_id is not None and not isinstance(agent_id, str):
        raise AuthTokenError("Invalid agent_id in token")
    cleaned_agent_id = agent_id.strip() if agent_id else None

    if role == "agent" and not cleaned_agent_id:
        raise AuthTokenError("Agent token missing agent_id")

    return CallerIdentity(role=role, agent_id=cleaned_agent_id)


def _identity_from_env() -> CallerIdentity:
    raw_role = os.environ.get("REALESTATE_MCP_CALLER_ROLE", "public").strip().lower()
    if raw_role not in VALID_ROLES:
        return CallerIdentity(role="public")
    agent_id = os.environ.get("REALESTATE_MCP_CALLER_AGENT_ID", "").strip() or None
    if raw_role == "agent" and not agent_id:
        return CallerIdentity(role="public")
    if raw_role == "agent":
        return CallerIdentity(role="agent", agent_id=agent_id)
    if raw_role == "admin":
        return CallerIdentity(role="admin", agent_id=agent_id)
    return CallerIdentity(role="public")


def _identity_from_access_token(access_token: AccessToken) -> Optional[CallerIdentity]:
    claims: Mapping[str, Any] = getattr(access_token, "claims", None) or {}
    role = claims.get("role")
    if role not in VALID_ROLES:
        return None
    agent_id = claims.get("agent_id")
    cleaned_agent_id = (
        agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None
    )
    if role == "agent" and not cleaned_agent_id:
        return CallerIdentity(role="public")
    return CallerIdentity(role=role, agent_id=cleaned_agent_id)


def get_caller_identity() -> CallerIdentity:
    """Return the verified caller identity for the current request or process."""
    ctx_identity = _identity_var.get()
    if ctx_identity is not None:
        return ctx_identity

    sdk_token = get_access_token()
    if sdk_token is not None:
        parsed = _identity_from_access_token(sdk_token)
        if parsed is not None:
            return parsed

    return _identity_from_env()


@contextmanager
def caller_identity_context(identity: CallerIdentity) -> Iterator[None]:
    """Temporarily bind ``identity`` for the current async/sync execution context."""
    token = _identity_var.set(identity)
    try:
        yield
    finally:
        _identity_var.reset(token)


def _extract_bearer_or_header(headers: list[tuple[bytes, bytes]]) -> Optional[str]:
    auth_val: Optional[str] = None
    mcp_auth_val: Optional[str] = None
    for raw_key, raw_val in headers:
        key = raw_key.decode("latin-1").lower()
        if key == "x-mcp-auth":
            mcp_auth_val = raw_val.decode("latin-1").strip()
        elif key == "authorization":
            auth_val = raw_val.decode("latin-1").strip()

    if mcp_auth_val:
        return mcp_auth_val
    if auth_val and auth_val.lower().startswith("bearer "):
        return auth_val[7:].strip()
    return None


async def _send_unauthorized(send: Send, detail: str) -> None:
    body = json.dumps({"error": "unauthorized", "detail": detail}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"www-authenticate", b'Bearer error="invalid_token"'),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class WebAuthMiddleware:
    """ASGI middleware verifying signed backend tokens for HTTP MCP transports.

    - Valid tokens set both ``_identity_var`` and ``scope["user"]`` (via MCP SDK's
      :class:`AuthenticatedUser` so stateful session ownership is enforced).
    - Invalid/expired tokens always return HTTP 401.
    - Missing tokens fall back to ``CallerIdentity(role="public")`` only when
      ``REALESTATE_MCP_ALLOW_ANONYMOUS_PUBLIC`` is true; otherwise return 401.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        raw_token = _extract_bearer_or_header(headers)

        if raw_token is not None:
            try:
                identity = verify_auth_token(raw_token)
            except AuthTokenError as exc:
                await _send_unauthorized(send, str(exc))
                return

            principal_id = (
                f"{identity.role}:{identity.agent_id}"
                if identity.agent_id
                else identity.role
            )
            access_token = AccessToken(
                token=raw_token,
                client_id=principal_id,
                scopes=[identity.role],
            )
            scope["user"] = AuthenticatedUser(access_token)
        else:
            if not allow_anonymous_public():
                await _send_unauthorized(send, "Authentication required")
                return
            identity = CallerIdentity(role="public")

        with caller_identity_context(identity):
            await self.app(scope, receive, send)
