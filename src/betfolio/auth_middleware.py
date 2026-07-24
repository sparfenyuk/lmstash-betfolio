from __future__ import annotations

import base64
import hashlib
import secrets
from collections.abc import Awaitable, Callable
from urllib.parse import quote

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.types import ASGIApp

from betfolio.auth import SESSION_COOKIE_NAME, AuthService, user_context
from betfolio.config import Settings
from betfolio.mcp_auth import mcp_scope_context


class LMStashOriginAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp, *, settings: Settings) -> None:
        super().__init__(app)
        self.settings = settings

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if not self.settings.origin_token or not _is_mcp_path(request.url.path, self.settings):
            return await call_next(request)
        if request.method == "OPTIONS":
            return await call_next(request)
        supplied_token = request.headers.get("x-lmstash-origin-token", "")
        if not secrets.compare_digest(
            supplied_token.encode(),
            self.settings.origin_token.encode(),
        ):
            return Response(status_code=401)
        request.state.lmstash_origin_authenticated = True
        response = await call_next(request)
        if 200 <= response.status_code < 300:
            response.headers["X-LMStash-Origin-Fingerprint"] = _origin_fingerprint(
                self.settings.origin_token
            )
        return response


class BetfolioAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: ASGIApp, *, auth: AuthService, settings: Settings) -> None:
        super().__init__(app)
        self.auth = auth
        self.settings = settings

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if self._is_mcp_request(request):
            return await self._mcp_request(request, call_next)

        if self._skips_session_lookup(request.url.path):
            request.state.user = None
            with user_context(None):
                return await call_next(request)

        user = self.auth.session_user(request.cookies.get(SESSION_COOKIE_NAME))
        request.state.user = user
        if user is None and not self._is_public_path(request.url.path):
            next_path = quote(str(request.url.path))
            if request.url.query:
                next_path = quote(f"{request.url.path}?{request.url.query}")
            return RedirectResponse(f"/login?next={next_path}", status_code=303)

        with user_context(user.id if user else None):
            return await call_next(request)

    async def _mcp_request(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if request.method == "OPTIONS":
            return await call_next(request)
        if getattr(request.state, "lmstash_origin_authenticated", False):
            scopes = _lmstash_oauth_scopes(request, self.settings)
            if scopes is None:
                return Response(status_code=401)
            request.state.user = None
            request.state.oauth_scopes = scopes
            with user_context(None), mcp_scope_context(scopes):
                return await call_next(request)
        if self.settings.trust_mcp_edge_auth:
            request.state.user = None
            request.state.oauth_scopes = self.settings.oauth_scopes
            with user_context(None), mcp_scope_context(self.settings.oauth_scopes):
                return await call_next(request)
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return self._challenge()
        try:
            grant = self.auth.verify_access_token_grant(token, required_scopes=("betfolio.read",))
        except Exception:
            return self._challenge()
        user = grant.user
        request.state.user = user
        request.state.oauth_scopes = grant.scopes
        with user_context(user.id), mcp_scope_context(grant.scopes):
            return await call_next(request)

    def _challenge(self) -> Response:
        metadata_url = f"{self.settings.public_base_url}/.well-known/oauth-protected-resource"
        response = Response(status_code=401)
        response.headers["WWW-Authenticate"] = (
            f'Bearer resource_metadata="{metadata_url}", scope="betfolio.read betfolio.write"'
        )
        return response

    def _is_mcp_request(self, request: Request) -> bool:
        return _is_mcp_path(request.url.path, self.settings)

    def _is_public_path(self, path: str) -> bool:
        if path in {"/login", "/register", "/healthz"}:
            return True
        return path.startswith(
            (
                "/static/",
                "/public/",
                "/u/",
                "/oauth/token",
                "/oauth/register",
                "/oauth/revoke",
                "/.well-known/",
            )
        )

    def _skips_session_lookup(self, path: str) -> bool:
        if path == "/healthz":
            return True
        return path.startswith(
            (
                "/static/",
                "/public/",
                "/u/",
                "/oauth/token",
                "/oauth/register",
                "/oauth/revoke",
                "/.well-known/",
            )
        )


def _is_mcp_path(path: str, settings: Settings) -> bool:
    mcp_path = settings.mcp_path.rstrip("/") or "/"
    return path == mcp_path or path.startswith(f"{mcp_path}/")


def _origin_fingerprint(origin_token: str) -> str:
    digest = hashlib.sha256(origin_token.encode("utf-8")).digest()[:16]
    return f"v1.{base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')}"


def _lmstash_oauth_scopes(request: Request, settings: Settings) -> tuple[str, ...] | None:
    header = request.headers.get("x-lmstash-oauth-scopes", "")
    scopes = tuple(header.split(" "))
    if (
        not header
        or any(not scope for scope in scopes)
        or len(set(scopes)) != len(scopes)
        or any(scope not in settings.oauth_scopes for scope in scopes)
    ):
        return None
    return scopes
