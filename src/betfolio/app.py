from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.datastructures import FormData
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.templating import Jinja2Templates

from betfolio.auth import AuthError, AuthService
from betfolio.auth_middleware import BetfolioAuthMiddleware, LMStashOriginAuthMiddleware
from betfolio.config import Settings, load_settings
from betfolio.db import Database
from betfolio.domain import BetfolioError, BetfolioService, NotFoundError, ValidationError
from betfolio.mcp_assets import register_asset_tools
from betfolio.mcp_auth import (
    MCP_READ_META,
    MCP_WRITE_ANNOTATIONS,
    MCP_WRITE_META,
    require_mcp_write_scope,
)
from betfolio.mcp_build_sessions import register_build_session_tools
from betfolio.mcp_guidance import with_next_action
from betfolio.mcp_playbooks import register_playbook_tools
from betfolio.mcp_read_tools import register_read_tools
from betfolio.mcp_recommendations import register_recommendation_tools
from betfolio.security import CsrfMiddleware, SecurityHeadersMiddleware, csrf_context
from betfolio.web_assets import register_asset_routes
from betfolio.web_auth import register_auth_routes
from betfolio.web_build_logs import register_build_log_routes
from betfolio.web_build_sessions import register_build_session_routes
from betfolio.web_flywheel import register_flywheel_routes
from betfolio.web_playbooks import register_playbook_routes
from betfolio.web_public import register_public_routes
from betfolio.web_recommendations import register_recommendation_routes

PACKAGE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=PACKAGE_DIR / "templates", context_processors=[csrf_context])


def create_service(database_path: Path | str) -> BetfolioService:
    db = Database(database_path)
    db.bootstrap()
    return BetfolioService(db)


def create_mcp_server(service: BetfolioService) -> FastMCP:
    mcp = FastMCP("Betfolio")

    @mcp.resource("betfolio://today", meta=MCP_READ_META)
    def today_resource() -> str:
        """Read Betfolio's prioritized action queue."""
        return json.dumps({"items": service.today()}, default=str)

    @mcp.resource("betfolio://bets", meta=MCP_READ_META)
    def bets_resource() -> str:
        """Read all portfolio bets."""
        return json.dumps({"bets": service.list_bets()}, default=str)

    @mcp.resource("betfolio://bets/{slug}", meta=MCP_READ_META)
    def bet_resource(slug: str) -> str:
        """Read one bet with current evidence and gate status."""
        return json.dumps(service.bet_context(slug), default=str)

    @mcp.resource("betfolio://playbooks", meta=MCP_READ_META)
    def playbooks_resource() -> str:
        """Read seeded and user-created distribution playbooks."""
        return json.dumps({"playbooks": service.list_playbooks()}, default=str)

    @mcp.resource("betfolio://assets", meta=MCP_READ_META)
    def assets_resource() -> str:
        """Read reusable portfolio assets."""
        return json.dumps(service.asset_library(), default=str)

    @mcp.resource("betfolio://assets/{slug}", meta=MCP_READ_META)
    def asset_resource(slug: str) -> str:
        """Read one reusable portfolio asset."""
        return json.dumps(service.get_asset(slug), default=str)

    @mcp.resource("betfolio://tags", meta=MCP_READ_META)
    def tags_resource() -> str:
        """Read reusable audience and channel taxonomy tags."""
        return json.dumps({"tags": service.taxonomy()}, default=str)

    @mcp.resource("betfolio://flywheel", meta=MCP_READ_META)
    def flywheel_resource() -> str:
        """Read reusable portfolio learning across bets."""
        return json.dumps(service.flywheel(), default=str)

    register_read_tools(mcp, service)

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def create_bet(name: str, slug: str | None = None) -> dict[str, Any]:
        """Create a new portfolio bet."""
        return _tool_result(
            lambda: _with_active_hypothesis(service, service.create_bet(name=name, slug=slug)),
            "Bet created.",
            "Fill audience, pain, price, and one concrete next marketing action.",
        )

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def update_bet(slug: str, fields: dict[str, Any]) -> dict[str, Any]:
        """Update evidence fields for a bet."""
        return _tool_result(
            lambda: _with_active_hypothesis(service, service.update_bet(slug, **fields)),
            "Bet updated.",
            "Log the next exposure or signal that proves this update.",
        )

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def advance_stage(slug: str, stage: str) -> dict[str, Any]:
        """Advance a bet stage if gate requirements pass."""
        return _tool_result(
            lambda: service.advance_stage(slug, stage),
            "Stage advanced.",
            "Check the new stage gate and choose the next marketing action.",
        )

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def log_exposure(
        slug: str,
        channel: str,
        audience: str = "",
        reference: str = "",
        notes: str = "",
        count: int = 1,
        audience_tags: list[str] | None = None,
        channel_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Log a distribution exposure for a bet."""
        return _tool_result(
            lambda: service.log_exposure(
                slug=slug,
                channel=channel,
                audience=audience,
                reference=reference,
                notes=notes,
                count=count,
                audience_tags=audience_tags,
                channel_tags=channel_tags,
            ),
            "Exposure logged.",
            "Record any reply, signup, preorder, revenue, or market signal from this exposure.",
        )

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def record_signal(
        slug: str,
        kind: str,
        source: str = "",
        notes: str = "",
        value: str = "",
        weight: str | None = None,
        audience_tags: list[str] | None = None,
        channel_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Record user, revenue, or market signal for a bet."""
        return _tool_result(
            lambda: service.record_signal(
                slug=slug,
                kind=kind,
                source=source,
                notes=notes,
                value=value,
                weight=weight,
                audience_tags=audience_tags,
                channel_tags=channel_tags,
            ),
            "Signal recorded.",
            "Update the bet with the next marketing action this signal justifies.",
        )

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def create_tag(kind: str, name: str) -> dict[str, Any]:
        """Create or reuse one audience or channel taxonomy tag."""
        return _tool_result(
            lambda: service.create_tag(kind, name),
            "Tag ready.",
            "Attach this tag to a bet, asset, playbook, exposure, or signal.",
        )

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def set_hypothesis_tags(
        slug: str,
        audience_tags: list[str] | None = None,
        channel_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Replace audience/channel tags on the active hypothesis."""
        return _tool_result(
            lambda: service.set_hypothesis_tags(
                slug=slug,
                audience_tags=audience_tags,
                channel_tags=channel_tags,
            ),
            "Hypothesis tags updated.",
            "Use matching flywheel recommendations before inventing a new channel move.",
        )

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def pivot_bet(
        slug: str,
        pivot_reason: str,
        outcome: str = "",
        fields: dict[str, Any] | None = None,
        audience_tags: list[str] | None = None,
        channel_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Archive the active hypothesis and start a new one."""
        pivot_fields = fields.copy() if fields else {}
        if audience_tags is not None:
            pivot_fields["audience_tags"] = audience_tags
        if channel_tags is not None:
            pivot_fields["channel_tags"] = channel_tags
        return _tool_result(
            lambda: service.pivot_bet(
                slug=slug,
                pivot_reason=pivot_reason,
                outcome=outcome,
                **pivot_fields,
            ),
            "Bet pivoted.",
            "Define the new buyer, pain, offer, and first marketing action for this hypothesis.",
        )

    @mcp.tool(meta=MCP_WRITE_META, annotations=MCP_WRITE_ANNOTATIONS)
    def decide_bet(slug: str, decision_type: str, reason: str) -> dict[str, Any]:
        """Record a portfolio decision for a bet."""
        return _tool_result(
            lambda: service.decide_bet(slug, decision_type, reason),
            "Decision recorded.",
            "Review the portfolio for the next active bet needing distribution.",
        )

    register_playbook_tools(mcp, service, _tool_result)
    register_asset_tools(mcp, service, _tool_result)
    register_build_session_tools(mcp, service, _tool_result)
    register_recommendation_tools(mcp, service, _tool_result)

    @mcp.prompt
    def weekly_retro() -> str:
        """Review distribution avoidance and stale portfolio decisions."""
        return (
            "Review Betfolio's today queue. Start with neglected marketing, then stale "
            "signals, then decisions due. Ask what distribution action was avoided and "
            "finish with one logged exposure target for each active bet."
        )

    @mcp.prompt
    def launch_plan(slug: str) -> str:
        """Create a launch plan for a specific bet."""
        return (
            f"Create a narrow launch plan for bet `{slug}`. Use the current audience, "
            "price hypothesis, primary channel, and gate status. Prefer actions that "
            "create direct replies, signups, preorders, or revenue."
        )

    @mcp.prompt
    def pricing_review(slug: str) -> str:
        """Review price evidence for a specific bet."""
        return (
            f"Review pricing for bet `{slug}`. Compare the price hypothesis against "
            "exposures and signals. Recommend whether to keep, raise, lower, or test "
            "a sharper offer."
        )

    return mcp


def create_app(settings: Settings | None = None) -> Starlette:
    settings = settings or load_settings()
    service = create_service(settings.database_path)
    auth = AuthService(service.db, settings)
    mcp = create_mcp_server(service)

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(request: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    @mcp.custom_route("/", methods=["GET"])
    async def root(request: Request) -> RedirectResponse:
        return RedirectResponse("/today", status_code=303)

    register_auth_routes(mcp, auth, settings, templates)

    @mcp.custom_route("/today", methods=["GET"])
    async def today(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "today.html",
            {
                "items": service.today(),
                "active": "today",
                "error": request.query_params.get("error"),
            },
        )

    @mcp.custom_route("/bets", methods=["GET"])
    async def bets(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "bets.html",
            {
                "stages": _group_by_stage(service.list_bets()),
                "active": "bets",
                "error": request.query_params.get("error"),
            },
        )

    @mcp.custom_route("/bets", methods=["POST"])
    async def create_bet_route(request: Request) -> RedirectResponse:
        form = await request.form()
        try:
            bet = service.create_bet(name=str(form.get("name", "")), slug=str(form.get("slug", "")))
        except ValidationError as exc:
            return RedirectResponse(f"/bets?error={exc}", status_code=303)
        return RedirectResponse(f"/bets/{bet['slug']}", status_code=303)

    @mcp.custom_route("/bets/{slug}", methods=["GET"])
    async def bet_detail(request: Request) -> HTMLResponse:
        slug = request.path_params["slug"]
        return _detail_response(request, service, slug)

    @mcp.custom_route("/bets/{slug}/update", methods=["POST"])
    async def update_bet_route(request: Request) -> HTMLResponse | RedirectResponse:
        slug = request.path_params["slug"]
        form = await request.form()
        try:
            service.update_bet(slug, **_bet_fields_from_form(form), **_tag_fields_from_form(form))
        except BetfolioError as exc:
            return _detail_response(request, service, slug, error=str(exc))
        return RedirectResponse(f"/bets/{slug}", status_code=303)

    @mcp.custom_route("/bets/{slug}/exposures", methods=["POST"])
    async def exposure_route(request: Request) -> HTMLResponse | RedirectResponse:
        slug = request.path_params["slug"]
        form = await request.form()
        try:
            service.log_exposure(
                slug=slug,
                channel=str(form.get("channel", "")),
                audience=str(form.get("audience", "")),
                reference=str(form.get("reference", "")),
                notes=str(form.get("notes", "")),
                count=int(_form_text(form, "count") or "1"),
                **_tag_fields_from_form(form),
            )
        except BetfolioError as exc:
            return _detail_response(request, service, slug, error=str(exc))
        return RedirectResponse(f"/bets/{slug}", status_code=303)

    @mcp.custom_route("/bets/{slug}/signals", methods=["POST"])
    async def signal_route(request: Request) -> HTMLResponse | RedirectResponse:
        slug = request.path_params["slug"]
        form = await request.form()
        try:
            service.record_signal(
                slug=slug,
                kind=str(form.get("kind", "")),
                source=str(form.get("source", "")),
                notes=str(form.get("notes", "")),
                value=str(form.get("value", "")),
                weight=str(form.get("weight", "")) or None,
                **_tag_fields_from_form(form),
            )
        except BetfolioError as exc:
            return _detail_response(request, service, slug, error=str(exc))
        return RedirectResponse(f"/bets/{slug}", status_code=303)

    @mcp.custom_route("/bets/{slug}/advance", methods=["POST"])
    async def advance_route(request: Request) -> HTMLResponse | RedirectResponse:
        slug = request.path_params["slug"]
        form = await request.form()
        try:
            service.advance_stage(slug, str(form.get("stage", "")))
        except ValidationError as exc:
            missing = f" Missing: {', '.join(exc.missing)}" if exc.missing else ""
            return _detail_response(request, service, slug, error=f"{exc}.{missing}")
        except BetfolioError as exc:
            return _detail_response(request, service, slug, error=str(exc))
        return RedirectResponse(f"/bets/{slug}", status_code=303)

    @mcp.custom_route("/bets/{slug}/pivot", methods=["POST"])
    async def pivot_route(request: Request) -> HTMLResponse | RedirectResponse:
        slug = request.path_params["slug"]
        form = await request.form()
        fields = {**_hypothesis_fields_from_form(form), **_tag_fields_from_form(form)}
        try:
            service.pivot_bet(
                slug=slug,
                pivot_reason=str(form.get("pivot_reason", "")),
                outcome=str(form.get("outcome", "")),
                **fields,
            )
        except ValidationError as exc:
            missing = f" Missing: {', '.join(exc.missing)}" if exc.missing else ""
            return _detail_response(
                request,
                service,
                slug,
                error=f"{exc}.{missing}",
                pivot_form={
                    **fields,
                    "pivot_reason": form.get("pivot_reason", ""),
                    "outcome": form.get("outcome", ""),
                },
            )
        except BetfolioError as exc:
            return _detail_response(request, service, slug, error=str(exc))
        return RedirectResponse(f"/bets/{slug}", status_code=303)

    @mcp.custom_route("/bets/{slug}/decide", methods=["POST"])
    async def decide_route(request: Request) -> HTMLResponse | RedirectResponse:
        slug = request.path_params["slug"]
        form = await request.form()
        try:
            service.decide_bet(
                slug=slug,
                decision_type=str(form.get("decision_type", "")),
                reason=str(form.get("reason", "")),
            )
        except BetfolioError as exc:
            return _detail_response(request, service, slug, error=str(exc))
        return RedirectResponse(f"/bets/{slug}", status_code=303)

    register_playbook_routes(mcp, service, templates, _detail_response)
    register_asset_routes(mcp, service, templates, _detail_response)
    register_build_session_routes(mcp, service, _detail_response)
    register_build_log_routes(mcp, service, _detail_response)
    register_recommendation_routes(mcp, service)
    register_flywheel_routes(mcp, service, templates)
    register_public_routes(mcp, service, templates)

    @mcp.custom_route("/static/styles.css", methods=["GET"])
    async def styles(request: Request) -> FileResponse:
        return FileResponse(PACKAGE_DIR / "static" / "styles.css", media_type="text/css")

    app = mcp.http_app(path=settings.mcp_path)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(BetfolioAuthMiddleware, auth=auth, settings=settings)
    app.add_middleware(
        CsrfMiddleware,
        secret=settings.csrf_secret,
        exclude_path_prefixes=(
            settings.mcp_path.rstrip("/") or "/",
            "/healthz",
            "/oauth/token",
            "/oauth/register",
            "/oauth/revoke",
        ),
    )
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["*"],
            expose_headers=["mcp-session-id"],
        )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    app.add_middleware(LMStashOriginAuthMiddleware, settings=settings)
    app.state.betfolio_service = service
    app.state.betfolio_auth = auth
    app.state.fastmcp = mcp
    return app


def _tool_result(operation: Callable[[], Any], message: str, next_action: str) -> dict[str, Any]:
    try:
        require_mcp_write_scope()
        data = operation()
    except AuthError as exc:
        return with_next_action(
            {"ok": False, "error": str(exc), "missing": ["betfolio.write"]},
            "Reconnect with write access.",
        )
    except ValidationError as exc:
        return with_next_action(
            {"ok": False, "error": str(exc), "missing": exc.missing},
            "Fill the missing evidence.",
        )
    except NotFoundError as exc:
        return with_next_action(
            {"ok": False, "error": str(exc), "missing": ["slug"]},
            "Check the bet slug.",
        )
    return with_next_action({"ok": True, "message": message, "data": data}, next_action)


def _with_active_hypothesis(
    service: BetfolioService,
    bet: dict[str, Any],
) -> dict[str, Any]:
    return {
        "bet": bet,
        "active_hypothesis": service.get_active_hypothesis(bet["slug"]),
    }


def _group_by_stage(bets: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    stages = ["problem", "offer", "price", "exposure", "tiny-build", "launch", "signal", "decision"]
    grouped: dict[str, list[dict[str, Any]]] = {stage: [] for stage in stages}
    for bet in bets:
        grouped.setdefault(bet["stage"], []).append(bet)
    return grouped


def _bet_fields_from_form(form: FormData) -> dict[str, Any]:
    return {
        "name": str(form.get("name", "")),
        "audience": str(form.get("audience", "")),
        "pain": str(form.get("pain", "")),
        "price_hypothesis": str(form.get("price_hypothesis", "")),
        "primary_channel": str(form.get("primary_channel", "")),
        "next_marketing_action": str(form.get("next_marketing_action", "")),
        "next_build_action": str(form.get("next_build_action", "")),
        "build_budget": str(form.get("build_budget", "")),
        "build_spent": str(form.get("build_spent", "")),
        "visibility": str(form.get("visibility", "private")),
    }


def _hypothesis_fields_from_form(form: FormData) -> dict[str, Any]:
    return {
        "audience": str(form.get("audience", "")),
        "pain": str(form.get("pain", "")),
        "price_hypothesis": str(form.get("price_hypothesis", "")),
        "primary_channel": str(form.get("primary_channel", "")),
        "next_marketing_action": str(form.get("next_marketing_action", "")),
        "next_build_action": str(form.get("next_build_action", "")),
    }


def _tag_fields_from_form(form: FormData) -> dict[str, Any]:
    return {
        "audience_tags": str(form.get("audience_tags", "")),
        "channel_tags": str(form.get("channel_tags", "")),
    }


def _form_text(form: FormData, key: str) -> str:
    value = form.get(key, "")
    return value if isinstance(value, str) else ""


def _detail_response(
    request: Request,
    service: BetfolioService,
    slug: str,
    error: str | None = None,
    pivot_form: dict[str, Any] | None = None,
    extract_form: dict[str, Any] | None = None,
    application_form: dict[str, Any] | None = None,
    build_log_form: dict[str, Any] | None = None,
    build_session_form: dict[str, Any] | None = None,
    asset_form: dict[str, Any] | None = None,
) -> HTMLResponse:
    context = service.bet_context(slug)
    return templates.TemplateResponse(
        request,
        "detail.html",
        {
            **context,
            "playbooks": service.list_playbooks(),
            "active": "bets",
            "error": error or request.query_params.get("error"),
            "pivot_form": pivot_form or {},
            "extract_form": extract_form or {},
            "application_form": application_form or {},
            "build_log_form": build_log_form or {},
            "build_session_form": build_session_form or {},
            "asset_form": asset_form or {},
        },
    )
