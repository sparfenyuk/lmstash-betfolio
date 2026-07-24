from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import StreamingResponse
from starlette.testclient import TestClient

from betfolio.app import create_app
from betfolio.auth_middleware import LMStashOriginAuthMiddleware, _origin_fingerprint
from betfolio.config import Settings, load_settings
from betfolio.db import Database
from betfolio.security import CSRF_COOKIE_NAME, CSRF_FORM_FIELD
from tests.helpers import CsrfTestClient


def test_csrf_token_renders_and_valid_post_succeeds(web_app) -> None:
    client = CsrfTestClient(web_app)

    page = client.get("/bets")
    created = client.post(
        "/bets",
        data={"name": "Protected Bet", "slug": ""},
        follow_redirects=False,
    )

    assert page.status_code == 200
    assert CSRF_COOKIE_NAME in client.cookies
    assert f'name="{CSRF_FORM_FIELD}"' in page.text
    assert created.status_code == 303


def test_csrf_rejects_missing_token(web_app) -> None:
    client = TestClient(web_app)

    response = client.post(
        "/bets",
        data={"name": "Forged Bet", "slug": ""},
        follow_redirects=False,
    )

    assert response.status_code == 403
    assert "CSRF token is invalid" in response.text
    assert web_app.state.betfolio_service.list_bets() == []


def test_security_headers_are_applied(web_app) -> None:
    response = TestClient(web_app).get("/today")

    assert response.headers["content-security-policy"] == (
        "default-src 'self'; base-uri 'self'; form-action 'self'"
    )
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "same-origin"
    assert response.headers["permissions-policy"] == "camera=(), microphone=(), geolocation=()"


def test_trusted_host_rejects_unexpected_host(web_app) -> None:
    response = TestClient(web_app).get("/today", headers={"host": "evil.example"})

    assert response.status_code == 400


def test_healthz_returns_minimal_status_without_csrf_cookie(web_app) -> None:
    client = TestClient(web_app)

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.text == "ok"
    assert CSRF_COOKIE_NAME not in client.cookies


def test_lmstash_provider_host_passes_health(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("LMSTASH_ALLOWED_HOSTS", '["lmstash.com","provider.example"]')
    monkeypatch.setenv("LMSTASH_PUBLIC_URL", "https://lmstash.com/apps/example/mcp")
    monkeypatch.setenv("LMSTASH_ORIGIN_TOKEN", "A" * 43)
    monkeypatch.setenv("BETFOLIO_DB", str(tmp_path / "betfolio.sqlite3"))
    app = create_app(load_settings())

    with TestClient(app) as client:
        health = client.get("/healthz", headers={"host": "provider.example"})
        unknown = client.get("/healthz", headers={"host": "unknown.example"})

    assert health.status_code == 200
    assert health.text == "ok"
    assert unknown.status_code == 400


def test_lmstash_origin_token_protects_mcp_and_not_health(tmp_path: Path) -> None:
    token = "A" * 43
    settings = Settings(
        database_path=tmp_path / "betfolio.sqlite3",
        origin_token=token,
    )
    app = create_app(settings)
    initialize = {
        "jsonrpc": "2.0",
        "id": "initialize",
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    }
    headers = {"Accept": "application/json, text/event-stream"}

    with TestClient(app) as client:
        missing = client.post(
            "/mcp",
            headers={**headers, "X-LMStash-OAuth-Scopes": "betfolio.read betfolio.write"},
            json=initialize,
        )
        wrong = client.post(
            "/mcp",
            headers={**headers, "X-LMStash-Origin-Token": "B" * 43},
            json=initialize,
        )
        malformed = client.post(
            "/mcp",
            headers={**headers, "X-LMStash-Origin-Token": "not-a-token"},
            json=initialize,
        )
        correct = client.post(
            "/mcp",
            headers={
                **headers,
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read betfolio.write",
            },
            json=initialize,
        )
        health = client.get("/healthz")

    assert missing.status_code == 401
    assert wrong.status_code == 401
    assert malformed.status_code == 401
    assert missing.content == wrong.content == malformed.content == b""
    assert "x-lmstash-origin-fingerprint" not in missing.headers
    assert "x-lmstash-origin-fingerprint" not in wrong.headers
    assert "x-lmstash-origin-fingerprint" not in malformed.headers
    assert token not in missing.text
    assert token not in wrong.text
    assert token not in repr(settings)
    assert correct.status_code == 200
    assert correct.headers["mcp-session-id"]
    assert correct.headers.get_list("x-lmstash-origin-fingerprint") == ["v1.DwBzhbb51LfusnSGBa_hqQ"]
    assert health.status_code == 200
    assert health.text == "ok"
    assert "x-lmstash-origin-fingerprint" not in health.headers


def test_lmstash_origin_fingerprint_has_deterministic_v1_vector() -> None:
    assert _origin_fingerprint("A" * 43) == "v1.DwBzhbb51LfusnSGBa_hqQ"


def test_lmstash_origin_fingerprint_preserves_streaming_response(tmp_path: Path) -> None:
    token = "A" * 43

    async def stream(request: Request) -> StreamingResponse:
        async def body() -> AsyncIterator[bytes]:
            yield b"first "
            yield b"second"

        return StreamingResponse(body())

    app = Starlette()
    app.add_route("/mcp", stream)
    app.add_middleware(
        LMStashOriginAuthMiddleware,
        settings=Settings(database_path=tmp_path / "betfolio.sqlite3", origin_token=token),
    )

    with TestClient(app) as client:
        response = client.get("/mcp", headers={"X-LMStash-Origin-Token": token})

    assert response.status_code == 200
    assert response.content == b"first second"
    assert response.headers.get_list("x-lmstash-origin-fingerprint") == [
        "v1.DwBzhbb51LfusnSGBa_hqQ"
    ]


def test_lmstash_origin_fingerprint_skips_authenticated_non_2xx_response(tmp_path: Path) -> None:
    token = "A" * 43
    app = create_app(Settings(database_path=tmp_path / "betfolio.sqlite3", origin_token=token))

    with TestClient(app) as client:
        response = client.get(
            "/mcp/not-found",
            headers={
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read",
            },
        )

    assert response.status_code == 404
    assert "x-lmstash-origin-fingerprint" not in response.headers


def test_lmstash_scope_header_requires_verified_declared_scopes(tmp_path: Path) -> None:
    token = "A" * 43
    app = create_app(Settings(database_path=tmp_path / "betfolio.sqlite3", origin_token=token))
    initialize = {
        "jsonrpc": "2.0",
        "id": "initialize",
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    }
    headers = {"Accept": "application/json, text/event-stream"}

    with TestClient(app) as client:
        missing = client.post(
            "/mcp",
            headers={**headers, "X-LMStash-Origin-Token": token},
            json=initialize,
        )
        malformed = client.post(
            "/mcp",
            headers={
                **headers,
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read,betfolio.write",
            },
            json=initialize,
        )
        undeclared = client.post(
            "/mcp",
            headers={
                **headers,
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read other.write",
            },
            json=initialize,
        )
        read_only = client.post(
            "/mcp",
            headers={
                **headers,
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read",
            },
            json=initialize,
        )
        read_write = client.post(
            "/mcp",
            headers={
                **headers,
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read betfolio.write",
            },
            json=initialize,
        )
        read_only_write = client.post(
            "/mcp",
            headers={
                **headers,
                "mcp-session-id": read_only.headers["mcp-session-id"],
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read",
            },
            json={
                "jsonrpc": "2.0",
                "id": "read-only-write",
                "method": "tools/call",
                "params": {"name": "create_bet", "arguments": {"name": "Read only"}},
            },
        )
        read_write_write = client.post(
            "/mcp",
            headers={
                **headers,
                "mcp-session-id": read_write.headers["mcp-session-id"],
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read betfolio.write",
            },
            json={
                "jsonrpc": "2.0",
                "id": "read-write-write",
                "method": "tools/call",
                "params": {"name": "create_bet", "arguments": {"name": "Read write"}},
            },
        )

    assert missing.status_code == malformed.status_code == undeclared.status_code == 401
    assert read_only.status_code == read_write.status_code == 200
    assert '"missing":["betfolio.write"]' in read_only_write.text
    assert '"missing":["user"]' in read_write_write.text


def test_untrusted_scope_header_does_not_replace_local_oauth(tmp_path: Path) -> None:
    app = create_app(Settings(database_path=tmp_path / "betfolio.sqlite3"))
    initialize = {
        "jsonrpc": "2.0",
        "id": "initialize",
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    }

    with TestClient(app) as client:
        response = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "X-LMStash-OAuth-Scopes": "betfolio.read betfolio.write",
            },
            json=initialize,
        )

    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer ")


def test_load_settings_uses_lmstash_runtime_contract(monkeypatch) -> None:
    monkeypatch.setenv("LMSTASH_ALLOWED_HOSTS", '["lmstash.com","provider.example"]')
    monkeypatch.setenv("LMSTASH_PUBLIC_URL", "https://lmstash.com/apps/example/mcp")
    monkeypatch.setenv("LMSTASH_ORIGIN_TOKEN", "A" * 43)
    monkeypatch.setenv("BETFOLIO_ALLOWED_HOSTS", "localhost,dev.example")
    monkeypatch.setenv("BETFOLIO_OAUTH_RESOURCE", "https://legacy.example/mcp")
    monkeypatch.setenv("PORT", "8080")

    settings = load_settings()

    assert settings.database_path == Path("/data/betfolio.sqlite3")
    assert settings.port == 8080
    assert settings.allowed_hosts == (
        "lmstash.com",
        "provider.example",
        "localhost",
        "dev.example",
    )
    assert settings.mcp_url == "https://lmstash.com/apps/example/mcp"
    assert settings.resource_identifier == "https://lmstash.com/apps/example/mcp"


def test_load_settings_keeps_local_fallbacks_without_lmstash(monkeypatch) -> None:
    for name in (
        "LMSTASH_ALLOWED_HOSTS",
        "LMSTASH_PUBLIC_URL",
        "LMSTASH_ORIGIN_TOKEN",
        "BETFOLIO_ALLOWED_HOSTS",
        "BETFOLIO_DB",
        "BETFOLIO_HOST",
        "BETFOLIO_PORT",
        "BETFOLIO_PUBLIC_BASE_URL",
        "PORT",
    ):
        monkeypatch.delenv(name, raising=False)

    settings = load_settings()

    assert settings.database_path == Path(".betfolio/betfolio.sqlite3")
    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    assert settings.allowed_hosts == ("127.0.0.1", "localhost", "testserver")
    assert settings.mcp_url == "http://127.0.0.1:8000/mcp"


def test_lmstash_runtime_rejects_malformed_contract_values(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("LMSTASH_ALLOWED_HOSTS", "provider.example")
    malformed = "x" * 5

    with pytest.raises(ValueError, match="LMSTASH_ALLOWED_HOSTS"):
        load_settings()
    with pytest.raises(ValueError, match="LMSTASH_ORIGIN_TOKEN"):
        Settings(database_path=tmp_path / "betfolio.sqlite3", origin_token=malformed)


def test_load_settings_defaults_to_non_dev_and_parses_security_env(monkeypatch) -> None:
    monkeypatch.setenv("BETFOLIO_DB", "/data/betfolio.sqlite3")
    monkeypatch.setenv("BETFOLIO_HOST", "0.0.0.0")  # noqa: S104
    monkeypatch.setenv("PORT", "8080")
    monkeypatch.setenv("BETFOLIO_ALLOWED_HOSTS", "betfolio.test,127.0.0.1")
    monkeypatch.setenv("BETFOLIO_CORS_ORIGINS", "http://localhost:6274, http://127.0.0.1:6274")
    monkeypatch.setenv("BETFOLIO_CSRF_SECRET", "stable-test-secret")
    monkeypatch.setenv("BETFOLIO_LOG_LEVEL", "debug")

    settings = load_settings()

    assert settings.dev_mode is False
    assert settings.database_path == Path("/data/betfolio.sqlite3")
    assert settings.host == "0.0.0.0"  # noqa: S104
    assert settings.port == 8080
    assert settings.allowed_hosts == ("betfolio.test", "127.0.0.1")
    assert settings.cors_origins == ("http://localhost:6274", "http://127.0.0.1:6274")
    assert settings.csrf_secret == "stable-test-secret"  # noqa: S105
    assert settings.log_level == "DEBUG"


def test_settings_dev_mode_default_is_false(tmp_path: Path) -> None:
    settings = Settings(database_path=tmp_path / "betfolio.sqlite3")

    assert settings.dev_mode is False


def test_trusted_edge_auth_accepts_loopback_and_refuses_public_bind(tmp_path: Path) -> None:
    settings = Settings(
        database_path=tmp_path / "betfolio.sqlite3",
        trust_mcp_edge_auth=True,
    )
    app = create_app(settings)

    with TestClient(app) as client:
        response = client.post(
            "/mcp",
            headers={"Accept": "application/json, text/event-stream"},
            json={
                "jsonrpc": "2.0",
                "id": "initialize",
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"},
                },
            },
        )

    assert response.status_code == 200
    with pytest.raises(ValueError, match="requires BETFOLIO_HOST to be loopback"):
        Settings(
            database_path=tmp_path / "unsafe.sqlite3",
            host="0.0.0.0",  # noqa: S104
            trust_mcp_edge_auth=True,
        )


def test_sqlite_uses_wal_and_normal_synchronous(tmp_path: Path) -> None:
    db = Database(tmp_path / "betfolio.sqlite3")

    with db.connect() as conn:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()
        synchronous = conn.execute("PRAGMA synchronous").fetchone()

    assert journal_mode is not None
    assert synchronous is not None
    assert journal_mode[0] == "wal"
    assert synchronous[0] == 1


def test_mcp_cors_preflight_allows_configured_inspector_origin(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            database_path=tmp_path / "betfolio.sqlite3",
            cors_origins=("http://localhost:6274",),
        )
    )
    client = TestClient(app)

    response = client.options(
        "/mcp",
        headers={
            "Origin": "http://localhost:6274",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,mcp-protocol-version",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:6274"
    assert "POST" in response.headers["access-control-allow-methods"]
    assert "content-type" in response.headers["access-control-allow-headers"].lower()


def test_mcp_cors_preflight_works_with_origin_token(tmp_path: Path) -> None:
    token = "A" * 43
    app = create_app(
        Settings(
            database_path=tmp_path / "betfolio.sqlite3",
            origin_token=token,
            cors_origins=("http://localhost:6274",),
        )
    )
    headers = {"Accept": "application/json, text/event-stream"}
    initialize = {
        "jsonrpc": "2.0",
        "id": "initialize",
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        },
    }

    with TestClient(app) as client:
        preflight = client.options(
            "/mcp",
            headers={
                "Origin": "http://localhost:6274",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": (
                    "content-type,x-lmstash-origin-token,x-lmstash-oauth-scopes"
                ),
            },
        )
        missing = client.post("/mcp", headers=headers, json=initialize)
        correct = client.post(
            "/mcp",
            headers={
                **headers,
                "X-LMStash-Origin-Token": token,
                "X-LMStash-OAuth-Scopes": "betfolio.read betfolio.write",
            },
            json=initialize,
        )

    assert preflight.status_code == 200
    assert preflight.headers["access-control-allow-origin"] == "http://localhost:6274"
    assert missing.status_code == 401
    assert correct.status_code == 200


def test_mcp_cors_preflight_rejects_unconfigured_origin(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            database_path=tmp_path / "betfolio.sqlite3",
            cors_origins=("http://localhost:6274",),
        )
    )
    client = TestClient(app)

    response = client.options(
        "/mcp",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers
