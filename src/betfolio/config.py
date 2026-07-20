from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    database_path: Path
    host: str = "127.0.0.1"
    port: int = 8000
    public_base_url: str = "http://127.0.0.1:8000"
    public_mcp_url: str = ""
    mcp_path: str = "/mcp"
    dev_mode: bool = False
    csrf_secret: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    session_secret: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    token_secret: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    session_lifetime_seconds: int = 60 * 60 * 24 * 14
    authorization_code_lifetime_seconds: int = 60 * 10
    access_token_lifetime_seconds: int = 60 * 60
    refresh_token_lifetime_seconds: int = 60 * 60 * 24 * 30
    oauth_scopes: tuple[str, ...] = ("betfolio.read", "betfolio.write")
    oauth_issuer: str = ""
    oauth_resource: str = ""
    allowed_hosts: tuple[str, ...] = ("127.0.0.1", "localhost", "testserver")
    cors_origins: tuple[str, ...] = ()
    log_level: str = "INFO"
    trust_mcp_edge_auth: bool = False
    origin_token: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if self.trust_mcp_edge_auth and not _is_loopback_host(self.host):
            raise ValueError("BETFOLIO_TRUST_MCP_EDGE_AUTH requires BETFOLIO_HOST to be loopback")
        if self.origin_token and (
            len(self.origin_token) != 43
            or any(character not in _BASE64URL_CHARS for character in self.origin_token)
        ):
            raise ValueError("LMSTASH_ORIGIN_TOKEN must be 43 unpadded base64url characters")

    @property
    def mcp_url(self) -> str:
        return self.public_mcp_url or f"{self.public_base_url.rstrip('/')}{self.mcp_path}"

    @property
    def issuer_url(self) -> str:
        return self.oauth_issuer or self.public_base_url.rstrip("/")

    @property
    def resource_identifier(self) -> str:
        return self.public_mcp_url or self.oauth_resource or self.mcp_url


def load_settings() -> Settings:
    origin_token = os.getenv("LMSTASH_ORIGIN_TOKEN", "")
    default_database = "/data/betfolio.sqlite3" if origin_token else ".betfolio/betfolio.sqlite3"
    database_path = Path(os.getenv("BETFOLIO_DB", default_database))
    host = os.getenv("BETFOLIO_HOST", "127.0.0.1")
    port = int(os.getenv("BETFOLIO_PORT", os.getenv("PORT", "8000")))
    public_base_url = os.getenv("BETFOLIO_PUBLIC_BASE_URL", f"http://{host}:{port}")
    return Settings(
        database_path=database_path,
        host=host,
        port=port,
        public_base_url=public_base_url.rstrip("/"),
        public_mcp_url=os.getenv("LMSTASH_PUBLIC_URL", ""),
        mcp_path=os.getenv("BETFOLIO_MCP_PATH", "/mcp"),
        dev_mode=_env_bool("BETFOLIO_DEV", default=False),
        csrf_secret=os.getenv("BETFOLIO_CSRF_SECRET") or secrets.token_urlsafe(32),
        session_secret=os.getenv("BETFOLIO_SESSION_SECRET") or secrets.token_urlsafe(32),
        token_secret=os.getenv("BETFOLIO_TOKEN_SECRET") or secrets.token_urlsafe(32),
        session_lifetime_seconds=int(
            os.getenv("BETFOLIO_SESSION_LIFETIME_SECONDS", str(60 * 60 * 24 * 14))
        ),
        authorization_code_lifetime_seconds=int(
            os.getenv("BETFOLIO_AUTH_CODE_LIFETIME_SECONDS", str(60 * 10))
        ),
        access_token_lifetime_seconds=int(
            os.getenv("BETFOLIO_ACCESS_TOKEN_LIFETIME_SECONDS", str(60 * 60))
        ),
        refresh_token_lifetime_seconds=int(
            os.getenv("BETFOLIO_REFRESH_TOKEN_LIFETIME_SECONDS", str(60 * 60 * 24 * 30))
        ),
        oauth_scopes=_csv_tuple(os.getenv("BETFOLIO_OAUTH_SCOPES"))
        or ("betfolio.read", "betfolio.write"),
        oauth_issuer=os.getenv("BETFOLIO_OAUTH_ISSUER", "").rstrip("/"),
        oauth_resource=os.getenv("BETFOLIO_OAUTH_RESOURCE", ""),
        allowed_hosts=_allowed_hosts(
            host,
            os.getenv("BETFOLIO_ALLOWED_HOSTS"),
            os.getenv("LMSTASH_ALLOWED_HOSTS"),
        ),
        cors_origins=_csv_tuple(os.getenv("BETFOLIO_CORS_ORIGINS")),
        log_level=os.getenv("BETFOLIO_LOG_LEVEL", "INFO").upper(),
        trust_mcp_edge_auth=_env_bool("BETFOLIO_TRUST_MCP_EDGE_AUTH", default=False),
        origin_token=origin_token,
    )


def _env_bool(name: str, *, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _allowed_hosts(
    host: str,
    value: str | None,
    lmstash_value: str | None,
) -> tuple[str, ...]:
    if value:
        local_hosts = _csv_tuple(value) or ("127.0.0.1", "localhost", "testserver")
    else:
        local_hosts = tuple(sorted({"127.0.0.1", "localhost", "testserver", host}))
    return tuple(dict.fromkeys((*_json_hosts(lmstash_value), *local_hosts)))


def _csv_tuple(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _json_hosts(value: str | None) -> tuple[str, ...]:
    if value is None:
        return ()
    try:
        hosts = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError("LMSTASH_ALLOWED_HOSTS must be a JSON array of hostnames") from exc
    if not isinstance(hosts, list) or any(not isinstance(host, str) or not host for host in hosts):
        raise ValueError("LMSTASH_ALLOWED_HOSTS must be a JSON array of hostnames")
    return tuple(hosts)


def _is_loopback_host(host: str) -> bool:
    if host.strip().lower() == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


_BASE64URL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
