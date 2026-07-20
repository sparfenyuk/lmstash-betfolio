from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_runs_installed_betfolio_entrypoint() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text()

    assert "uv sync --frozen --no-dev" in dockerfile
    assert 'CMD ["betfolio"]' in dockerfile
    assert "BETFOLIO_HOST=0.0.0.0" in dockerfile  # noqa: S104
    assert "BETFOLIO_DB=/data/betfolio.sqlite3" in dockerfile
    assert "EXPOSE 8080" in dockerfile


def test_lmstash_config_and_no_fly_config() -> None:
    config = (ROOT / ".mcpcloud" / "app.yaml").read_text()

    assert 'python: "3.12"' in config
    assert "package_manager: uv" in config
    assert "frozen_lockfile: true" in config
    assert "entrypoint: betfolio.main:app" in config
    assert "protocol: asgi" in config
    assert "path: /mcp" in config
    assert "transport: streamable-http" in config
    assert "path: /healthz" in config
    assert "storage:\n  - name: data\n    mount_path: /data\n    size_gb: 1" in config
    assert "fly" not in config.lower()
    assert not (ROOT / "fly.toml").exists()


def test_dockerignore_excludes_local_state_and_planning_context() -> None:
    dockerignore = (ROOT / ".dockerignore").read_text().splitlines()

    assert ".betfolio/" in dockerignore
    assert ".venv/" in dockerignore
    assert "openspec/" in dockerignore
    assert "PRD.md" in dockerignore
    assert "waves.md" in dockerignore
