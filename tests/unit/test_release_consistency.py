"""Release & Config Drift Guardrail: verify pyproject.toml, API_VERSION, and /health stay synced."""

from __future__ import annotations

import tomllib
from pathlib import Path

from fastapi.testclient import TestClient

from mcp_zero_trust_gateway import API_VERSION
from mcp_zero_trust_gateway.app import create_app
from mcp_zero_trust_gateway.contracts import GatewayConfig


def test_release_version_consistency(tmp_path: Path) -> None:
    """Fail CI immediately if pyproject.toml, API_VERSION, GatewayConfig, or /health drift."""
    pyproject_data = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    project_table = pyproject_data.get("project", {})
    assert isinstance(project_table, dict)
    pyproject_version = str(project_table["version"])

    default_cfg = GatewayConfig()
    assert pyproject_version == API_VERSION
    assert default_cfg.api_version == API_VERSION

    app = create_app(
        config=default_cfg,
        db_path=tmp_path / "release_check.db",
        jwt_secret="release-check-jwt-secret-32bytes!",
        audit_hmac_key="release-check-hmac-key-32bytes!!",
    )
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["version"] == API_VERSION
    assert body["execution_adapter"] == "dry_run_adapter"
    assert body["hmac_keyed_audit"] is True
