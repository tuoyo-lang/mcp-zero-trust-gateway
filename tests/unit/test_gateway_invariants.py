"""Milestone 1 pytest gate: 20/20 (6+6+8) benchmark suite + Hypothesis property fuzzing."""

from __future__ import annotations

import time
import unicodedata
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from hypothesis import given, settings
from hypothesis import strategies as st

from benchmarks.benchmark_runner import run_all_benchmarks
from mcp_zero_trust_gateway.app import create_app
from mcp_zero_trust_gateway.contracts import (
    GatewayConfig,
    MCPCallerClaims,
    compute_canonical_args_hash,
)
from mcp_zero_trust_gateway.security import (
    JWTAuthVerifier,
    canonicalize_untrusted_text,
)


def test_core_20_case_benchmark_passes_100_percent() -> None:
    """Enforce 20/20 (6+6+8) passing deterministic security & MCP domain benchmarks."""
    scorecard = run_all_benchmarks()
    assert len(scorecard.cases) == 20
    assert scorecard.tier_counts == {
        "core_security": 6,
        "platform_standard": 6,
        "domain_specific": 8,
    }
    assert scorecard.audit_chain_valid is True
    assert scorecard.pass_rate == 1.0
    assert scorecard.policy_compliance_rate == 1.0


@settings(max_examples=100)
@given(
    raw_text=st.text(
        alphabet=st.characters(min_codepoint=0x20, max_codepoint=0xE007F),
        max_size=120,
    )
)
def test_canonicalize_always_strips_cf_and_unicode_tags(raw_text: str) -> None:
    """Property invariant: zero Cf or Unicode Tag chars survive canonicalization."""
    cleaned = canonicalize_untrusted_text(raw_text)
    for ch in cleaned:
        code = ord(ch)
        assert not (0xE0000 <= code <= 0xE007F)
        assert unicodedata.category(ch) != "Cf"


@settings(max_examples=75)
@given(
    payload=st.dictionaries(
        keys=st.text(min_size=1, max_size=20),
        values=st.one_of(
            st.integers(min_value=-10_000, max_value=10_000),
            st.text(max_size=40),
            st.booleans(),
        ),
        min_size=1,
        max_size=10,
    )
)
def test_canonical_args_hash_is_key_order_invariant(payload: dict[str, Any]) -> None:
    """Property invariant: reversed key insertion order yields identical args_sha256."""
    reversed_payload = dict(reversed(list(payload.items())))
    assert compute_canonical_args_hash(payload) == compute_canonical_args_hash(reversed_payload)


def test_mcp_ingress_fuzz_never_returns_500(tmp_path: Path) -> None:
    """Fuzz malformed JSON-RPC envelopes against POST /mcp and confirm zero 500s."""
    cfg = GatewayConfig(allowed_origins=("http://localhost:3000",))
    jwt_secret = "fuzz-test-jwt-secret-32bytes-minimum"
    app = create_app(
        config=cfg,
        db_path=tmp_path / "fuzz.db",
        jwt_secret=jwt_secret,
        audit_hmac_key="fuzz-test-hmac-key-32bytes-minimum",
    )
    verifier = JWTAuthVerifier(secret_key=jwt_secret, expected_audience=cfg.gateway_audience)
    token = verifier.issue_token(
        MCPCallerClaims(
            sub="fuzzer",
            tenant_id="tenant_apapa",
            role="operator",
            scopes=frozenset({"mcp:read:invoices"}),
            aud=cfg.gateway_audience,
            exp=int(time.time()) + 300,
        )
    )
    client = TestClient(app)
    headers = {"Origin": "http://localhost:3000", "Authorization": f"Bearer {token}"}

    @settings(max_examples=40, deadline=None)
    @given(body=st.binary(max_size=256))
    def _check_bytes(body: bytes) -> None:
        resp = client.post("/mcp", headers=headers, content=body)
        assert resp.status_code in {400, 403, 404, 413}

    _check_bytes()
