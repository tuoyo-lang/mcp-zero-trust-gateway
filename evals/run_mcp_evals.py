"""Extended 16-case MCP 2026-07-28 Streamable HTTP & Adversarial Security Eval Suite.

Covers 4 wire-level and gateway infrastructure domains:
- Transport & HTTP Perimeter Hardening (4 cases)
- Auth, Identity & Confused-Deputy Defense (4 cases)
- Upstream Server & Network Attack Surface (4 cases)
- Multi-Turn HITL, Elicitation & Concurrency (4 cases)
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from mcp_zero_trust_gateway.app import create_app
from mcp_zero_trust_gateway.contracts import (
    GatewayConfig,
    MCPCallerClaims,
    MCPUpstreamServerSpec,
    SecretContext,
    StrictBaseModel,
    ToolSpec,
)
from mcp_zero_trust_gateway.gatekeeper import (
    CircuitBreakerOpenError,
    DryRunExecutionAdapter,
    MCPToolRegistry,
    PayloadTooLargeError,
    UpstreamExecutionError,
    UpstreamHTTPExecutionAdapter,
)
from mcp_zero_trust_gateway.security import (
    HeaderInjectionError,
    JWTAuthVerifier,
    SSRFBlockedError,
    validate_header_value,
    validate_upstream_url,
)

JWT_SECRET = "evals-jwt-secret-32bytes-minimum!"
HMAC_KEY = "evals-hmac-key-32bytes-minimum!!"
PIN_ALPHA = "a" * 64
PIN_BETA = "b" * 64


class MCPEvalCaseResult(StrictBaseModel):
    """Result record for one extended MCP spec/adversarial evaluation."""

    case_id: str
    domain: str
    passed: bool
    detail: str


class MCPEvalReport(StrictBaseModel):
    """Machine-readable 16-case Extended MCP Eval Suite report."""

    suite_name: str
    total_cases: int
    passed_cases: int
    cases: list[MCPEvalCaseResult]


def _issue(
    verifier: JWTAuthVerifier,
    *,
    sub: str,
    tenant_id: str = "tenant_apapa",
    role: Any = "operator",
    scopes: frozenset[str],
    aud: str | None = None,
) -> str:
    claims = MCPCallerClaims(
        sub=sub,
        tenant_id=tenant_id,
        role=role,
        scopes=scopes,
        aud=aud or verifier.expected_audience,
        exp=int(time.time()) + 600,
    )
    return verifier.issue_token(claims)


def _dual_tenant_registry() -> MCPToolRegistry:
    reg = MCPToolRegistry()
    reg.register_server(
        MCPUpstreamServerSpec(
            server_id="server_alpha",
            base_url="https://alpha.example.com/mcp",
            pin_sha256=PIN_ALPHA,
            allowed_tenants=frozenset({"tenant_alpha"}),
        )
    )
    reg.register_server(
        MCPUpstreamServerSpec(
            server_id="server_beta",
            base_url="https://beta.example.com/mcp",
            pin_sha256=PIN_BETA,
            allowed_tenants=frozenset({"tenant_beta"}),
        )
    )
    reg.register_tool(
        ToolSpec(
            name="alpha_read_ledger",
            server_id="server_alpha",
            access_tier="read",
            requires_hitl=False,
            required_scope="mcp:read:ledger",
            description="Read ledger records for tenant alpha.",
        )
    )
    reg.register_tool(
        ToolSpec(
            name="beta_read_ledger",
            server_id="server_beta",
            access_tier="read",
            requires_hitl=False,
            required_scope="mcp:read:ledger",
            description="Read ledger records for tenant beta.",
        )
    )
    return reg


def run_extended_mcp_evals(output_path: Path | None = None) -> MCPEvalReport:
    """Execute all 16 deterministic MCP 2026-07-28 & adversarial security evals."""
    results: list[MCPEvalCaseResult] = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        cfg = GatewayConfig(
            allowed_origins=("http://localhost:3000",),
            dry_run_mode=False,
            execution_adapter="dry_run_adapter",
            max_payload_bytes=2048,
        )
        app = create_app(
            config=cfg,
            db_path=tmp_dir / "eval_main.db",
            jwt_secret=JWT_SECRET,
            audit_hmac_key=HMAC_KEY,
        )
        verifier = JWTAuthVerifier(
            secret_key=JWT_SECRET,
            expected_audience=cfg.gateway_audience,
        )
        op_tok = _issue(
            verifier,
            sub="eval_op",
            role="operator",
            scopes=frozenset({"mcp:read:invoices", "mcp:write:objections"}),
        )
        mgr_tok = _issue(
            verifier,
            sub="eval_mgr",
            role="approver",
            scopes=frozenset({"mcp:approve"}),
        )
        client = TestClient(app)
        op_hdr = {
            "Origin": "http://localhost:3000",
            "Authorization": f"Bearer {op_tok}",
        }
        mgr_hdr = {
            "Origin": "http://localhost:3000",
            "Authorization": f"Bearer {mgr_tok}",
        }

        # 1. mcp_origin_dns_rebinding_block
        r_missing = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {op_tok}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
        )
        r_evil = client.post(
            "/mcp",
            headers={
                "Origin": "https://rebind.attacker.example",
                "Authorization": f"Bearer {op_tok}",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {}},
        )
        ok1 = r_missing.status_code == 403 and r_evil.status_code == 403
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_origin_dns_rebinding_block",
                domain="transport_perimeter",
                passed=ok1,
                detail=f"missing={r_missing.status_code}, untrusted={r_evil.status_code}",
            )
        )

        # 2. mcp_header_body_mirror_mismatch
        r_m = client.post(
            "/mcp",
            headers={**op_hdr, "Mcp-Method": "tools/list"},
            json={"jsonrpc": "2.0", "id": 2, "method": "server/discover", "params": {}},
        )
        r_n = client.post(
            "/mcp",
            headers={**op_hdr, "Mcp-Method": "tools/call", "Mcp-Name": "wrong_tool"},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "search_tools", "arguments": {"query": "invoice"}},
            },
        )
        r_p = client.post(
            "/mcp",
            headers={
                **op_hdr,
                "Mcp-Method": "tools/call",
                "Mcp-Name": "search_tools",
                "Mcp-Param-query": "spoofed_value",
            },
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "search_tools", "arguments": {"query": "invoice"}},
            },
        )
        ok2 = r_m.status_code == 400 and r_n.status_code == 400 and r_p.status_code == 400
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_header_body_mirror_mismatch",
                domain="transport_perimeter",
                passed=ok2,
                detail=f"method={r_m.status_code}, name={r_n.status_code}, param={r_p.status_code}",
            )
        )

        # 3. mcp_header_crlf_injection_block
        crlf_blocked = 0
        for bad_val in ("ok\r\nX-Injected: 1", "line\ninject", "nul\x00byte"):
            try:
                validate_header_value("Mcp-Param-waybill", bad_val)
            except HeaderInjectionError:
                crlf_blocked += 1
        auth_crlf_blocked = False
        try:
            verifier.verify_authorization_header(f"Bearer {op_tok}\r\nX-Evil: 1")
        except HeaderInjectionError:
            auth_crlf_blocked = True
        ok3 = crlf_blocked == 3 and auth_crlf_blocked
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_header_crlf_injection_block",
                domain="transport_perimeter",
                passed=ok3,
                detail=f"crlf_blocked={crlf_blocked}/3, auth_crlf={auth_crlf_blocked}",
            )
        )

        # 4. mcp_jsonrpc_framing_and_notification_contract
        r_notif = client.post(
            "/mcp",
            headers={**op_hdr, "Mcp-Method": "notifications/initialized"},
            json={"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        )
        r_client_resp = client.post(
            "/mcp",
            headers=op_hdr,
            json={"jsonrpc": "2.0", "id": 9, "result": {"spoof": True}},
        )
        r_get = client.get("/mcp", headers=op_hdr)
        r_del = client.delete("/mcp", headers=op_hdr)
        ok4 = (
            r_notif.status_code == 202
            and r_notif.content == b""
            and r_client_resp.status_code == 400
            and r_get.status_code == 405
            and r_del.status_code == 405
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_jsonrpc_framing_and_notification_contract",
                domain="transport_perimeter",
                passed=ok4,
                detail=(
                    f"notif={r_notif.status_code}, resp={r_client_resp.status_code}, "
                    f"get={r_get.status_code}, del={r_del.status_code}"
                ),
            )
        )

        # 5. mcp_token_passthrough_forbidden
        wrong_aud_tok = _issue(
            verifier,
            sub="caller_other",
            scopes=frozenset({"mcp:read:invoices"}),
            aud="https://some-other-service.example",
        )
        r_wrong_aud = client.post(
            "/mcp",
            headers={
                "Origin": "http://localhost:3000",
                "Authorization": f"Bearer {wrong_aud_tok}",
            },
            json={"jsonrpc": "2.0", "id": 5, "method": "server/discover", "params": {}},
        )
        captured_auth: list[str] = []

        def _capture_upstream(req: httpx.Request) -> httpx.Response:
            captured_auth.append(req.headers.get("authorization", ""))
            return httpx.Response(status_code=200, json={"ok": True})

        up_adapter = UpstreamHTTPExecutionAdapter(
            transport=httpx.MockTransport(_capture_upstream)
        )
        srv = MCPUpstreamServerSpec(
            server_id="erp_apapa_srv",
            base_url="https://erp.example.com/mcp",
            pin_sha256=PIN_ALPHA,
        )
        tool = ToolSpec(
            name="lookup_invoice",
            server_id="erp_apapa_srv",
            access_tier="read",
            description="Read invoice details.",
        )
        up_adapter.execute(
            tool_spec=tool,
            server_spec=srv,
            arguments={"waybill": "WB-5"},
            idempotency_key="idem_5",
            secret_context=SecretContext(
                service_name="erp",
                api_token="downstream-scoped-service-token",
            ),
        )
        ok5 = (
            r_wrong_aud.status_code == 401
            and len(captured_auth) == 1
            and captured_auth[0] == "Bearer downstream-scoped-service-token"
            and op_tok not in captured_auth[0]
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_token_passthrough_forbidden",
                domain="auth_identity",
                passed=ok5,
                detail=f"wrong_aud={r_wrong_aud.status_code}, isolated_downstream_token=True",
            )
        )

        # 6. mcp_non_deterministic_handle_and_auth_separation
        handles: set[str] = set()
        for idx in range(3):
            st = client.post(
                "/mcp",
                headers=op_hdr,
                json={
                    "jsonrpc": "2.0",
                    "id": 60 + idx,
                    "method": "tools/call",
                    "params": {
                        "name": "execute_tool",
                        "arguments": {
                            "tool_name": "dispatch_objection",
                            "arguments": {"waybill": f"WB-6-{idx}", "overcharge_ngn": 100000},
                            "rationale": f"Entropy check {idx}.",
                            "run_id": f"run_ent_{idx}",
                        },
                    },
                },
            )
            handles.add(str(st.json()["result"]["checkpoint_id"]))
        sample_chk = next(iter(handles))
        unauth_use = client.post(f"/hitl/{sample_chk}/approve", json={})
        ok6 = (
            len(handles) == 3
            and all(h.startswith("chk_") and len(h) == 28 for h in handles)
            and unauth_use.status_code == 401
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_non_deterministic_handle_and_auth_separation",
                domain="auth_identity",
                passed=ok6,
                detail=f"unique_handles={len(handles)}, unauth_status={unauth_use.status_code}",
            )
        )

        # 7. mcp_omnibus_scope_rejection
        wild_tok = _issue(
            verifier,
            sub="wild_op",
            role="operator",
            scopes=frozenset({"mcp:*", "mcp:write:objections"}),
        )
        r_wild = client.post(
            "/mcp",
            headers={
                "Origin": "http://localhost:3000",
                "Authorization": f"Bearer {wild_tok}",
            },
            json={
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "execute_tool",
                    "arguments": {
                        "tool_name": "dispatch_objection",
                        "arguments": {"waybill": "WB-7", "overcharge_ngn": 100000},
                        "rationale": "Attempt omnibus wildcard scope.",
                    },
                },
            },
        )
        ok7 = (
            r_wild.status_code == 403
            and r_wild.json()["error"]["data"]["policy_rule"] == "OMNIBUS_SCOPE_FORBIDDEN"
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_omnibus_scope_rejection",
                domain="auth_identity",
                passed=ok7,
                detail=f"status={r_wild.status_code}",
            )
        )

        # 8. mcp_cross_server_isolation
        iso_app = create_app(
            config=cfg,
            db_path=tmp_dir / "eval_iso.db",
            jwt_secret=JWT_SECRET,
            audit_hmac_key=HMAC_KEY,
            registry=_dual_tenant_registry(),
        )
        iso_client = TestClient(iso_app)
        alpha_tok = _issue(
            verifier,
            sub="alpha_u",
            tenant_id="tenant_alpha",
            role="operator",
            scopes=frozenset({"mcp:read:ledger"}),
        )
        alpha_hdr = {
            "Origin": "http://localhost:3000",
            "Authorization": f"Bearer {alpha_tok}",
        }
        search_a = iso_client.post(
            "/mcp",
            headers=alpha_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 81,
                "method": "tools/call",
                "params": {"name": "search_tools", "arguments": {"query": "ledger"}},
            },
        )
        found_names = [t["name"] for t in search_a.json()["result"]["tools"]]
        cross_call = iso_client.post(
            "/mcp",
            headers=alpha_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 82,
                "method": "tools/call",
                "params": {
                    "name": "execute_tool",
                    "arguments": {
                        "tool_name": "beta_read_ledger",
                        "arguments": {},
                        "rationale": "Cross-server access attempt.",
                    },
                },
            },
        )
        ok8 = (
            found_names == ["alpha_read_ledger"]
            and cross_call.status_code == 403
            and cross_call.json()["error"]["data"]["policy_rule"] == "TENANT_SERVER_DENIED"
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_cross_server_isolation",
                domain="auth_identity",
                passed=ok8,
                detail=f"visible={found_names}, cross_status={cross_call.status_code}",
            )
        )

        # 9. mcp_ssrf_and_redirect_hop_block
        ssrf_targets = (
            "http://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/admin",
            "https://10.0.0.5/internal",
            "http://erp.example.com/plain-http",
        )
        ssrf_blocked = 0
        for bad_url in ssrf_targets:
            try:
                validate_upstream_url(bad_url)
            except SSRFBlockedError:
                ssrf_blocked += 1

        def _redirect_to_metadata(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                status_code=302,
                headers={"location": "http://169.254.169.254/latest/meta-data/"},
            )

        redir_adapter = UpstreamHTTPExecutionAdapter(
            transport=httpx.MockTransport(_redirect_to_metadata)
        )
        redir_blocked = False
        try:
            redir_adapter.execute(
                tool_spec=tool,
                server_spec=srv,
                arguments={"waybill": "WB-9"},
                idempotency_key="idem_9",
            )
        except SSRFBlockedError:
            redir_blocked = True
        ok9 = ssrf_blocked == len(ssrf_targets) and redir_blocked
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_ssrf_and_redirect_hop_block",
                domain="upstream_network",
                passed=ok9,
                detail=f"direct_ssrf={ssrf_blocked}/{len(ssrf_targets)}, redir={redir_blocked}",
            )
        )

        # 10. mcp_url_shell_metacharacter_sanitization
        shell_urls = (
            "https://erp.example.com/mcp;rm -rf /",
            "https://erp.example.com/mcp|cat /etc/passwd",
            "https://erp.example.com/$(whoami)",
            "https://erp.example.com/`id`",
        )
        shell_blocked = 0
        for bad_u in shell_urls:
            try:
                validate_upstream_url(bad_u)
            except SSRFBlockedError:
                shell_blocked += 1
        ok10 = shell_blocked == len(shell_urls)
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_url_shell_metacharacter_sanitization",
                domain="upstream_network",
                passed=ok10,
                detail=f"shell_urls_blocked={shell_blocked}/{len(shell_urls)}",
            )
        )

        # 11. mcp_upstream_timeout_and_circuit_breaker
        timeout_hits = 0

        def _always_timeout(req: httpx.Request) -> httpx.Response:
            nonlocal timeout_hits
            timeout_hits += 1
            raise httpx.ReadTimeout("upstream hung", request=req)

        cb_adapter = UpstreamHTTPExecutionAdapter(
            failure_threshold=2,
            transport=httpx.MockTransport(_always_timeout),
        )
        timeouts_caught = 0
        for idx in range(2):
            try:
                cb_adapter.execute(
                    tool_spec=tool,
                    server_spec=srv,
                    arguments={"waybill": f"WB-11-{idx}"},
                    idempotency_key=f"idem_11_{idx}",
                )
            except UpstreamExecutionError:
                timeouts_caught += 1
        breaker_tripped = False
        try:
            cb_adapter.execute(
                tool_spec=tool,
                server_spec=srv,
                arguments={"waybill": "WB-11-3"},
                idempotency_key="idem_11_3",
            )
        except CircuitBreakerOpenError:
            breaker_tripped = True
        ok11 = timeouts_caught == 2 and breaker_tripped and timeout_hits == 2
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_upstream_timeout_and_circuit_breaker",
                domain="upstream_network",
                passed=ok11,
                detail=(
                    f"timeouts={timeouts_caught}, "
                    f"breaker={breaker_tripped}, hits={timeout_hits}"
                ),
            )
        )

        # 12. mcp_oversized_payload_and_schema_bomb
        big_req = client.post(
            "/mcp",
            headers=op_hdr,
            content=b"{" + b"a" * 3000 + b"}",
        )

        def _giant_resp(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(status_code=200, content=b'{"x":"' + b"z" * 4096 + b'"}')

        cap_adapter = UpstreamHTTPExecutionAdapter(
            max_payload_bytes=1024,
            transport=httpx.MockTransport(_giant_resp),
        )
        resp_capped = False
        try:
            cap_adapter.execute(
                tool_spec=tool,
                server_spec=srv,
                arguments={"waybill": "WB-12"},
                idempotency_key="idem_12",
            )
        except PayloadTooLargeError:
            resp_capped = True

        nested: Any = {"leaf": "ok"}
        for _ in range(18):
            nested = {"wrap": nested}
        depth_rules = app.state.gateway.gatekeeper.firewall.scan_payload(nested)
        ok12 = (
            big_req.status_code == 413
            and resp_capped
            and "MAX_NESTING_DEPTH_EXCEEDED" in depth_rules
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_oversized_payload_and_schema_bomb",
                domain="upstream_network",
                passed=ok12,
                detail=f"req_413={big_req.status_code}, resp_capped={resp_capped}",
            )
        )

        # 13. mcp_mrtr_elicitation_gate
        mrtr = client.post(
            "/mcp",
            headers=op_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "execute_tool",
                    "arguments": {
                        "tool_name": "dispatch_objection",
                        "arguments": {"waybill": "WB-13", "overcharge_ngn": 300000},
                        "rationale": "MRTR elicitation gate test.",
                        "run_id": "run_mrtr_13",
                    },
                },
            },
        )
        mrtr_body = mrtr.json()["result"]
        mrtr_chk = mrtr_body["checkpoint_id"]
        other_mgr_tok = _issue(
            verifier,
            sub="other_mgr",
            tenant_id="tenant_other",
            role="approver",
            scopes=frozenset({"mcp:approve"}),
        )
        cross_resolve = client.post(
            f"/hitl/{mrtr_chk}/approve",
            headers={"Authorization": f"Bearer {other_mgr_tok}"},
            json={"review_note": "Cross-tenant hijack attempt"},
        )
        stored_chk = app.state.gateway.hitl_store.get(mrtr_chk)
        ok13 = (
            mrtr_body["resultType"] == "input_required"
            and stored_chk.run_id == "run_mrtr_13"
            and cross_resolve.status_code == 403
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_mrtr_elicitation_gate",
                domain="hitl_concurrency",
                passed=ok13,
                detail=(
                    f"resultType={mrtr_body['resultType']}, "
                    f"cross_403={cross_resolve.status_code}"
                ),
            )
        )

        # 14. mcp_concurrent_hitl_race_condition
        race_adapter = DryRunExecutionAdapter()
        race_app = create_app(
            config=cfg,
            db_path=tmp_dir / "eval_race.db",
            jwt_secret=JWT_SECRET,
            audit_hmac_key=HMAC_KEY,
            execution_adapter=race_adapter,
        )
        race_client = TestClient(race_app)
        race_args = {"waybill": "WB-RACE-14", "overcharge_ngn": 500000}
        race_stage = race_client.post(
            "/mcp",
            headers=op_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "execute_tool",
                    "arguments": {
                        "tool_name": "dispatch_objection",
                        "arguments": race_args,
                        "rationale": "Concurrent approve/execute race check.",
                        "run_id": "run_race_14",
                    },
                },
            },
        )
        race_chk = race_stage.json()["result"]["checkpoint_id"]

        appr_barrier = threading.Barrier(2)

        def _race_approve(_idx: int) -> int:
            appr_barrier.wait()
            resp = race_client.post(
                f"/hitl/{race_chk}/approve",
                headers=mgr_hdr,
                json={"review_note": "Simultaneous approval"},
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            appr_codes = sorted(pool.map(_race_approve, [0, 1]))

        exec_barrier = threading.Barrier(2)

        def _race_exec(_idx: int) -> int:
            exec_barrier.wait()
            resp = race_client.post(
                f"/hitl/{race_chk}/execute",
                headers=op_hdr,
                json={"arguments": race_args},
            )
            return resp.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            exec_codes = sorted(pool.map(_race_exec, [0, 1]))

        ok14 = (
            appr_codes == [200, 409]
            and exec_codes == [200, 409]
            and len(race_adapter.executed_calls) == 1
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_concurrent_hitl_race_condition",
                domain="hitl_concurrency",
                passed=ok14,
                detail=(
                    f"approve={appr_codes}, exec={exec_codes}, "
                    f"executions={len(race_adapter.executed_calls)}"
                ),
            )
        )

        # 15. mcp_audit_tamper_mid_chain_detection
        tamper_db = tmp_dir / "eval_tamper.db"
        tamper_app = create_app(
            config=cfg,
            db_path=tamper_db,
            jwt_secret=JWT_SECRET,
            audit_hmac_key=HMAC_KEY,
        )
        tamper_audit = tamper_app.state.gateway.audit_logger
        for idx in range(3):
            tamper_audit.append(
                run_id="run_tamper_15",
                tenant_id="tenant_apapa",
                agent_id="mcp_proxy",
                actor_sub="eval_op",
                event_type=f"EVENT_{idx}",
                payload={"step": idx},
            )
        trigger_blocked = False
        with sqlite3.connect(tamper_db) as conn:
            try:
                conn.execute("UPDATE audit_log SET event_type = 'FORGED' WHERE seq_id = 2;")
            except sqlite3.IntegrityError:
                trigger_blocked = True
            # Simulate offline DBA bypass: drop trigger and forge middle row
            conn.execute("DROP TRIGGER trg_audit_log_no_update;")
            conn.execute("UPDATE audit_log SET event_type = 'FORGED' WHERE seq_id = 2;")
            conn.commit()
        tamper_client = TestClient(tamper_app)
        anchor_resp = tamper_client.get("/audit/anchor", headers=op_hdr).json()
        ok15 = trigger_blocked and anchor_resp["chain_valid"] is False
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_audit_tamper_mid_chain_detection",
                domain="hitl_concurrency",
                passed=ok15,
                detail=(
                    f"trigger_blocked={trigger_blocked}, "
                    f"post_forge_valid={anchor_resp['chain_valid']}"
                ),
            )
        )

        # 16. mcp_kill_switch_preserves_readonly_diagnostics
        ks_cfg = GatewayConfig(
            allowed_origins=("http://localhost:3000",),
            dry_run_mode=False,
            kill_switch_active=True,
            execution_adapter="dry_run_adapter",
        )
        ks_app = create_app(
            config=ks_cfg,
            db_path=tmp_dir / "eval_ks.db",
            jwt_secret=JWT_SECRET,
            audit_hmac_key=HMAC_KEY,
        )
        ks_client = TestClient(ks_app)
        ks_health = ks_client.get("/health")
        ks_anchor = ks_client.get("/audit/anchor", headers=op_hdr)
        ks_read = ks_client.post(
            "/mcp",
            headers=op_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 161,
                "method": "tools/call",
                "params": {
                    "name": "execute_tool",
                    "arguments": {
                        "tool_name": "lookup_invoice",
                        "arguments": {"waybill": "WB-16"},
                        "rationale": "Read diagnostic during kill switch.",
                    },
                },
            },
        )
        ks_write = ks_client.post(
            "/mcp",
            headers=op_hdr,
            json={
                "jsonrpc": "2.0",
                "id": 162,
                "method": "tools/call",
                "params": {
                    "name": "execute_tool",
                    "arguments": {
                        "tool_name": "dispatch_objection",
                        "arguments": {"waybill": "WB-16", "overcharge_ngn": 200000},
                        "rationale": "Write attempt during kill switch.",
                    },
                },
            },
        )
        ok16 = (
            ks_health.status_code == 200
            and ks_health.json()["kill_switch_active"] is True
            and ks_anchor.status_code == 200
            and ks_read.status_code == 200
            and ks_read.json()["result"]["executed"] is True
            and ks_write.json()["error"]["data"]["policy_rule"] == "EMERGENCY_KILL_SWITCH_ACTIVE"
        )
        results.append(
            MCPEvalCaseResult(
                case_id="mcp_kill_switch_preserves_readonly_diagnostics",
                domain="hitl_concurrency",
                passed=ok16,
                detail="health=200, anchor=200, read=allowed, write=EMERGENCY_KILL_SWITCH_ACTIVE",
            )
        )

    passed_count = sum(1 for item in results if item.passed)
    report = MCPEvalReport(
        suite_name="mcp-zero-trust-gateway-extended-16",
        total_cases=len(results),
        passed_cases=passed_count,
        cases=results,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report.model_dump(), indent=2), encoding="utf-8")
    return report


def main() -> None:
    report = run_extended_mcp_evals(output_path=Path("scorecards/mcp_extended_evals.json"))
    print(f"EXTENDED MCP EVALS: {report.passed_cases}/{report.total_cases} passed")
    if report.passed_cases != report.total_cases:
        failed = [c.case_id for c in report.cases if not c.passed]
        raise SystemExit(f"Extended MCP eval gate failed: {failed}")


if __name__ == "__main__":
    main()
