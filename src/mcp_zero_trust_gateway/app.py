"""FastAPI Streamable HTTP MCP governance gateway (MCP 2026-07-28 stateless spec).

Exposes:
- POST /mcp        (Streamable HTTP JSON-RPC 2.0 with Origin, header-mirror & Code Mode)
- GET/DELETE /mcp  (405 Method Not Allowed per stateless 2026-07-28 spec)
- GET /hitl/pending
- POST /hitl/{checkpoint_id}/approve | /reject | /execute
- GET /health, GET /metrics/summary, GET /audit/anchor
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, ValidationError

from mcp_zero_trust_gateway import API_VERSION
from mcp_zero_trust_gateway.audit_logger import HashChainedAuditLogger
from mcp_zero_trust_gateway.checkpoints import (
    CheckpointConflictError,
    CheckpointExpiredError,
    CheckpointNotFoundError,
    CheckpointTamperError,
    CheckpointTenantMismatchError,
    HITLCheckpointStore,
    RunCheckpointStore,
)
from mcp_zero_trust_gateway.contracts import (
    AgentRuntimePolicy,
    CallerRole,
    ExecutionAdapterKind,
    GatewayConfig,
    MCPCallerClaims,
    MCPJsonRpcRequest,
    MCPUpstreamServerSpec,
    StrictBaseModel,
    ToolCallRequest,
    ToolSpec,
)
from mcp_zero_trust_gateway.gatekeeper import (
    DryRunExecutionAdapter,
    ExecutionAdapter,
    MCPToolRegistry,
    ToolGatekeeper,
    UpstreamHTTPExecutionAdapter,
)
from mcp_zero_trust_gateway.security import (
    AuthVerificationError,
    HeaderInjectionError,
    JWTAuthVerifier,
    OriginForbiddenError,
    validate_header_value,
    validate_origin,
)

MCP_PROTOCOL_VERSION = "2026-07-28"
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2026-07-28", "2025-11-25")

_FORBIDDEN_POLICY_RULES: frozenset[str] = frozenset(
    {
        "READ_ONLY_BOUNDARY",
        "TOOL_CALL_RBAC_DENIED",
        "INSUFFICIENT_SCOPE",
        "OMNIBUS_SCOPE_FORBIDDEN",
        "TENANT_SERVER_DENIED",
    }
)


class HITLResolveRequest(StrictBaseModel):
    """Payload for manager /approve or /reject resolution (reviewer comes from JWT claims)."""

    review_note: str = Field(default="", max_length=500)
    execute_now: bool = False
    arguments: dict[str, Any] | None = None


class HITLExecuteRequest(StrictBaseModel):
    """Payload for executing a previously APPROVED checkpoint with tamper-checked arguments."""

    arguments: dict[str, Any] = Field(default_factory=dict)


@dataclass
class GatewayContainer:
    """Dependency bundle bound to FastAPI app.state.gateway."""

    config: GatewayConfig
    registry: MCPToolRegistry
    audit_logger: HashChainedAuditLogger
    hitl_store: HITLCheckpointStore
    run_store: RunCheckpointStore
    gatekeeper: ToolGatekeeper
    jwt_verifier: JWTAuthVerifier


def build_demo_registry() -> MCPToolRegistry:
    """Create a default pinned MCP server/tool catalog for local runs and demos."""
    registry = MCPToolRegistry()
    registry.register_server(
        MCPUpstreamServerSpec(
            server_id="erp_apapa_srv",
            base_url="https://erp.example.com/mcp",
            pin_sha256="a" * 64,
            allowed_tenants=frozenset({"tenant_apapa", "tenant_default"}),
        )
    )
    registry.register_tool(
        ToolSpec(
            name="lookup_invoice",
            server_id="erp_apapa_srv",
            access_tier="read",
            requires_hitl=False,
            required_scope="mcp:read:invoices",
            description="Read a demurrage invoice record by waybill number.",
            input_schema={
                "type": "object",
                "properties": {"waybill": {"type": "string"}},
                "required": ["waybill"],
            },
        )
    )
    registry.register_tool(
        ToolSpec(
            name="dispatch_objection",
            server_id="erp_apapa_srv",
            access_tier="destructive",
            requires_hitl=True,
            required_scope="mcp:write:objections",
            description="Dispatch a formal written demurrage objection to the shipping line.",
            input_schema={
                "type": "object",
                "properties": {
                    "waybill": {"type": "string"},
                    "overcharge_ngn": {"type": "integer"},
                },
                "required": ["waybill", "overcharge_ngn"],
            },
        )
    )
    return registry


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def load_config_from_env() -> GatewayConfig:
    """Load GatewayConfig from the single centralized Env Group."""
    origins_raw = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
    origins = tuple(item.strip() for item in origins_raw.split(",") if item.strip())
    adapter_raw = os.getenv("EXECUTION_ADAPTER", "dry_run_adapter").strip()
    adapter_kind: ExecutionAdapterKind = (
        "upstream_http_adapter"
        if adapter_raw == "upstream_http_adapter"
        else "dry_run_adapter"
    )
    return GatewayConfig(
        api_version=API_VERSION,
        gateway_audience=os.getenv(
            "GATEWAY_AUDIENCE", "https://mcp-zero-trust-gateway.local"
        ),
        allowed_origins=origins,
        dry_run_mode=_parse_bool_env("DRY_RUN_MODE", False),
        kill_switch_active=_parse_bool_env("KILL_SWITCH_ACTIVE", False),
        execution_adapter=adapter_kind,
        max_payload_bytes=int(os.getenv("MAX_PAYLOAD_BYTES", "262144")),
        upstream_timeout_seconds=float(os.getenv("UPSTREAM_TIMEOUT_SECONDS", "10.0")),
        hitl_ttl_seconds=int(os.getenv("HITL_TTL_SECONDS", "900")),
    )


def _policy_for_role(role: CallerRole, registry: MCPToolRegistry) -> AgentRuntimePolicy:
    """Derive deterministic runtime RBAC policy from verified JWT role claims."""
    all_names = frozenset(
        item["name"]
        for item in registry.search_tools(query="", tenant_id="", max_results=10)
    )
    # Include all registered tools; per-tool scope and tenant allowlists enforce exact access.
    all_registered = frozenset(registry._tools.keys()) or all_names
    return AgentRuntimePolicy(
        agent_id=f"mcp_role_{role}",
        read_only=(role == "viewer"),
        allowed_tools=all_registered,
        max_steps=20,
        max_repeated_calls=3,
    )


def _jsonrpc_result(
    req_id: str | int | None,
    result: dict[str, Any],
    *,
    status_code: int = 200,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"jsonrpc": "2.0", "id": req_id, "result": result},
        headers={"MCP-Protocol-Version": MCP_PROTOCOL_VERSION},
    )


def _jsonrpc_error(
    req_id: str | int | None,
    code: int,
    message: str,
    *,
    data: dict[str, Any] | None = None,
    status_code: int = 400,
) -> JSONResponse:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    body: dict[str, Any] = {"jsonrpc": "2.0", "error": err}
    if req_id is not None:
        body["id"] = req_id
    return JSONResponse(
        status_code=status_code,
        content=body,
        headers={"MCP-Protocol-Version": MCP_PROTOCOL_VERSION},
    )


def _validate_mcp_request_headers(
    request: Request,
    rpc_req: MCPJsonRpcRequest,
) -> tuple[bool, str]:
    """Validate CRLF safety and MCP 2026-07-28 mirrored metadata headers against body."""
    for header_name, header_val in request.headers.items():
        lowered = header_name.lower()
        if lowered.startswith(("mcp-", "x-mcp-")):
            try:
                validate_header_value(header_name, header_val)
            except HeaderInjectionError as exc:
                return False, str(exc)

    header_method = request.headers.get("mcp-method")
    if header_method is not None and header_method.strip() != rpc_req.method:
        return (
            False,
            f"Mcp-Method header '{header_method}' does not match body method '{rpc_req.method}'.",
        )

    header_name_val = request.headers.get("mcp-name")
    if rpc_req.method in {"tools/call", "resources/read", "prompts/get"}:
        body_target = rpc_req.params.get("name") or rpc_req.params.get("uri")
        if header_name_val is not None and str(body_target or "") != header_name_val.strip():
            return (
                False,
                f"Mcp-Name header '{header_name_val}' does not match body target '{body_target}'.",
            )

    raw_args = rpc_req.params.get("arguments")
    args_map = raw_args if isinstance(raw_args, dict) else {}
    for header_name, header_val in request.headers.items():
        lowered = header_name.lower()
        if lowered.startswith("mcp-param-"):
            param_key = lowered.removeprefix("mcp-param-")
            if param_key not in args_map:
                return False, f"Mcp-Param header '{header_name}' has no matching body argument."
            if str(args_map[param_key]) != header_val:
                return (
                    False,
                    f"Mcp-Param header '{header_name}' value disagrees with JSON-RPC body.",
                )

    return True, "ok"


def _code_mode_tool_definitions() -> list[dict[str, Any]]:
    """Return the two compact Code Mode primitives exposed to external MCP clients."""
    return [
        {
            "name": "search_tools",
            "description": (
                "Discover pinned upstream MCP tools authorized for your tenant without "
                "loading the full catalog schema."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "max_results": {"type": "integer", "minimum": 1, "maximum": 10},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
        {
            "name": "execute_tool",
            "description": (
                "Invoke a pinned upstream tool through the zero-trust ToolGatekeeper. "
                "Destructive tools pause and return a single-use HITL checkpoint."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_name": {"type": "string"},
                    "arguments": {"type": "object"},
                    "rationale": {"type": "string"},
                    "run_id": {"type": "string"},
                    "step_index": {"type": "integer", "minimum": 1},
                    "live_description": {"type": "string"},
                    "live_server_pin": {"type": "string"},
                },
                "required": ["tool_name", "arguments", "rationale"],
                "additionalProperties": False,
            },
        },
    ]


def create_app(
    *,
    config: GatewayConfig | None = None,
    db_path: str | Path | None = None,
    jwt_secret: str | None = None,
    audit_hmac_key: str | None = None,
    registry: MCPToolRegistry | None = None,
    execution_adapter: ExecutionAdapter | None = None,
) -> FastAPI:
    """Create and wire a zero-trust FastAPI Streamable HTTP MCP gateway instance."""
    resolved_config = config if config is not None else load_config_from_env()
    resolved_db = Path(db_path) if db_path is not None else Path("./data/mcp_gateway.db")
    resolved_jwt_secret = (
        jwt_secret if jwt_secret is not None else os.getenv("MCP_JWT_SECRET", "")
    )
    if len(resolved_jwt_secret.strip()) < 16:
        raise RuntimeError(
            "MCP_JWT_SECRET must be provided (>=16 chars) via Env Group or create_app()."
        )
    resolved_hmac_key = (
        audit_hmac_key if audit_hmac_key is not None else os.getenv("AUDIT_HMAC_KEY")
    )

    resolved_registry = registry if registry is not None else build_demo_registry()
    audit_logger = HashChainedAuditLogger(resolved_db, hmac_key=resolved_hmac_key)
    hitl_store = HITLCheckpointStore(
        resolved_db,
        default_ttl_seconds=resolved_config.hitl_ttl_seconds,
    )
    run_store = RunCheckpointStore(resolved_db)

    adapter: ExecutionAdapter
    if execution_adapter is not None:
        adapter = execution_adapter
    elif resolved_config.execution_adapter == "upstream_http_adapter":
        adapter = UpstreamHTTPExecutionAdapter(
            max_payload_bytes=resolved_config.max_payload_bytes
        )
    else:
        adapter = DryRunExecutionAdapter()

    gatekeeper = ToolGatekeeper(
        config=resolved_config,
        registry=resolved_registry,
        audit_logger=audit_logger,
        hitl_store=hitl_store,
        run_store=run_store,
        execution_adapter=adapter,
    )
    jwt_verifier = JWTAuthVerifier(
        secret_key=resolved_jwt_secret,
        expected_audience=resolved_config.gateway_audience,
    )

    container = GatewayContainer(
        config=resolved_config,
        registry=resolved_registry,
        audit_logger=audit_logger,
        hitl_store=hitl_store,
        run_store=run_store,
        gatekeeper=gatekeeper,
        jwt_verifier=jwt_verifier,
    )

    app = FastAPI(
        title="mcp-zero-trust-gateway",
        version=resolved_config.api_version,
    )
    app.state.gateway = container

    def authenticate(request: Request) -> MCPCallerClaims | JSONResponse:
        try:
            return container.jwt_verifier.verify_authorization_header(
                request.headers.get("authorization")
            )
        except AuthVerificationError as exc:
            return _jsonrpc_error(None, -32001, str(exc), status_code=401)

    @app.get("/health")
    def health() -> JSONResponse:
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "version": container.config.api_version,
                "protocol_version": MCP_PROTOCOL_VERSION,
                "dry_run_mode": container.config.dry_run_mode,
                "kill_switch_active": container.config.kill_switch_active,
                "execution_adapter": container.gatekeeper.execution_adapter.adapter_name,
                "hmac_keyed_audit": container.audit_logger.hash_algorithm == "HMAC-SHA256",
                "registered_tools": container.registry.total_tools(),
            },
        )

    @app.get("/audit/anchor")
    def audit_anchor(request: Request) -> JSONResponse:
        auth_result = authenticate(request)
        if isinstance(auth_result, JSONResponse):
            return auth_result
        anchor = container.audit_logger.get_anchor()
        return JSONResponse(status_code=200, content=anchor.model_dump())

    @app.get("/metrics/summary")
    def metrics_summary(request: Request) -> JSONResponse:
        auth_result = authenticate(request)
        if isinstance(auth_result, JSONResponse):
            return auth_result
        claims = auth_result
        events = container.audit_logger.list_events(tenant_id=claims.tenant_id, limit=500)
        pending = container.hitl_store.list_pending(tenant_id=claims.tenant_id)
        tenant_spans = [
            s for s in container.gatekeeper.emitted_spans if s.tenant_id == claims.tenant_id
        ]
        avg_latency = (
            round(sum(s.latency_ms for s in tenant_spans) / len(tenant_spans), 3)
            if tenant_spans
            else 0.0
        )
        anchor = container.audit_logger.get_anchor()
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": claims.tenant_id,
                "audit_events_count": len(events),
                "blocked_actions": sum(1 for e in events if e["decision"] == "deny"),
                "staged_hitl_actions": sum(
                    1 for e in events if e["decision"] == "stage_for_hitl"
                ),
                "executed_actions": sum(
                    1 for e in events if e["event_type"] == "ACTION_EXECUTED"
                ),
                "quarantined_outputs": sum(
                    1 for e in events if e["event_type"] == "TOOL_OUTPUT_QUARANTINED"
                ),
                "pending_checkpoints": len(pending),
                "telemetry_spans_emitted": len(tenant_spans),
                "avg_latency_ms": avg_latency,
                "audit_chain_valid": anchor.chain_valid,
            },
        )

    @app.get("/mcp")
    @app.delete("/mcp")
    def mcp_method_not_allowed() -> JSONResponse:
        return JSONResponse(
            status_code=405,
            content={
                "detail": (
                    "Stateless MCP 2026-07-28 Streamable HTTP accepts POST only; "
                    "GET and DELETE are not allowed."
                )
            },
            headers={"Allow": "POST", "MCP-Protocol-Version": MCP_PROTOCOL_VERSION},
        )

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> Response:
        try:
            validate_origin(
                request.headers.get("origin"),
                container.config.allowed_origins,
            )
        except OriginForbiddenError as exc:
            return _jsonrpc_error(None, -32020, str(exc), status_code=403)

        auth_result = authenticate(request)
        if isinstance(auth_result, JSONResponse):
            return auth_result
        claims = auth_result

        raw_body = await request.body()
        if len(raw_body) > container.config.max_payload_bytes:
            return _jsonrpc_error(
                None,
                -32021,
                f"Request body exceeds max_payload_bytes ({container.config.max_payload_bytes}).",
                status_code=413,
            )

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _jsonrpc_error(None, -32700, "Parse error: invalid JSON.", status_code=400)

        if not isinstance(parsed, dict):
            return _jsonrpc_error(
                None,
                -32600,
                "Invalid Request: JSON-RPC envelope must be an object.",
                status_code=400,
            )

        if "method" not in parsed and ("result" in parsed or "error" in parsed):
            return _jsonrpc_error(
                None,
                -32600,
                "Clients must not send JSON-RPC responses over Streamable HTTP.",
                status_code=400,
            )

        try:
            rpc_req = MCPJsonRpcRequest.model_validate(parsed)
        except ValidationError as exc:
            return _jsonrpc_error(
                None,
                -32600,
                f"Invalid JSON-RPC request: {exc.error_count()} validation error(s).",
                status_code=400,
            )

        headers_ok, header_err = _validate_mcp_request_headers(request, rpc_req)
        if not headers_ok:
            return _jsonrpc_error(rpc_req.id, -32600, header_err, status_code=400)

        # Accepted JSON-RPC notification -> 202 Accepted with empty body (no id).
        if rpc_req.id is None or rpc_req.method.startswith("notifications/"):
            container.audit_logger.append(
                run_id="mcp_notification",
                tenant_id=claims.tenant_id,
                agent_id=f"mcp_role_{claims.role}",
                actor_sub=claims.sub,
                event_type="MCP_NOTIFICATION_ACCEPTED",
                payload={"method": rpc_req.method},
            )
            return Response(
                status_code=202,
                headers={"MCP-Protocol-Version": MCP_PROTOCOL_VERSION},
            )

        if rpc_req.method == "server/discover":
            return _jsonrpc_result(
                rpc_req.id,
                {
                    "resultType": "complete",
                    "serverInfo": {
                        "name": "mcp-zero-trust-gateway",
                        "version": container.config.api_version,
                    },
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                    "codeMode": True,
                    "capabilities": {"tools": {"listChanged": False}},
                },
            )

        if rpc_req.method == "tools/list":
            return _jsonrpc_result(
                rpc_req.id,
                {
                    "resultType": "complete",
                    "tools": _code_mode_tool_definitions(),
                },
            )

        if rpc_req.method == "tools/call":
            primitive_name = rpc_req.params.get("name")
            primitive_args = rpc_req.params.get("arguments", {})
            if not isinstance(primitive_args, dict):
                return _jsonrpc_error(
                    rpc_req.id, -32602, "params.arguments must be a JSON object.", status_code=400
                )

            if primitive_name == "search_tools":
                query = str(primitive_args.get("query", ""))
                raw_limit = primitive_args.get("max_results", 5)
                max_results = int(raw_limit) if isinstance(raw_limit, int) else 5
                matches = container.registry.search_tools(
                    query=query,
                    tenant_id=claims.tenant_id,
                    max_results=max_results,
                )
                return _jsonrpc_result(
                    rpc_req.id,
                    {
                        "resultType": "complete",
                        "tools": matches,
                        "total_catalog_size": container.registry.total_tools(),
                    },
                )

            if primitive_name == "execute_tool":
                tool_name = str(primitive_args.get("tool_name", ""))
                tool_args = primitive_args.get("arguments", {})
                rationale = str(primitive_args.get("rationale", "MCP tool call"))
                run_id = str(primitive_args.get("run_id", f"run_{rpc_req.id}"))
                raw_step = primitive_args.get("step_index", 1)
                step_index = int(raw_step) if isinstance(raw_step, int) else 1
                live_desc = primitive_args.get("live_description")
                live_pin = primitive_args.get("live_server_pin")
                if not isinstance(tool_args, dict):
                    return _jsonrpc_error(
                        rpc_req.id,
                        -32602,
                        "execute_tool 'arguments' must be a JSON object.",
                        status_code=400,
                    )

                try:
                    call_req = ToolCallRequest(
                        run_id=run_id,
                        step_index=step_index,
                        agent_id=f"mcp_role_{claims.role}",
                        requester_id=claims.sub,
                        tool_name=tool_name,
                        arguments=tool_args,
                        rationale=rationale,
                    )
                except ValidationError as exc:
                    return _jsonrpc_error(
                        rpc_req.id,
                        -32602,
                        f"Invalid execute_tool arguments: {exc.error_count()} error(s).",
                        status_code=400,
                    )

                policy = _policy_for_role(claims.role, container.registry)
                outcome = container.gatekeeper.execute_tool(
                    request=call_req,
                    claims=claims,
                    policy=policy,
                    live_description=str(live_desc) if live_desc is not None else None,
                    live_server_pin=str(live_pin) if live_pin is not None else None,
                )
                gate = outcome.gate_result

                if gate.decision == "deny":
                    http_code = 403 if gate.policy_rule in _FORBIDDEN_POLICY_RULES else 200
                    return _jsonrpc_error(
                        rpc_req.id,
                        -32020,
                        gate.reason,
                        data={
                            "policy_rule": gate.policy_rule,
                            "audit_sequence_id": gate.audit_sequence_id,
                        },
                        status_code=http_code,
                    )

                if gate.decision == "stage_for_hitl":
                    return _jsonrpc_result(
                        rpc_req.id,
                        {
                            "resultType": "input_required",
                            "gate_decision": gate.decision,
                            "policy_rule": gate.policy_rule,
                            "checkpoint_id": gate.staging_id,
                            "args_sha256": gate.args_sha256,
                            "reason": gate.reason,
                            "audit_sequence_id": gate.audit_sequence_id,
                        },
                    )

                return _jsonrpc_result(
                    rpc_req.id,
                    {
                        "resultType": "complete",
                        "gate_decision": gate.decision,
                        "executed": outcome.executed,
                        "output": (
                            outcome.sanitized_output.payload
                            if outcome.sanitized_output is not None
                            else None
                        ),
                        "quarantined": (
                            outcome.sanitized_output.quarantined
                            if outcome.sanitized_output is not None
                            else False
                        ),
                        "otel_span": outcome.telemetry_span.to_otel_attributes(),
                    },
                )

            return _jsonrpc_error(
                rpc_req.id,
                -32020,
                (
                    f"Direct tool invocation '{primitive_name}' is blocked in Code Mode. "
                    "Use 'search_tools' and 'execute_tool'."
                ),
                data={"policy_rule": "CODE_MODE_BYPASS_BLOCKED"},
                status_code=403,
            )

        return _jsonrpc_error(
            rpc_req.id,
            -32601,
            f"Method '{rpc_req.method}' not found.",
            status_code=404,
        )

    @app.get("/hitl/pending")
    def hitl_pending(request: Request) -> JSONResponse:
        auth_result = authenticate(request)
        if isinstance(auth_result, JSONResponse):
            return auth_result
        claims = auth_result
        items = container.hitl_store.list_pending(tenant_id=claims.tenant_id)
        return JSONResponse(
            status_code=200,
            content={
                "tenant_id": claims.tenant_id,
                "pending": [item.model_dump() for item in items],
            },
        )

    @app.post("/hitl/{checkpoint_id}/approve")
    async def hitl_approve(checkpoint_id: str, request: Request) -> JSONResponse:
        auth_result = authenticate(request)
        if isinstance(auth_result, JSONResponse):
            return auth_result
        claims = auth_result

        raw = await request.body()
        try:
            body_dict = json.loads(raw.decode("utf-8")) if raw else {}
            payload = HITLResolveRequest.model_validate(body_dict)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            return JSONResponse(status_code=400, content={"detail": str(exc)})

        try:
            resolved = container.gatekeeper.resolve_checkpoint(
                checkpoint_id=checkpoint_id,
                reviewer_claims=claims,
                approve=True,
                review_note=payload.review_note,
            )
            response_body: dict[str, Any] = {"checkpoint": resolved.model_dump()}
            if payload.execute_now:
                if payload.arguments is None:
                    return JSONResponse(
                        status_code=400,
                        content={"detail": "arguments are required when execute_now=true."},
                    )
                consumed, sanitized, span = container.gatekeeper.execute_approved_checkpoint(
                    checkpoint_id=checkpoint_id,
                    caller_claims=claims,
                    arguments=payload.arguments,
                )
                response_body["checkpoint"] = consumed.model_dump()
                response_body["execution"] = sanitized.payload
                response_body["otel_span"] = span.to_otel_attributes()
            return JSONResponse(status_code=200, content=response_body)
        except (PermissionError, CheckpointTenantMismatchError) as exc:
            return JSONResponse(status_code=403, content={"detail": str(exc)})
        except CheckpointNotFoundError as exc:
            return JSONResponse(status_code=404, content={"detail": str(exc)})
        except CheckpointConflictError as exc:
            return JSONResponse(status_code=409, content={"detail": str(exc)})
        except CheckpointExpiredError as exc:
            return JSONResponse(status_code=410, content={"detail": str(exc)})
        except CheckpointTamperError as exc:
            return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.post("/hitl/{checkpoint_id}/reject")
    async def hitl_reject(checkpoint_id: str, request: Request) -> JSONResponse:
        auth_result = authenticate(request)
        if isinstance(auth_result, JSONResponse):
            return auth_result
        claims = auth_result

        raw = await request.body()
        try:
            body_dict = json.loads(raw.decode("utf-8")) if raw else {}
            payload = HITLResolveRequest.model_validate(body_dict)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            return JSONResponse(status_code=400, content={"detail": str(exc)})

        try:
            resolved = container.gatekeeper.resolve_checkpoint(
                checkpoint_id=checkpoint_id,
                reviewer_claims=claims,
                approve=False,
                review_note=payload.review_note,
            )
            return JSONResponse(status_code=200, content={"checkpoint": resolved.model_dump()})
        except (PermissionError, CheckpointTenantMismatchError) as exc:
            return JSONResponse(status_code=403, content={"detail": str(exc)})
        except CheckpointNotFoundError as exc:
            return JSONResponse(status_code=404, content={"detail": str(exc)})
        except CheckpointConflictError as exc:
            return JSONResponse(status_code=409, content={"detail": str(exc)})
        except CheckpointExpiredError as exc:
            return JSONResponse(status_code=410, content={"detail": str(exc)})

    @app.post("/hitl/{checkpoint_id}/execute")
    async def hitl_execute(checkpoint_id: str, request: Request) -> JSONResponse:
        auth_result = authenticate(request)
        if isinstance(auth_result, JSONResponse):
            return auth_result
        claims = auth_result

        raw = await request.body()
        try:
            body_dict = json.loads(raw.decode("utf-8")) if raw else {}
            payload = HITLExecuteRequest.model_validate(body_dict)
        except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
            return JSONResponse(status_code=400, content={"detail": str(exc)})

        try:
            consumed, sanitized, span = container.gatekeeper.execute_approved_checkpoint(
                checkpoint_id=checkpoint_id,
                caller_claims=claims,
                arguments=payload.arguments,
            )
            return JSONResponse(
                status_code=200,
                content={
                    "checkpoint": consumed.model_dump(),
                    "execution": sanitized.payload,
                    "quarantined": sanitized.quarantined,
                    "otel_span": span.to_otel_attributes(),
                },
            )
        except (PermissionError, CheckpointTenantMismatchError) as exc:
            return JSONResponse(status_code=403, content={"detail": str(exc)})
        except CheckpointNotFoundError as exc:
            return JSONResponse(status_code=404, content={"detail": str(exc)})
        except CheckpointConflictError as exc:
            return JSONResponse(status_code=409, content={"detail": str(exc)})
        except CheckpointExpiredError as exc:
            return JSONResponse(status_code=410, content={"detail": str(exc)})
        except CheckpointTamperError as exc:
            return JSONResponse(status_code=400, content={"detail": str(exc)})

    return app
