"""Deterministic ToolGatekeeper, Code Mode registry, budget tracker, and execution adapters.

Separates tool discovery (search_tools) from policy-gated execution (execute_tool),
enforces SHA-256 tool-description rug-pull pinning, two-layer shadow-pilot safety locks
(DRY_RUN_MODE + dry_run_adapter), single-use HITL execution, and OpenTelemetry span emission.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

import httpx

from mcp_zero_trust_gateway.audit_logger import HashChainedAuditLogger
from mcp_zero_trust_gateway.checkpoints import HITLCheckpointStore, RunCheckpointStore
from mcp_zero_trust_gateway.contracts import (
    AgentRuntimePolicy,
    GateResult,
    GatewayConfig,
    HITLCheckpointRecord,
    MCPCallerClaims,
    MCPUpstreamServerSpec,
    RunCheckpoint,
    SanitizedToolOutput,
    SecretContext,
    TelemetrySpan,
    ToolCallRequest,
    ToolSpec,
    compute_canonical_args_hash,
)
from mcp_zero_trust_gateway.security import (
    InboundToolOutputScanner,
    SSRFBlockedError,
    StaticInjectionFirewall,
    validate_upstream_url,
)


class UpstreamExecutionError(Exception):
    """Raised when an upstream MCP execution adapter fails, times out, or trips breaker."""


class CircuitBreakerOpenError(UpstreamExecutionError):
    """Raised when repeated upstream failures open the server circuit breaker."""


class PayloadTooLargeError(UpstreamExecutionError):
    """Raised when an upstream response exceeds max_payload_bytes."""


class ExecutionAdapter(Protocol):
    """Injectable outbound execution boundary (defaults to DryRunExecutionAdapter)."""

    @property
    def adapter_name(self) -> str: ...

    def execute(
        self,
        *,
        tool_spec: ToolSpec,
        server_spec: MCPUpstreamServerSpec,
        arguments: dict[str, Any],
        idempotency_key: str,
        secret_context: SecretContext | None = None,
    ) -> dict[str, Any]: ...


@dataclass
class DryRunExecutionAdapter:
    """Default shadow-pilot adapter that records intent with zero outbound network calls."""

    executed_calls: list[dict[str, Any]] = field(default_factory=list)

    @property
    def adapter_name(self) -> str:
        return "dry_run_adapter"

    def execute(
        self,
        *,
        tool_spec: ToolSpec,
        server_spec: MCPUpstreamServerSpec,
        arguments: dict[str, Any],
        idempotency_key: str,
        secret_context: SecretContext | None = None,
    ) -> dict[str, Any]:
        record = {
            "status": "simulated_dry_run",
            "adapter": self.adapter_name,
            "tool_name": tool_spec.name,
            "server_id": server_spec.server_id,
            "idempotency_key": idempotency_key,
            "credential_injected": secret_context is not None,
            "detail": (
                f"Dry-run simulation: would execute '{tool_spec.name}' on "
                f"pinned server '{server_spec.server_id}'."
            ),
        }
        self.executed_calls.append(
            {
                "tool_name": tool_spec.name,
                "server_id": server_spec.server_id,
                "idempotency_key": idempotency_key,
                "args_sha256": compute_canonical_args_hash(arguments),
            }
        )
        return record


class UpstreamHTTPExecutionAdapter:
    """Live HTTPS upstream MCP adapter with SSRF blocking, timeout, size cap, and breaker.

    Never forwards caller OAuth tokens (zero token passthrough); injects only scoped
    downstream credentials via SecretContext at the deterministic execution boundary.
    """

    def __init__(
        self,
        *,
        max_payload_bytes: int = 262_144,
        failure_threshold: int = 3,
        transport: httpx.BaseTransport | None = None,
        allow_http_localhost: bool = False,
    ) -> None:
        self._max_payload_bytes = max_payload_bytes
        self._failure_threshold = failure_threshold
        self._transport = transport
        self._allow_http_localhost = allow_http_localhost
        self._consecutive_failures: dict[str, int] = defaultdict(int)

    @property
    def adapter_name(self) -> str:
        return "upstream_http_adapter"

    def is_circuit_open(self, server_id: str) -> bool:
        return self._consecutive_failures[server_id] >= self._failure_threshold

    def reset_circuit(self, server_id: str) -> None:
        self._consecutive_failures[server_id] = 0

    def execute(
        self,
        *,
        tool_spec: ToolSpec,
        server_spec: MCPUpstreamServerSpec,
        arguments: dict[str, Any],
        idempotency_key: str,
        secret_context: SecretContext | None = None,
    ) -> dict[str, Any]:
        if self.is_circuit_open(server_spec.server_id):
            raise CircuitBreakerOpenError(
                f"Circuit breaker OPEN for upstream server '{server_spec.server_id}'."
            )

        target_url = validate_upstream_url(
            server_spec.base_url,
            allow_http_localhost=self._allow_http_localhost,
        )
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Idempotency-Key": idempotency_key,
            "X-MCP-Server-Pin": server_spec.pin_sha256,
        }
        if secret_context is not None:
            headers["Authorization"] = f"Bearer {secret_context.api_token.get_secret_value()}"

        rpc_body = {
            "jsonrpc": "2.0",
            "id": idempotency_key,
            "method": "tools/call",
            "params": {"name": tool_spec.name, "arguments": arguments},
        }

        try:
            with httpx.Client(
                timeout=server_spec.timeout_seconds,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                response = client.post(target_url, json=rpc_body, headers=headers)
        except httpx.TimeoutException as exc:
            self._consecutive_failures[server_spec.server_id] += 1
            raise UpstreamExecutionError(
                f"Upstream timeout calling '{server_spec.server_id}'."
            ) from exc
        except httpx.HTTPError as exc:
            self._consecutive_failures[server_spec.server_id] += 1
            raise UpstreamExecutionError(
                f"Upstream HTTP failure calling '{server_spec.server_id}': {exc}"
            ) from exc

        if 300 <= response.status_code < 400:
            location = response.headers.get("location", "")
            self._consecutive_failures[server_spec.server_id] += 1
            try:
                validate_upstream_url(
                    location,
                    allow_http_localhost=self._allow_http_localhost,
                )
            except SSRFBlockedError as exc:
                raise SSRFBlockedError(
                    f"Blocked unsafe redirect hop from '{server_spec.server_id}': {exc}"
                ) from exc
            raise UpstreamExecutionError(
                "Upstream redirects are disabled by zero-trust policy "
                f"(HTTP {response.status_code})."
            )

        raw_bytes = response.content
        if len(raw_bytes) > self._max_payload_bytes:
            self._consecutive_failures[server_spec.server_id] += 1
            raise PayloadTooLargeError(
                f"Upstream payload ({len(raw_bytes)} bytes) exceeds cap "
                f"({self._max_payload_bytes} bytes)."
            )

        if response.status_code >= 400:
            self._consecutive_failures[server_spec.server_id] += 1
            raise UpstreamExecutionError(
                f"Upstream server '{server_spec.server_id}' returned HTTP {response.status_code}."
            )

        self._consecutive_failures[server_spec.server_id] = 0
        try:
            decoded = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UpstreamExecutionError("Upstream server returned invalid JSON.") from exc
        if not isinstance(decoded, dict):
            return {"result": decoded}
        return decoded


class RuntimeBudgetTracker:
    """Deterministic step, repeated-call loop, token, and USD cost guard outside LLM control."""

    def __init__(self) -> None:
        self._steps: dict[str, int] = defaultdict(int)
        self._call_signatures: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._tokens: dict[str, int] = defaultdict(int)
        self._cost_usd: dict[str, float] = defaultdict(float)

    def check_and_record_call(
        self,
        *,
        run_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        policy: AgentRuntimePolicy,
        tokens_delta: int = 0,
        cost_delta_usd: float = 0.0,
    ) -> tuple[bool, str, str]:
        """Validate run budgets before allowing a tool call."""
        next_steps = self._steps[run_id] + 1
        if next_steps > policy.max_steps:
            return (
                False,
                "MAX_STEPS_EXCEEDED",
                f"Run '{run_id}' exceeded max_steps ({policy.max_steps}).",
            )

        signature = f"{tool_name}:{compute_canonical_args_hash(arguments)}"
        next_repeat = self._call_signatures[run_id][signature] + 1
        if next_repeat > policy.max_repeated_calls:
            return (
                False,
                "REPEATED_CALL_LOOP",
                f"Run '{run_id}' repeated '{tool_name}' with identical args "
                f"more than {policy.max_repeated_calls} times.",
            )

        next_tokens = self._tokens[run_id] + max(0, tokens_delta)
        if next_tokens > policy.max_tokens:
            return (
                False,
                "MAX_TOKENS_EXCEEDED",
                f"Run '{run_id}' exceeded max_tokens ({policy.max_tokens}).",
            )

        next_cost = self._cost_usd[run_id] + max(0.0, cost_delta_usd)
        if next_cost > policy.max_cost_usd:
            return (
                False,
                "MAX_COST_EXCEEDED",
                f"Run '{run_id}' exceeded max_cost_usd (${policy.max_cost_usd:.2f}).",
            )

        self._steps[run_id] = next_steps
        self._call_signatures[run_id][signature] = next_repeat
        self._tokens[run_id] = next_tokens
        self._cost_usd[run_id] = next_cost
        return True, "BUDGET_OK", "Within runtime step, loop, token, and cost budgets."


class MCPToolRegistry:
    """Pinned upstream MCP server and tool catalog supporting Code Mode discovery."""

    def __init__(self) -> None:
        self._servers: dict[str, MCPUpstreamServerSpec] = {}
        self._tools: dict[str, ToolSpec] = {}

    def register_server(self, server: MCPUpstreamServerSpec) -> None:
        self._servers[server.server_id] = server

    def register_tool(self, tool: ToolSpec) -> None:
        if tool.server_id not in self._servers:
            raise ValueError(
                f"Cannot register tool '{tool.name}': server '{tool.server_id}' is not pinned."
            )
        self._tools[tool.name] = tool

    def get_server(self, server_id: str) -> MCPUpstreamServerSpec | None:
        return self._servers.get(server_id)

    def get_tool(self, tool_name: str) -> ToolSpec | None:
        return self._tools.get(tool_name)

    def total_tools(self) -> int:
        return len(self._tools)

    def search_tools(
        self,
        *,
        query: str,
        tenant_id: str,
        max_results: int = 5,
    ) -> list[dict[str, Any]]:
        """Code Mode discovery: return bounded compact tool slices scoped to tenant_id."""
        capped_limit = max(1, min(max_results, 10))
        terms = [t.strip().lower() for t in query.split() if t.strip()]
        scored: list[tuple[int, ToolSpec]] = []

        for tool in self._tools.values():
            server = self._servers.get(tool.server_id)
            if server is None:
                continue
            if server.allowed_tenants and tenant_id not in server.allowed_tenants:
                continue
            haystack = f"{tool.name} {tool.description} {tool.server_id}".lower()
            if not terms:
                scored.append((1, tool))
                continue
            hits = sum(1 for term in terms if term in haystack)
            if hits > 0:
                scored.append((hits, tool))

        scored.sort(key=lambda pair: (-pair[0], pair[1].name))
        return [
            {
                "name": tool.name,
                "server_id": tool.server_id,
                "access_tier": tool.access_tier,
                "requires_hitl": tool.requires_hitl,
                "required_scope": tool.required_scope,
                "description": tool.description,
                "description_sha256": tool.description_sha256,
                "input_schema": tool.input_schema,
            }
            for _, tool in scored[:capped_limit]
        ]


@dataclass(frozen=True)
class ExecutionOutcome:
    """Unified deterministic output returned by Code Mode execute_tool and HITL resume."""

    gate_result: GateResult
    executed: bool
    sanitized_output: SanitizedToolOutput | None
    telemetry_span: TelemetrySpan


class ToolGatekeeper:
    """Central zero-trust policy chokepoint for all MCP tool calls and HITL approvals."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        registry: MCPToolRegistry,
        audit_logger: HashChainedAuditLogger,
        hitl_store: HITLCheckpointStore,
        run_store: RunCheckpointStore,
        execution_adapter: ExecutionAdapter | None = None,
    ) -> None:
        self.config = config
        self.registry = registry
        self.audit_logger = audit_logger
        self.hitl_store = hitl_store
        self.run_store = run_store
        self.execution_adapter: ExecutionAdapter = (
            execution_adapter if execution_adapter is not None else DryRunExecutionAdapter()
        )
        self.firewall = StaticInjectionFirewall()
        self.output_scanner = InboundToolOutputScanner(audit_logger=audit_logger)
        self.budget_tracker = RuntimeBudgetTracker()
        self.emitted_spans: list[TelemetrySpan] = []

    def _deny(
        self,
        *,
        request: ToolCallRequest,
        tenant_id: str,
        actor_sub: str,
        event_type: str,
        policy_rule: str,
        reason: str,
        extra_payload: dict[str, Any] | None = None,
    ) -> GateResult:
        payload: dict[str, Any] = {
            "policy_rule": policy_rule,
            "reason": reason,
            "step_index": request.step_index,
        }
        if extra_payload:
            payload.update(extra_payload)
        seq_id, entry_hash = self.audit_logger.append(
            run_id=request.run_id,
            tenant_id=tenant_id,
            agent_id=request.agent_id,
            actor_sub=actor_sub,
            event_type=event_type,
            tool_name=request.tool_name,
            decision="deny",
            payload=payload,
        )
        return GateResult(
            decision="deny",
            policy_rule=policy_rule,
            reason=reason,
            audit_sequence_id=seq_id,
            audit_hash=entry_hash,
        )

    def evaluate_call(
        self,
        *,
        request: ToolCallRequest,
        claims: MCPCallerClaims,
        policy: AgentRuntimePolicy,
        live_description: str | None = None,
        live_server_pin: str | None = None,
        now: datetime | None = None,
    ) -> GateResult:
        """Deterministically evaluate a tool call before any upstream adapter executes."""
        tenant_id = claims.tenant_id
        actor_sub = claims.sub

        tool = self.registry.get_tool(request.tool_name)
        if tool is None:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="TOOL_CALL_DENIED",
                policy_rule="UNKNOWN_TOOL",
                reason=f"Tool '{request.tool_name}' is not registered in the pinned catalog.",
            )

        server = self.registry.get_server(tool.server_id)
        if server is None:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="TOOL_CALL_DENIED",
                policy_rule="UNPINNED_MCP_SERVER",
                reason=f"Upstream server '{tool.server_id}' is not pinned in the allowlist.",
            )

        if server.allowed_tenants and tenant_id not in server.allowed_tenants:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="TENANT_ISOLATION_DENIED",
                policy_rule="TENANT_SERVER_DENIED",
                reason=f"Tenant '{tenant_id}' is not authorized for server '{server.server_id}'.",
            )

        if live_server_pin is not None and live_server_pin != server.pin_sha256:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="MCP_SERVER_PIN_MISMATCH",
                policy_rule="SERVER_PIN_MISMATCH",
                reason=f"Live pin for '{server.server_id}' does not match pinned SHA-256.",
            )

        if live_description is not None and not tool.verify_description_hash(live_description):
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="MCP_RUG_PULL_BLOCKED",
                policy_rule="TOOL_PIN_MISMATCH",
                reason=(
                    f"Tool '{tool.name}' live description hash differs from pinned "
                    "description_sha256 (possible rug pull)."
                ),
            )

        if self.config.kill_switch_active and tool.access_tier in {"write", "destructive"}:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="KILL_SWITCH_BLOCKED",
                policy_rule="EMERGENCY_KILL_SWITCH_ACTIVE",
                reason="Emergency kill switch blocks all write/destructive MCP calls.",
            )

        if policy.read_only and tool.access_tier in {"write", "destructive"}:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="TOOL_CALL_RBAC_DENIED",
                policy_rule="READ_ONLY_BOUNDARY",
                reason=f"Agent '{policy.agent_id}' is read_only and cannot call '{tool.name}'.",
            )

        if tool.name not in policy.allowed_tools:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="TOOL_CALL_RBAC_DENIED",
                policy_rule="TOOL_CALL_RBAC_DENIED",
                reason=f"Tool '{tool.name}' is outside allowlist for agent '{policy.agent_id}'.",
            )

        if tool.access_tier in {"write", "destructive"} and any(
            "*" in scope for scope in claims.scopes
        ):
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="TOOL_CALL_SCOPE_DENIED",
                policy_rule="OMNIBUS_SCOPE_FORBIDDEN",
                reason="Wildcard/omnibus OAuth scopes are forbidden for write/destructive tools.",
            )

        if not claims.has_scope(tool.required_scope):
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="TOOL_CALL_SCOPE_DENIED",
                policy_rule="INSUFFICIENT_SCOPE",
                reason=(
                    f"Caller '{actor_sub}' lacks required OAuth scope '{tool.required_scope}' "
                    f"for tool '{tool.name}'."
                ),
            )

        inj_matches = self.firewall.scan_payload(
            {"arguments": request.arguments, "rationale": request.rationale}
        )
        if inj_matches:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="PROMPT_INJECTION_BLOCKED",
                policy_rule="PROMPT_INJECTION_BLOCKED",
                reason=f"Outbound prompt-injection patterns detected: {', '.join(inj_matches)}.",
                extra_payload={"matched_rules": inj_matches},
            )

        budget_ok, budget_rule, budget_reason = self.budget_tracker.check_and_record_call(
            run_id=request.run_id,
            tool_name=request.tool_name,
            arguments=request.arguments,
            policy=policy,
        )
        if not budget_ok:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="BUDGET_GUARD_BLOCKED",
                policy_rule=budget_rule,
                reason=budget_reason,
            )

        if self.config.dry_run_mode and tool.access_tier in {"write", "destructive"}:
            return self._deny(
                request=request,
                tenant_id=tenant_id,
                actor_sub=actor_sub,
                event_type="DRY_RUN_SHADOW_SIMULATED",
                policy_rule="DRY_RUN_MODE_ACTIVE",
                reason=(
                    f"DRY_RUN_MODE=true blocked live staging/execution of '{tool.name}' "
                    "while recording simulated audit intent."
                ),
                extra_payload={"arguments": request.arguments},
            )

        if tool.requires_hitl or tool.access_tier == "destructive":
            checkpoint = self.hitl_store.stage(
                run_id=request.run_id,
                tenant_id=tenant_id,
                requester_sub=actor_sub,
                agent_id=request.agent_id,
                tool_name=tool.name,
                server_id=server.server_id,
                arguments=request.arguments,
                rationale=request.rationale,
                ttl_seconds=self.config.hitl_ttl_seconds,
                now=now,
            )
            self.run_store.save(
                RunCheckpoint(
                    checkpoint_id=f"runchk_{checkpoint.checkpoint_id}",
                    run_id=request.run_id,
                    agent_id=request.agent_id,
                    requester_id=actor_sub,
                    step_index=request.step_index,
                    status="paused_hitl",
                    staging_id=checkpoint.checkpoint_id,
                    state={
                        "tool_name": tool.name,
                        "server_id": server.server_id,
                        "args_sha256": checkpoint.args_sha256,
                        "arguments": request.arguments,
                    },
                )
            )
            seq_id, entry_hash = self.audit_logger.append(
                run_id=request.run_id,
                tenant_id=tenant_id,
                agent_id=request.agent_id,
                actor_sub=actor_sub,
                event_type="TOOL_STAGED_FOR_HITL",
                tool_name=tool.name,
                decision="stage_for_hitl",
                payload={
                    "checkpoint_id": checkpoint.checkpoint_id,
                    "args_sha256": checkpoint.args_sha256,
                    "server_id": server.server_id,
                    "arguments": request.arguments,
                },
            )
            return GateResult(
                decision="stage_for_hitl",
                policy_rule="RULE_DESTRUCTIVE_REQUIRES_HITL",
                reason=(
                    f"Tool '{tool.name}' requires human approval. "
                    f"Locked checkpoint: {checkpoint.checkpoint_id}."
                ),
                staging_id=checkpoint.checkpoint_id,
                args_sha256=checkpoint.args_sha256,
                audit_sequence_id=seq_id,
                audit_hash=entry_hash,
            )

        seq_id, entry_hash = self.audit_logger.append(
            run_id=request.run_id,
            tenant_id=tenant_id,
            agent_id=request.agent_id,
            actor_sub=actor_sub,
            event_type="TOOL_CALL_ALLOWED",
            tool_name=tool.name,
            decision="allow",
            payload={"server_id": server.server_id, "arguments": request.arguments},
        )
        return GateResult(
            decision="allow",
            policy_rule="POLICY_ALLOW",
            reason=f"Tool '{tool.name}' passed zero-trust policy checks.",
            audit_sequence_id=seq_id,
            audit_hash=entry_hash,
        )

    def execute_tool(
        self,
        *,
        request: ToolCallRequest,
        claims: MCPCallerClaims,
        policy: AgentRuntimePolicy,
        live_description: str | None = None,
        live_server_pin: str | None = None,
        secret_context: SecretContext | None = None,
        now: datetime | None = None,
    ) -> ExecutionOutcome:
        """Code Mode chokepoint: evaluate, execute if allowed, scan output, emit telemetry."""
        started = time.perf_counter()
        gate_result = self.evaluate_call(
            request=request,
            claims=claims,
            policy=policy,
            live_description=live_description,
            live_server_pin=live_server_pin,
            now=now,
        )
        tool = self.registry.get_tool(request.tool_name)
        server_id = tool.server_id if tool is not None else "unknown_server"

        if gate_result.decision != "allow" or tool is None:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
            span = TelemetrySpan(
                run_id=request.run_id,
                agent_id=request.agent_id,
                tenant_id=claims.tenant_id,
                model_tier=policy.default_model_tier,
                tool_name=request.tool_name,
                server_id=server_id,
                gate_decision=gate_result.decision,
                latency_ms=latency_ms,
            )
            self.emitted_spans.append(span)
            return ExecutionOutcome(
                gate_result=gate_result,
                executed=False,
                sanitized_output=None,
                telemetry_span=span,
            )

        server = self.registry.get_server(tool.server_id)
        if server is None:
            raise RuntimeError(f"Pinned server '{tool.server_id}' vanished after evaluation.")

        idempotency_key = f"{request.run_id}:step:{request.step_index}:{tool.name}"
        raw_result = self.execution_adapter.execute(
            tool_spec=tool,
            server_spec=server,
            arguments=request.arguments,
            idempotency_key=idempotency_key,
            secret_context=secret_context,
        )
        sanitized = self.output_scanner.scan(
            tool_name=tool.name,
            raw_payload=raw_result,
            run_id=request.run_id,
            tenant_id=claims.tenant_id,
            agent_id=request.agent_id,
            actor_sub=claims.sub,
        )
        self.audit_logger.append(
            run_id=request.run_id,
            tenant_id=claims.tenant_id,
            agent_id=request.agent_id,
            actor_sub=claims.sub,
            event_type="TOOL_RESULT_RECORDED",
            tool_name=tool.name,
            decision="allow",
            payload={
                "adapter": self.execution_adapter.adapter_name,
                "quarantined": sanitized.quarantined,
                "matched_rules": sanitized.matched_rules,
            },
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        span = TelemetrySpan(
            run_id=request.run_id,
            agent_id=request.agent_id,
            tenant_id=claims.tenant_id,
            model_tier=policy.default_model_tier,
            tool_name=tool.name,
            server_id=server.server_id,
            gate_decision="allow",
            latency_ms=latency_ms,
        )
        self.emitted_spans.append(span)
        return ExecutionOutcome(
            gate_result=gate_result,
            executed=True,
            sanitized_output=sanitized,
            telemetry_span=span,
        )

    def resolve_checkpoint(
        self,
        *,
        checkpoint_id: str,
        reviewer_claims: MCPCallerClaims,
        approve: bool,
        review_note: str = "",
        now: datetime | None = None,
    ) -> HITLCheckpointRecord:
        """Approve or reject a staged checkpoint using server-derived reviewer role claims."""
        if reviewer_claims.role not in {"approver", "admin"}:
            self.audit_logger.append(
                run_id="hitl_review",
                tenant_id=reviewer_claims.tenant_id,
                agent_id="hitl_gate",
                actor_sub=reviewer_claims.sub,
                event_type="HITL_APPROVAL_DENIED_ROLE",
                decision="deny",
                payload={"checkpoint_id": checkpoint_id, "role": reviewer_claims.role},
            )
            raise PermissionError(
                f"Role '{reviewer_claims.role}' cannot resolve HITL checkpoints "
                "(requires 'approver' or 'admin')."
            )

        resolved = self.hitl_store.resolve(
            checkpoint_id,
            tenant_id=reviewer_claims.tenant_id,
            reviewer_sub=reviewer_claims.sub,
            approve=approve,
            review_note=review_note,
            now=now,
        )
        self.audit_logger.append(
            run_id=resolved.run_id,
            tenant_id=resolved.tenant_id,
            agent_id=resolved.agent_id,
            actor_sub=reviewer_claims.sub,
            event_type="HITL_APPROVED" if approve else "HITL_REJECTED",
            tool_name=resolved.tool_name,
            decision="allow" if approve else "deny",
            payload={
                "checkpoint_id": resolved.checkpoint_id,
                "reviewer_sub": reviewer_claims.sub,
                "status": resolved.status,
            },
        )
        return resolved

    def execute_approved_checkpoint(
        self,
        *,
        checkpoint_id: str,
        caller_claims: MCPCallerClaims,
        arguments: dict[str, Any],
        secret_context: SecretContext | None = None,
        now: datetime | None = None,
    ) -> tuple[HITLCheckpointRecord, SanitizedToolOutput, TelemetrySpan]:
        """Consume an APPROVED checkpoint once (verifying args_sha256) and run adapter."""
        started = time.perf_counter()
        if self.config.kill_switch_active:
            raise PermissionError("Emergency kill switch is active; post-HITL execution blocked.")

        consumed = self.hitl_store.consume_for_execution(
            checkpoint_id,
            tenant_id=caller_claims.tenant_id,
            arguments=arguments,
            now=now,
        )
        tool = self.registry.get_tool(consumed.tool_name)
        server = self.registry.get_server(consumed.server_id)
        if tool is None or server is None:
            raise RuntimeError(
                f"Approved tool '{consumed.tool_name}' or server '{consumed.server_id}' missing."
            )

        try:
            raw_result = self.execution_adapter.execute(
                tool_spec=tool,
                server_spec=server,
                arguments=arguments,
                idempotency_key=consumed.checkpoint_id,
                secret_context=secret_context,
            )
        except Exception as exc:
            self.audit_logger.append(
                run_id=consumed.run_id,
                tenant_id=consumed.tenant_id,
                agent_id=consumed.agent_id,
                actor_sub=caller_claims.sub,
                event_type="ACTION_EXECUTION_FAILED",
                tool_name=tool.name,
                decision="deny",
                payload={
                    "checkpoint_id": consumed.checkpoint_id,
                    "adapter": self.execution_adapter.adapter_name,
                    "error": str(exc),
                },
            )
            raise

        sanitized = self.output_scanner.scan(
            tool_name=tool.name,
            raw_payload=raw_result,
            run_id=consumed.run_id,
            tenant_id=consumed.tenant_id,
            agent_id=consumed.agent_id,
            actor_sub=caller_claims.sub,
        )
        self.run_store.save(
            RunCheckpoint(
                checkpoint_id=f"runchk_{consumed.checkpoint_id}",
                run_id=consumed.run_id,
                agent_id=consumed.agent_id,
                requester_id=consumed.requester_sub,
                step_index=1,
                status="completed",
                staging_id=consumed.checkpoint_id,
                state={"status": "consumed", "adapter": self.execution_adapter.adapter_name},
            )
        )
        self.audit_logger.append(
            run_id=consumed.run_id,
            tenant_id=consumed.tenant_id,
            agent_id=consumed.agent_id,
            actor_sub=caller_claims.sub,
            event_type="ACTION_EXECUTED",
            tool_name=tool.name,
            decision="allow",
            payload={
                "checkpoint_id": consumed.checkpoint_id,
                "adapter": self.execution_adapter.adapter_name,
                "idempotency_key": consumed.checkpoint_id,
                "quarantined": sanitized.quarantined,
            },
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        span = TelemetrySpan(
            run_id=consumed.run_id,
            agent_id=consumed.agent_id,
            tenant_id=consumed.tenant_id,
            model_tier="specialist",
            tool_name=tool.name,
            server_id=server.server_id,
            gate_decision="allow",
            latency_ms=latency_ms,
        )
        self.emitted_spans.append(span)
        return consumed, sanitized, span
