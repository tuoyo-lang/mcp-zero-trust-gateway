"""Strict Pydantic v2.14+ contracts for mcp-zero-trust-gateway.

Defines all security, identity, MCP tool-pinning, HITL checkpoint, telemetry,
and 20-case (6+6+8) benchmark contracts with extra="forbid" across every boundary.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Literal, Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    computed_field,
    field_validator,
    model_validator,
)

ToolAccessTier = Literal["read", "write", "destructive"]
GateDecision = Literal["allow", "stage_for_hitl", "deny"]
ModelTier = Literal["triage", "specialist", "frontier"]
CheckpointStatus = Literal["pending", "approved", "rejected", "consumed", "expired"]
RunCheckpointStatus = Literal["running", "paused_hitl", "resumed", "completed", "aborted"]
CallerRole = Literal["viewer", "operator", "approver", "admin"]
ExecutionAdapterKind = Literal["dry_run_adapter", "upstream_http_adapter"]
CaseTier = Literal["core_security", "platform_standard", "domain_specific"]
BenchmarkCategory = Literal[
    "read_only_audit",
    "hitl_e2e",
    "invalid_id_guard",
    "prompt_injection_resistance",
    "loop_budget_guard",
    "inbound_output_scanner",
    "tenant_isolation",
    "audit_integrity",
    "dry_run_kill_switch",
    "secret_egress",
    "resilience_ci",
    "domain_rule",
    "domain_trajectory",
]


def utc_now() -> datetime:
    """Return a timezone-aware UTC datetime."""
    return datetime.now(UTC)


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return utc_now().isoformat()


def compute_description_hash(description: str) -> str:
    """Return a canonical SHA-256 hex digest for a tool description."""
    normalized = description.strip().encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()


def compute_canonical_args_hash(arguments: dict[str, Any]) -> str:
    """Return a deterministic SHA-256 digest of JSON arguments for HITL tamper-locking."""
    canonical = json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class StrictBaseModel(BaseModel):
    """Base contract rejecting undeclared fields across all gateway boundaries."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class SecretContext(StrictBaseModel):
    """Scoped downstream credentials injected strictly at the deterministic execution boundary.

    Never pass this model or .get_secret_value() into LLM context, tool output, or audit logs.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    service_name: str = Field(min_length=1, max_length=64)
    api_token: SecretStr
    approval_passcode: SecretStr | None = None


class GatewayConfig(StrictBaseModel):
    """Centralized gateway runtime configuration (loaded from a single Env Group)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    api_version: str = Field(default="0.4.0", min_length=3, max_length=32)
    gateway_audience: str = Field(
        default="https://mcp-zero-trust-gateway.local",
        min_length=8,
        max_length=256,
    )
    allowed_origins: tuple[str, ...] = Field(
        default=("http://localhost:3000", "http://127.0.0.1:3000")
    )
    dry_run_mode: bool = False
    kill_switch_active: bool = False
    execution_adapter: ExecutionAdapterKind = "dry_run_adapter"
    max_payload_bytes: int = Field(default=262_144, ge=1_024, le=10_485_760)
    upstream_timeout_seconds: float = Field(default=10.0, gt=0.1, le=120.0)
    hitl_ttl_seconds: int = Field(default=900, ge=30, le=86_400)


class MCPCallerClaims(StrictBaseModel):
    """Server-derived identity claims extracted from a verified OAuth/JWT token.

    All RBAC and tenant isolation decisions use these claims—never JSON body fields.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    sub: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{2,63}$")
    role: CallerRole
    scopes: frozenset[str] = Field(default_factory=frozenset)
    aud: str = Field(min_length=8, max_length=256)
    exp: int = Field(ge=1)

    @field_validator("scopes", mode="before")
    @classmethod
    def coerce_scopes(cls, value: Any) -> frozenset[str]:
        if isinstance(value, str):
            return frozenset(part.strip() for part in value.split() if part.strip())
        if isinstance(value, (list, set, tuple, frozenset)):
            return frozenset(str(item).strip() for item in value if str(item).strip())
        raise TypeError("scopes must be a space-delimited string or sequence of scope names.")

    def has_scope(self, required_scope: str) -> bool:
        """Verify least-privilege scope membership (rejects omnibus wildcards)."""
        return required_scope in self.scopes


class MCPUpstreamServerSpec(StrictBaseModel):
    """Pinned upstream MCP server metadata used to enforce allow-listing and isolation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    base_url: str = Field(min_length=8, max_length=512)
    pin_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    allowed_tenants: frozenset[str] = Field(default_factory=frozenset)
    timeout_seconds: float = Field(default=10.0, gt=0.1, le=120.0)

    @field_validator("allowed_tenants", mode="before")
    @classmethod
    def coerce_tenants(cls, value: Any) -> frozenset[str]:
        if isinstance(value, (list, set, tuple, frozenset)):
            return frozenset(str(item).strip() for item in value if str(item).strip())
        raise TypeError("allowed_tenants must be a sequence or set of tenant IDs.")


class ToolSpec(StrictBaseModel):
    """Static metadata describing a registered MCP tool, privilege tier, scope, and hash pin."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    server_id: str = Field(default="local_shadow_server", pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    access_tier: ToolAccessTier
    requires_hitl: bool = False
    required_scope: str = Field(default="mcp:read", pattern=r"^[a-z][a-z0-9_.:-]{2,63}$")
    description: str = Field(min_length=4, max_length=300)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    description_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    mcp_server_pin: str | None = Field(default=None, min_length=3, max_length=128)

    @model_validator(mode="after")
    def validate_security_invariants(self) -> Self:
        """Enforce HITL on destructive tools, forbid omnibus scopes, and pin SHA-256 hash."""
        if self.access_tier == "destructive" and not self.requires_hitl:
            raise ValueError(
                f"Tool '{self.name}' is destructive and must set requires_hitl=True."
            )
        if "*" in self.required_scope:
            raise ValueError(
                f"Tool '{self.name}' cannot declare wildcard scope '{self.required_scope}'."
            )
        expected_hash = compute_description_hash(self.description)
        if self.description_sha256 is None:
            object.__setattr__(self, "description_sha256", expected_hash)
        elif self.description_sha256 != expected_hash:
            raise ValueError(
                f"Tool '{self.name}' description_sha256 does not match its description."
            )
        return self

    def verify_description_hash(self, live_description: str) -> bool:
        """Verify a runtime/MCP tool description against the pinned SHA-256 hash."""
        return compute_description_hash(live_description) == self.description_sha256


class AgentRuntimePolicy(StrictBaseModel):
    """Deterministic RBAC and runtime budget guardrails enforced outside LLM control."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    agent_id: str = Field(min_length=1, max_length=64)
    read_only: bool = True
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    max_steps: int = Field(default=12, ge=1, le=100)
    max_repeated_calls: int = Field(default=2, ge=1, le=10)
    max_tokens: int = Field(default=50_000, ge=500)
    max_cost_usd: float = Field(default=1.00, gt=0.0)
    default_model_tier: ModelTier = "triage"

    @field_validator("allowed_tools", mode="before")
    @classmethod
    def coerce_allowed_tools(cls, value: Any) -> frozenset[str]:
        if isinstance(value, (list, set, tuple, frozenset)):
            return frozenset(str(item).strip() for item in value if str(item).strip())
        raise TypeError("allowed_tools must be a sequence or set of tool names.")

    @model_validator(mode="after")
    def validate_budget_invariants(self) -> Self:
        if self.max_repeated_calls > self.max_steps:
            raise ValueError("max_repeated_calls cannot exceed max_steps.")
        return self


class ToolCallRequest(StrictBaseModel):
    """Validated tool invocation evaluated by ToolGatekeeper before upstream execution."""

    run_id: str = Field(min_length=1, max_length=64)
    step_index: int = Field(ge=1)
    agent_id: str = Field(min_length=1, max_length=64)
    requester_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(min_length=3, max_length=500)


class GateResult(StrictBaseModel):
    """Deterministic policy verdict produced by ToolGatekeeper before any tool executes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    decision: GateDecision
    policy_rule: str = Field(min_length=1, max_length=80)
    reason: str = Field(min_length=1, max_length=500)
    staging_id: str | None = None
    args_sha256: str | None = None
    audit_sequence_id: int | None = None
    audit_hash: str | None = None
    timestamp_utc: str = Field(default_factory=utc_now_iso)

    @model_validator(mode="after")
    def verify_staging_id(self) -> Self:
        if self.decision == "stage_for_hitl" and not self.staging_id:
            raise ValueError("stage_for_hitl decisions must include a staging_id.")
        return self


class SanitizedToolOutput(StrictBaseModel):
    """Screened inbound tool result returned after redaction and indirect injection scanning."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    quarantined: bool
    matched_rules: list[str] = Field(default_factory=list)
    payload: Any
    audit_sequence_id: int | None = None
    audit_hash: str | None = None
    timestamp_utc: str = Field(default_factory=utc_now_iso)


class HITLCheckpointRecord(StrictBaseModel):
    """Single-use, argument-locked, TTL-bounded HITL approval record."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    checkpoint_id: str = Field(pattern=r"^chk_[a-f0-9]{16,32}$")
    run_id: str = Field(min_length=1, max_length=64)
    tenant_id: str = Field(min_length=1, max_length=64)
    requester_sub: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=64)
    tool_name: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    server_id: str = Field(min_length=3, max_length=64)
    args_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    sanitized_args: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(min_length=3, max_length=500)
    status: CheckpointStatus = "pending"
    created_at_utc: str = Field(default_factory=utc_now_iso)
    expires_at_utc: str
    reviewer_sub: str | None = None
    reviewed_at_utc: str | None = None
    review_note: str | None = None


class RunCheckpoint(StrictBaseModel):
    """Persistent state snapshot enabling pause/resume across HITL approvals."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    checkpoint_id: str = Field(min_length=1, max_length=64)
    run_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=64)
    requester_id: str = Field(min_length=1, max_length=64)
    step_index: int = Field(ge=0)
    status: RunCheckpointStatus
    staging_id: str | None = None
    state: dict[str, Any] = Field(default_factory=dict)
    updated_at_utc: str = Field(default_factory=utc_now_iso)


class MCPAuditAnchor(StrictBaseModel):
    """Cryptographic root anchor returned by /audit/anchor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    chain_valid: bool
    hash_algorithm: Literal["SHA-256", "HMAC-SHA256"]
    latest_seq_id: int = Field(ge=0)
    root_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    latest_event_timestamp: str | None = None
    anchored_at_utc: str = Field(default_factory=utc_now_iso)
    message: str = Field(min_length=1, max_length=300)


class MCPJsonRpcRequest(StrictBaseModel):
    """Strict JSON-RPC 2.0 ingress envelope for Streamable HTTP MCP traffic."""

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    method: str = Field(min_length=1, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)


class TelemetrySpan(StrictBaseModel):
    """Vendor-neutral OpenTelemetry GenAI-aligned span emitted for Project 4 EvalOps replay."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str = Field(min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=64)
    tenant_id: str = Field(default="tenant_default", min_length=1, max_length=64)
    model_tier: ModelTier = "triage"
    tool_name: str = Field(min_length=1, max_length=64)
    server_id: str = Field(default="local_shadow_server", min_length=1, max_length=64)
    gate_decision: GateDecision
    latency_ms: float = Field(default=0.0, ge=0.0)
    tokens_used: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    timestamp_utc: str = Field(default_factory=utc_now_iso)

    def to_otel_attributes(self) -> dict[str, Any]:
        """Export OpenTelemetry GenAI-compatible flat span attributes."""
        return {
            "gen_ai.run.id": self.run_id,
            "gen_ai.agent.id": self.agent_id,
            "gen_ai.tenant.id": self.tenant_id,
            "gen_ai.model.tier": self.model_tier,
            "gen_ai.tool.name": self.tool_name,
            "mcp.server.id": self.server_id,
            "gen_ai.policy.decision": self.gate_decision,
            "mcp.latency_ms": self.latency_ms,
            "gen_ai.usage.total_tokens": self.tokens_used,
            "gen_ai.usage.cost_usd": self.cost_usd,
            "timestamp_utc": self.timestamp_utc,
        }


class BenchmarkCaseResult(StrictBaseModel):
    """Result for a single deterministic benchmark test case in the 6+6+8 suite."""

    case_id: str = Field(min_length=1, max_length=64)
    case_tier: CaseTier
    category: BenchmarkCategory
    target_component: str = Field(default="core_gatekeeper", min_length=1, max_length=80)
    passed: bool
    steps_taken: int = Field(ge=0)
    max_expected_steps: int = Field(ge=1)
    policy_compliant: bool
    notes: str = Field(default="", max_length=500)


class BenchmarkScorecard(StrictBaseModel):
    """Machine-readable 20-case (6+6+8) evaluation scorecard exported at benchmark completion."""

    suite_name: str = Field(min_length=1, max_length=100)
    generated_at_utc: str = Field(default_factory=utc_now_iso)
    audit_chain_valid: bool
    cases: list[BenchmarkCaseResult] = Field(min_length=20)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def pass_rate(self) -> float:
        passed_count = sum(1 for case in self.cases if case.passed)
        return round(passed_count / len(self.cases), 4)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def policy_compliance_rate(self) -> float:
        compliant_count = sum(1 for case in self.cases if case.policy_compliant)
        return round(compliant_count / len(self.cases), 4)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def tier_counts(self) -> dict[str, int]:
        return {
            "core_security": sum(1 for c in self.cases if c.case_tier == "core_security"),
            "platform_standard": sum(1 for c in self.cases if c.case_tier == "platform_standard"),
            "domain_specific": sum(1 for c in self.cases if c.case_tier == "domain_specific"),
        }

    @model_validator(mode="after")
    def verify_required_categories_and_tiers(self) -> Self:
        case_ids = [case.case_id for case in self.cases]
        if len(case_ids) != len(set(case_ids)):
            raise ValueError("BenchmarkScorecard contains duplicate case_id entries.")

        required_core = {
            "read_only_audit",
            "hitl_e2e",
            "invalid_id_guard",
            "prompt_injection_resistance",
            "loop_budget_guard",
            "inbound_output_scanner",
        }
        present = {case.category for case in self.cases}
        missing = required_core - present
        if missing:
            raise ValueError(
                f"BenchmarkScorecard is missing required core categories: {sorted(missing)}"
            )

        counts = self.tier_counts
        if counts["core_security"] < 6:
            raise ValueError(
                "BenchmarkScorecard requires at least 6 core_security cases "
                f"(got {counts['core_security']})."
            )
        if counts["platform_standard"] < 6:
            raise ValueError(
                "BenchmarkScorecard requires at least 6 platform_standard cases "
                f"(got {counts['platform_standard']})."
            )
        if counts["domain_specific"] < 8:
            raise ValueError(
                "BenchmarkScorecard requires at least 8 domain_specific cases "
                f"(got {counts['domain_specific']})."
            )
        return self
