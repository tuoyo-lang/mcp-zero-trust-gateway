# mcp-zero-trust-gateway

**Release:** `v0.4.0` | **Protocol:** Stateless MCP `2026-07-28` Streamable HTTP | **Verification:** `36/36` Deterministic Security Checks + Hypothesis Fuzzing

A zero-trust Remote Model Context Protocol (MCP) governance proxy built in strict Python (`Pydantic v2.14+`, `FastAPI`, `mypy --strict`, `uv`, Docker). It sits between external AI clients (Claude, Cursor, Open WebUI, or ADK agents) and sensitive downstream operational tools, enforcing deterministic RBAC, Code Mode schema minimization, SHA-256 tool-description rug-pull pinning, single-use Human-in-the-Loop (HITL) checkpoints, inbound tool-output quarantine, and keyed `HMAC-SHA256` append-only audit anchoring.

---

## Architecture Overview

~~~text
External MCP Client (Claude / Cursor / Open WebUI / ADK Agent)
        |  POST /mcp (Origin Allowlist + Audience-Locked JWT + Header-Body Mirror)
        v
+-------------------------------------------------------------------+
|  mcp-zero-trust-gateway (FastAPI Stateless Streamable HTTP)       |
|                                                                   |
|  1. Perimeter Guard: Origin DNS-Rebinding (403), CRLF, 413 Cap    |
|  2. Auth Boundary: Server-Derived JWT Claims (Zero Body-Trust)    |
|  3. Code Mode: search_tools + execute_tool (Direct Calls -> 403)  |
|  4. Deterministic ToolGatekeeper:                                 |
|     - Pinned Server Allowlist & SHA-256 description_sha256 Check  |
|     - Scope/RBAC Guard (Omnibus Wildcard mcp:* Forbidden)         |
|     - StaticInjectionFirewall + RuntimeBudgetTracker              |
|     - Two-Layer Shadow Lock (DRY_RUN_MODE + dry_run_adapter)      |
|  5. Single-Use HITL Store (chk_*):                                |
|     - Atomic BEGIN IMMEDIATE Transitions (Concurrent Race -> 409) |
|     - Canonical args_sha256 Tamper Lock + TTL Auto-Expiry (410)   |
|  6. InboundToolOutputScanner (Cf/Unicode Tags Strip + Quarantine) |
|  7. Keyed HMAC-SHA256 Append-Only Audit Log + /audit/anchor       |
+-------------------------------------------------------------------+
        |  Scoped Downstream SecretContext (Zero Token Passthrough)
        |  SSRF/Redirect Blocker + Timeout + Circuit Breaker
        v
Pinned Upstream MCP Servers (DryRunExecutionAdapter by default)
~~~

---

## Security Control Matrix

| Control | Implementation | Verified By |
| :--- | :--- | :--- |
| **MCP `2026-07-28` Transport Perimeter** | `Origin` allowlist (`403`), `Mcp-Method`/`Mcp-Name`/`Mcp-Param-*` mirror checks (`400`), CRLF rejection, `202 Accepted` notifications, `405` on `GET`/`DELETE` | Extended Eval Cases 1–4 |
| **Zero-Trust Auth & Confused-Deputy Defense** | Audience-locked JWT (`JWTAuthVerifier`), zero body-trust, zero caller-token passthrough, omnibus wildcard (`*`) scope rejection, per-tenant server isolation | Core Tier C #4 + Extended Cases 5–8 |
| **Tool Rug-Pull & Code Mode Enforcement** | `ToolSpec.verify_description_hash` (`TOOL_PIN_MISMATCH`), pinned server hashes, `search_tools` bounded slices, `CODE_MODE_BYPASS_BLOCKED` (`403`) | Core Tier C #1–3 |
| **Single-Use Argument-Locked HITL (`chk_*`)** | 96-bit random handles, `approver`/`admin` role separation, canonical `args_sha256` tamper lock, TTL expiry (`410`), atomic `BEGIN IMMEDIATE` race protection (`409`) | Core Tier A #2, Tier C #5–6 + Extended Cases 13–14 |
| **Inbound & Outbound Content Hardening** | Invisible Unicode `Cf` + Tag (`U+E0000..U+E007F`) stripping before `NFKC`, secret/PII redaction, `TOOL_OUTPUT_QUARANTINED` audit logging | Core Tier A #4, #6, Tier C #7 + Hypothesis Fuzzing |
| **Upstream Network & Resilience** | HTTPS-only, private/metadata IP SSRF & `302` redirect hop blocking, shell metacharacter filtering, timeout circuit breaker, payload size & nesting caps | Core Tier B #6 + Extended Cases 9–12 |
| **Tamper-Evident Audit Anchoring** | SQLite `BEFORE UPDATE`/`BEFORE DELETE` abort triggers + keyed `HMAC-SHA256` chaining exposed via `GET /audit/anchor` | Core Tier B #2 + Extended Case 15 |
| **Shadow-Pilot & Kill Switch Controls** | Decoupled `DRY_RUN_MODE` + `dry_run_adapter` default; `KILL_SWITCH_ACTIVE=true` halts writes while preserving `/health`, `/audit/anchor`, and read diagnostics | Core Tier B #3–4, Tier C #8 + Extended Case 16 |

---

## Verification Suite (`36/36` Offline Deterministic + Property Fuzzing)

| Suite | Command | Coverage |
| :--- | :--- | :--- |
| **Core Security & MCP Domain (`20/20`)** | `uv run python -m benchmarks.benchmark_runner` | `6` Tier A Core Security + `6` Tier B Platform Standards + `8` Tier C MCP Domain Cases (`chain_valid=True`) |
| **Extended MCP `2026-07-28` Evals (`16/16`)** | `uv run python -m evals.run_mcp_evals` | Transport perimeter, auth/passthrough, SSRF/circuit breakers, concurrent HITL races, mid-chain audit forgery |
| **Unit, Fuzzing & Release Gate** | `uv run pytest -v` | Gates all `36/36` cases, Hypothesis Unicode/hash/ingress fuzzing, and `pyproject.toml`/`API_VERSION`/`/health` release parity |
| **Static Security & Strict Typing** | `uv run ruff check src benchmarks evals tests && uv run mypy src benchmarks evals tests` | Zero Ruff (`E,F,I,UP,B,S`) and zero `mypy --strict` errors |

---

## Local Quickstart (`uv` + Docker)

~~~zsh
uv sync --frozen
uv run ruff check src benchmarks evals tests
uv run mypy src benchmarks evals tests
uv run python -m benchmarks.benchmark_runner
uv run python -m evals.run_mcp_evals
uv run pytest -v
~~~

Run the gateway locally in shadow-pilot mode (`dry_run_adapter`):

~~~zsh
MCP_JWT_SECRET="replace-with-32-byte-local-dev-secret" \
AUDIT_HMAC_KEY="replace-with-32-byte-local-hmac-key" \
uv run uvicorn mcp_zero_trust_gateway.app:create_app --factory --host 127.0.0.1 --port 8000
~~~

Or run the full stack (`gateway` + PostgreSQL 16 + Redis 7) via Docker after populating `.env` from `.env.example`:

~~~zsh
docker compose up --build
~~~

---

## Telemetry Handoff (Project 4 Integration)

Every evaluated and executed MCP call emits a vendor-neutral OpenTelemetry GenAI-aligned `TelemetrySpan` (`gen_ai.run.id`, `gen_ai.tenant.id`, `gen_ai.tool.name`, `mcp.server.id`, `gen_ai.policy.decision`, `mcp.latency_ms`, `gen_ai.usage.total_tokens`, `gen_ai.usage.cost_usd`), surfaced via `GET /metrics/summary` for downstream multi-model replay and regression gating in **`agent-evalops-router`**.
