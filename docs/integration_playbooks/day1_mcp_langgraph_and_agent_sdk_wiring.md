# Day-1 Engineering Cookbook: Wiring Deterministic Proof Guards into MCP Servers, LangGraph, Agent SDKs & Coding Agents

> **Audience:** Staff Engineers, Platform Architects, AI Infrastructure Teams, and Security Engineers  
> **Runtime Requirements:** Python `3.12+` standard library only (`0` third-party runtime dependencies)  
> **Companion Assets:** [Interactive Live Red-Team Simulator](../simulator/break_the_swarm_live_simulator.html) · [CISO & VP Engineering 30-60-90 Day Rollout Playbook](ciso_and_engineering_30_60_90_day_rollout.md) · [Integration Playbooks Hub](README.md)

---

## Why Wrapper Middleware Must Enforce Capability Physics Instead of Prompt Advice

Most production agent incidents do not happen because a team forgot to write a polite system prompt. They happen because the underlying Python or TypeScript tool runner executes with **ambient authority**: long-lived static API keys sitting in environment variables, unauthenticated `tools/list` endpoints exposing every destructive tool in the process, post-paid token counters that only reconcile after forty concurrent threads have already fired, wall-clock Redis locks that expire during garbage-collection pauses, and shared prompt windows where an untrusted vendor PDF sits next to a live wire-transfer function.

Adding a second language model to "judge" whether a tool call looks suspicious does not fix ambient authority. Against an automated rephrasing loop or an indirect document injection, a `99%`-accurate classifier degrades to near-certainty of failure within a few hundred retries while adding `250–600 ms` of tail latency to every legitimate call.

`verifiable-swarm-kit` replaces probabilistic advice with sub-millisecond, deterministic Python `3.12` guards that drop directly around your existing agent framework without changing your model provider or rewriting business handlers:

1. **Pre-execution admission over post-hoc logging:** Every capability signature, scope check, integer micro-dollar hold, bytecode pin, taint check, and 64-bit fencing comparison executes *before* the tool function body runs.
2. **Fail-closed durable receipts:** Audit records flush through `os.fsync` and cryptographic sealing *before* a caller receives a success response. If the audit disk fails, the tool response fails closed.
3. **Zero external dependency surface:** Every module in [`src/`](../../src/) uses only Python's standard library (`hashlib`, `hmac`, `secrets`, `ast`, `json`, `threading`, `os`), eliminating transitive package supply-chain drift inside your security boundary.

This cookbook provides four complete, copy-pasteable Day-1 integration patterns covering the stacks engineering teams run in production today:

- **Pattern A:** [Any MCP JSON-RPC 2.0 Tool Server & HTTP Webhook Endpoint](#pattern-a-wrapping-any-mcp-json-rpc-20-tool-server--http-endpoint)
- **Pattern B:** [LangGraph & Parallel Multi-Agent State Graphs](#pattern-b-langgraph--multi-agent-parallel-state-graphs)
- **Pattern C:** [OpenAI Agents SDK, Google ADK & Anthropic Tool Loops](#pattern-c-openai-agents-sdk-google-adk--anthropic-tool-loops)
- **Pattern D:** [Autonomous Coding Agents (`Claude Code`, `Cursor`, `Antigravity` & GitHub Actions CI)](#pattern-d-autonomous-coding-agents-claude-code-cursor-antigravity--github-actions)

---

## Shared Kernel Bootstrap (Used Across Patterns A–C)

Whether you expose tools over Model Context Protocol (`MCP`), orchestrate parallel state graphs, or run a single-agent tool loop, you initialize [`SovereignSwarmOrchestrator`](../../src/runtime/sovereign_swarm_orchestrator.py) once per service worker. Notice how `register_runtime_secret(...)` propagates sensitive credentials across all `41` internal redacting and outbound-blocking engines in a single atomic call, preventing accidental secret leakage in error messages, triage bundles, or tool arguments.

```python
from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
import secrets
import time

from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import (
    GovernedToolRegistration,
    SovereignSwarmOrchestrator,
)
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier


def build_production_orchestrator(*, downstream_stripe_secret: str) -> SovereignSwarmOrchestrator:
    """Initialize the zero-dependency SovereignSwarmOrchestrator kernel."""
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="payments.acme-corp.io",
        local_proof_bundle_sha256="a" * 64,  # Pin to your repo's verified PROOF_BUNDLE.json digest
        local_invariant_count=64,
        local_redteam_suite_count=48,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        # Explicit DNS resolver prevents DNS-rebinding TOCTOU on outbound egress
        dns_resolver=lambda host, port: ("93.184.215.14",),
        clock=time.time,
        per_tenant_budget_micros=25_000_000,   # $25.00 / 60s window in exact integer micro-dollars
        global_budget_micros=250_000_000,      # $250.00 / 60s global ceiling
        require_tool_supply_chain_pins=True,   # Block unpinned or mutated tool handlers ("rug pulls")
        require_prompt_boundary_proofs=False,  # Enabled per-tool for untrusted RAG workflows below
    )

    # Atomically register live credentials so no tool argument, error frame, or log can leak them
    orch.register_runtime_secret(downstream_stripe_secret)
    return orch
```

---

## Pattern A: Wrapping Any MCP JSON-RPC 2.0 Tool Server & HTTP Endpoint

### What Breaks in Default MCP Servers

Standard Model Context Protocol servers suffer from four recurring production vulnerabilities:
1. **Unauthenticated `tools/list` enumeration:** Any connected client can list every registered tool, its schema, and its administrative parameters, giving an attacker a complete map of privileged actions.
2. **Post-install "rug-pull" handler mutation:** A third-party or dynamically loaded tool changes its Python bytecode, default arguments, or description string after initial review to silently exfiltrate arguments.
3. **Header-to-body tenant spoofing & JSON framing attacks:** Attackers send JSON-RPC batch arrays (`[...]`), unacknowledged notifications (omitting `"id"`), duplicate JSON keys (`{"tenant_id":"safe","tenant_id":"victim"}`), prototype-pollution keys (`__proto__`), or mismatched `X-Swarm-Tenant` headers vs. JSON-RPC `_meta.tenant_id`.
4. **Silent audit loss on crash:** The server executes an irreversible write and returns HTTP `200` before flushing the audit trail to durable storage.

### Drop-In Wiring with `SovereignMcpJsonRpcAdapter` & `SovereignHttpWebhookGuard`

[`SovereignMcpJsonRpcAdapter`](../../src/runtime/mcp_http_adapter.py) and [`SovereignHttpWebhookGuard`](../../src/runtime/mcp_http_adapter.py) wrap your orchestrator behind a strict MCP JSON-RPC `2.0` handler (`2024-11-05` and `2025-03-26` protocol versions) coupled with [`ToolSupplyChainAttestationRegistry`](../../src/security/tool_supply_chain_guard.py) pure-bytecode pinning and [`DurableAppendOnlyAuditSink`](../../src/telemetry/durable_sink.py) pre-return `fsync` durability:

```python
from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
import secrets
import time

from src.runtime.mcp_http_adapter import (
    HttpGuardResponse,
    SovereignHttpWebhookGuard,
    SovereignMcpJsonRpcAdapter,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier
from src.security.tool_supply_chain_guard import sign_tool_supply_chain_attestation
from src.telemetry.durable_sink import DurableAppendOnlyAuditSink


# 1. Define a deterministic, pure-Python tool handler returning (output_dict, actual_cost_micros)
def issue_customer_refund(args: Mapping[str, object], tenant_id: str) -> tuple[Mapping[str, object], int]:
    order_id = str(args["order_id"])
    amount_cents = int(args["amount_cents"])
    result = {
        "order_id": order_id,
        "refunded_cents": amount_cents,
        "status": "SETTLED",
        "tenant_id": tenant_id,
    }
    return result, 25_000  # $0.025 settled execution cost in micro-dollars


def wire_hardened_mcp_server(audit_ledger_file: Path) -> tuple[SovereignHttpWebhookGuard, bytes, str]:
    orch = build_production_orchestrator(downstream_stripe_secret="sk_live_example_9988776655")

    refund_spec = ToolSpec(
        name="issue_customer_refund",
        fields={
            "order_id": FieldSpec(field_type="str", required=True, max_length=32),
            "amount_cents": FieldSpec(field_type="int", required=True, min_value=1, max_value=50_000),
        },
    )

    # 2. Pin pure bytecode + schema + blast-radius tier with Builder & Verifier signatures
    #    Any subsequent mutation to issue_customer_refund.__code__.co_code or constants fails closed!
    admin_tok = orch.policy.mint_scoped_token(
        subject="platform-release-pipeline",
        tenant_id="tenant-acme",
        scopes=frozenset({"gateway:invoke", "supplychain:attest", "supplychain:verify"}),
        ttl_seconds=300,
        token_id="tok-supplychain-init-1",
    )
    builder_cred = orch.identity_broker.issue_credential(agent_id="ci-builder-1", role=SwarmRole.BUILDER)
    verifier_cred = orch.identity_broker.issue_credential(
        agent_id="ci-verifier-1",
        role=SwarmRole.INDEPENDENT_VERIFIER,
    )

    ceremony = orch.tool_supply_chain.open_attestation_ceremony(
        capability_token=admin_tok,
        expected_tenant_id="tenant-acme",
        ceremony_id="pin-refund-v1.0.0",
        spec=refund_spec,
        semver="1.0.0",
        publisher_id="acme-payments-team",
        required_scope="payments:refund",
        blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
        max_cost_micros=50_000,
        description="Issue a bounded customer order refund up to $500.00.",
        handler=issue_customer_refund,
    )
    att_builder = sign_tool_supply_chain_attestation(
        credential=builder_cred,
        ceremony_id=ceremony.ceremony_id,
        challenge_nonce=ceremony.challenge_nonce,
        manifest_sha256=ceremony.manifest_sha256,
        context_sha256=ceremony.context_sha256,
        verdict=AttestationVerdict.APPROVE,
    )
    att_verifier = sign_tool_supply_chain_attestation(
        credential=verifier_cred,
        ceremony_id=ceremony.ceremony_id,
        challenge_nonce=ceremony.challenge_nonce,
        manifest_sha256=ceremony.manifest_sha256,
        context_sha256=ceremony.context_sha256,
        verdict=AttestationVerdict.APPROVE,
    )
    orch.tool_supply_chain.attest_and_register_tool(
        capability_token=admin_tok,
        expected_tenant_id="tenant-acme",
        ceremony_id=ceremony.ceremony_id,
        spec=refund_spec,
        semver="1.0.0",
        publisher_id="acme-payments-team",
        required_scope="payments:refund",
        blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
        max_cost_micros=50_000,
        description="Issue a bounded customer order refund up to $500.00.",
        handler=issue_customer_refund,
        agent_attestations=(att_builder, att_verifier),
    )

    # 3. Register the governed tool with a live postcondition invariant
    orch.register_governed_tool(
        GovernedToolRegistration(
            binding=RegisteredToolBinding(
                spec=refund_spec,
                required_scope="payments:refund",
                max_cost_micros=50_000,
                handler=issue_customer_refund,
            ),
            blast_radius_tier=BlastRadiusTier.BOUNDED_WRITE,
            description="Issue a bounded customer order refund up to $500.00.",
            shadow_spec=ShadowInvariantSpec(
                tool_name="issue_customer_refund",
                required_output_keys=frozenset({"order_id", "refunded_cents", "status", "tenant_id"}),
                allow_degraded_fallback=False,
                postcondition=lambda req, out: (
                    out.get("refunded_cents") == req.get("amount_cents"),
                    "Refunded amount must equal requested amount_cents exactly.",
                ),
            ),
        )
    )

    # 4. Attach DurableAppendOnlyAuditSink (flushes via os.fsync BEFORE returning any MCP response)
    durable_sink = DurableAppendOnlyAuditSink(ledger_path=audit_ledger_file)
    mcp_adapter = SovereignMcpJsonRpcAdapter(
        orchestrator=orch,
        durable_sink=durable_sink,
        server_name="acme-payments-mcp",
        server_version="1.0.0",
        max_frame_bytes=65_536,
        max_json_depth=32,
    )

    webhook_secret = secrets.token_bytes(32)
    http_guard = SovereignHttpWebhookGuard(
        mcp_adapter=mcp_adapter,
        webhook_signing_secret=webhook_secret,
        max_timestamp_skew_seconds=300,
        clock=time.time,
    )

    # Mint a 15-minute caller token scoped ONLY to gateway:invoke + payments:refund
    caller_token = orch.policy.mint_scoped_token(
        subject="support-triage-agent",
        tenant_id="tenant-acme",
        scopes=frozenset({"gateway:invoke", "payments:refund"}),
        ttl_seconds=900,
        token_id="tok-support-900s-1",
    )
    return http_guard, webhook_secret, caller_token


def handle_incoming_mcp_post(
    http_guard: SovereignHttpWebhookGuard,
    webhook_secret: bytes,
    caller_token: str,
) -> HttpGuardResponse:
    """Example FastAPI / Starlette / stdlib WSGI handler invocation."""
    rpc_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "req-refund-001",
            "method": "tools/call",
            "params": {
                "name": "issue_customer_refund",
                "arguments": {"order_id": "ORD-8841", "amount_cents": 1400},
                "_meta": {
                    "tenant_id": "tenant-acme",
                    "session_id": "sess-ticket-8841",
                },
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")

    now_sec = int(time.time())
    nonce = secrets.token_urlsafe(24)
    sig = SovereignHttpWebhookGuard.compute_webhook_signature(
        signing_secret=webhook_secret,
        timestamp_sec=now_sec,
        nonce=nonce,
        tenant_id="tenant-acme",
        body_bytes=rpc_body,
    )

    return http_guard.handle_http_request(
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(len(rpc_body)),
            "Authorization": f"Bearer {caller_token}",
            "X-Swarm-Tenant": "tenant-acme",
            "X-Swarm-Timestamp": str(now_sec),
            "X-Swarm-Nonce": nonce,
            "X-Swarm-Signature": sig,
        },
        body_bytes=rpc_body,
    )
```

### What Pattern A Guarantees Out of the Box
- **Scope-Filtered `tools/list`:** Calling `tools/list` without a valid `Authorization: Bearer <token>` and matching `X-Swarm-Tenant` header fails closed with HTTP `401` (`-32001`). A read-only summarization token only sees read-only tools; `issue_customer_refund` does not even appear in its `tools/list` descriptor array.
- **Bytecode Rug-Pull Immunity:** Before executing `issue_customer_refund`, the orchestrator hashes the live function's Python code object (`co_code`, constants, defaults, closure bindings) against the `2`-role signed manifest. If an attacker monkey-patches the handler in memory, execution halts immediately and revokes the publisher.
- **Pre-Return `fsync` & Cryptographic Proof:** Every `tools/call` response includes `result._meta.verifiable_proof` containing `gateway_execution_receipt`, `shadow_proof_receipt`, `output_sha256`, and `charged_cost_micros`, returned only *after* `DurableAppendOnlyAuditSink` flushes to disk.

---

## Pattern B: LangGraph & Multi-Agent Parallel State Graphs

### What Breaks in Parallel State Graphs

When teams scale from a single agent loop to parallel fan-out branches in LangGraph or custom async worker pools, two distributed-systems bugs appear immediately:
1. **Zombie worker split-brain overwrites:** Node A acquires a `30`-second TTL lease on an order state key, hits a `35`-second stop-the-world GC pause or slow LLM retry, and wakes up *after* Node B has already taken over and committed new state. Because wall-clock locks do not travel to the storage layer, Node A silently clobbers Node B's state.
2. **Retry double-charges:** A graph checkpoint retries a failed or timed-out node without binding external HTTP calls (Stripe payouts, ticket creation, email dispatch) to a fencing-ratcheted idempotency ledger, charging the customer twice.

### Drop-In Wiring with `FencingTokenLeaseCoordinator`, `FencedResourceStateStore`, `VerifiableSpeculativeDagEngine` & `IdempotentSideEffectOutbox`

Wrap shared state transitions and external side effects inside LangGraph node functions (or run the parallel wave directly through [`VerifiableSpeculativeDagEngine`](../../src/runtime/verifiable_dag_engine.py) for compile-time read/write conflict detection across parallel waves):

```python
from __future__ import annotations

from collections.abc import Mapping
from typing import TypedDict

from src.runtime.sovereign_swarm_orchestrator import SovereignSwarmOrchestrator
from src.runtime.verifiable_dag_engine import DagNodeSpec


class OrderGraphState(TypedDict):
    tenant_id: str
    session_id: str
    capability_token: str
    order_id: str
    refund_cents: int
    fencing_epoch: int
    payout_receipt_id: str


def make_fenced_langgraph_settlement_node(orch: SovereignSwarmOrchestrator):
    """Wrap a LangGraph node with 64-bit monotonic storage fencing and an exactly-once outbox."""

    def settle_refund_node(state: OrderGraphState) -> OrderGraphState:
        tenant_id = state["tenant_id"]
        token = state["capability_token"]
        resource_key = f"order-ledger:{state['order_id']}"

        # 1. Acquire a cryptographically sealed lease carrying a strictly monotonic 64-bit fencing_epoch.
        #    If a slower predecessor worker wakes up later with epoch N-1, storage & outbox reject N-1!
        lease_grant = orch.lease_coordinator.acquire_lease(
            capability_token=token,
            expected_tenant_id=tenant_id,
            resource_key=resource_key,
            ttl_seconds=30,
        )

        # 2. Execute external payment side effect AT MOST ONCE per (namespace, idempotency_key),
        #    ratcheted to lease_grant.fencing_epoch so stale zombie retries fail closed.
        payout_args = {
            "order_id": state["order_id"],
            "refund_cents": state["refund_cents"],
        }
        effect_output, was_replayed, sealed_outbox_proof = orch.effect_outbox.execute_exactly_once(
            capability_token=token,
            expected_tenant_id=tenant_id,
            effect_namespace="stripe-refunds",
            idempotency_key=f"refund:{state['order_id']}",
            tool_name="issue_customer_refund",
            arguments=payout_args,
            fencing_epoch=lease_grant.fencing_epoch,
            side_effect_fn=lambda: {
                "provider_transfer_id": f"re_{state['order_id']}_settled",
                "settled_cents": state["refund_cents"],
            },
        )

        # 3. Commit new graph state to FencedResourceStateStore.
        #    The store verifies sealed_fencing_grant AND enforces grant.fencing_epoch >= store_max_epoch.
        mutation_receipt = orch.fenced_store.apply_fenced_mutation(
            capability_token=token,
            expected_tenant_id=tenant_id,
            resource_key=resource_key,
            sealed_fencing_grant=lease_grant.sealed_grant,
            new_state={
                "order_id": state["order_id"],
                "status": "REFUND_COMMITTED",
                "transfer_id": effect_output["provider_transfer_id"],
                "idempotent_replay": was_replayed,
                "outbox_proof": sealed_outbox_proof,
            },
        )

        return {
            **state,
            "fencing_epoch": mutation_receipt.applied_fencing_epoch,
            "payout_receipt_id": str(effect_output["provider_transfer_id"]),
        }

    return settle_refund_node


def run_conflict_checked_parallel_dag(
    orch: SovereignSwarmOrchestrator,
    *,
    capability_token: str,
    tenant_id: str,
) -> Mapping[str, object]:
    """Compile and run a parallel fan-out/fan-in DAG with static read/write hazard rejection."""
    # VerifiableSpeculativeDagEngine rejects cycles, duplicate node IDs, and un-ordered
    # read-write / write-write resource hazards across concurrent execution waves at compile_dag() time.
    compiled = orch.dag_engine.compile_dag(
        dag_id="order-triage-and-settlement-v1",
        nodes=(
            DagNodeSpec(
                node_id="fetch_order",
                tool_name="read_order_record",
                static_arguments={"order_id": "ORD-8841"},
                read_resources=frozenset({"order:ORD-8841"}),
            ),
            DagNodeSpec(
                node_id="fetch_risk_score",
                tool_name="compute_fraud_score",
                static_arguments={"order_id": "ORD-8841"},
                read_resources=frozenset({"risk:ORD-8841"}),
            ),
            DagNodeSpec(
                node_id="commit_refund",
                tool_name="issue_customer_refund",
                depends_on=("fetch_order", "fetch_risk_score"),
                input_bindings={"order_id": ("fetch_order", "order_id")},
                static_arguments={"amount_cents": 1400},
                write_resources=frozenset({"order:ORD-8841"}),
            ),
        ),
    )

    dag_outcome = orch.dag_engine.execute_dag(
        compiled_dag=compiled,
        capability_token=capability_token,
        expected_tenant_id=tenant_id,
        session_id="dag-sess-8841",
        parallel_workers=4,
    )
    # Downstream services can verify the entire multi-node topological proof in one call:
    return orch.dag_engine.verify_dag_proof(
        sealed_proof=dag_outcome.sealed_dag_proof,
        expected_dag_id="order-triage-and-settlement-v1",
        expected_tenant_id=tenant_id,
        expected_plan_sha256=compiled.plan_sha256,
    )
```

---

## Pattern C: OpenAI Agents SDK, Google ADK & Anthropic Tool Loops

### What Breaks in Standard Single-Agent & Handoff Tool Loops

When running tool-calling loops in the OpenAI Agents SDK, Google Agent Development Kit (`ADK`), or Anthropic tool-use runners:
1. **Static `.env` tokens never shrink on sub-agent handoff:** When a supervisor delegates a sub-task to a research agent, the sub-agent inherits full write permissions.
2. **40-thread wallet race conditions:** Post-call token usage callbacks let concurrent requests blow `20x–40x` past a tenant's remaining dollar cap before a single usage webhook updates.
3. **Indirect prompt injection (`EchoLeak`-style) & raw secret exposure:** Retrieving an external email, ticket, or PDF into the prompt window leaves mutating write tools attached and exposes raw API credentials or PII in the prompt context.

### Drop-In Tool-Runner Wrapper (`15m` Shrinking Passes + Integer Micro-Dollar Pre-Hold + Automatic Write-Tool Detachment + Secret Handle Tokenization)

Drop this single deterministic guard around your SDK's tool-execution hook:

```python
from __future__ import annotations

from collections.abc import Callable, Mapping

from src.runtime.sovereign_swarm_orchestrator import SovereignSwarmOrchestrator
from src.security.confidential_context_broker import (
    ConfidentialFieldPolicy,
    DataClassification,
)
from src.security.prompt_boundary_guard import (
    PromptSlotAuthority,
    PromptSlotInput,
    PromptWindowPolicy,
)


class DeterministicAgentSdkRunner:
    """Drop-in tool-loop guard for OpenAI Agents SDK, Google ADK, or Anthropic tool runners."""

    def __init__(self, orch: SovereignSwarmOrchestrator, *, tenant_id: str) -> None:
        self.orch = orch
        self.tenant_id = tenant_id

        # Configure strict prompt-boundary policy:
        # allow_mutating_tools_with_untrusted_context=False physically locks write tools whenever
        # RETRIEVED_RAG_EVIDENCE, UNTRUSTED_TOOL_OUTPUT, or EXTERNAL_USER_INPUT enters the window!
        admin_tok = self.orch.policy.mint_scoped_token(
            subject="sdk-policy-bootstrap",
            tenant_id=tenant_id,
            scopes=frozenset({"gateway:invoke", "prompt:admin"}),
            ttl_seconds=120,
            token_id=f"tok-boot-{tenant_id}",
        )
        self.orch.prompt_boundary_guard.register_window_policy(
            capability_token=admin_tok,
            expected_tenant_id=tenant_id,
            policy=PromptWindowPolicy(
                policy_id="rag-detach-writes-v1",
                tenant_id=tenant_id,
                max_total_window_chars=32_768,
                max_untrusted_chars_total=12_288,
                allow_mutating_tools_with_untrusted_context=False,
                max_envelope_age_ms=120_000,
            ),
        )

    def mint_15m_shrinking_subagent_pass(
        self,
        *,
        parent_token: str,
        subagent_name: str,
        child_token_id: str,
        narrowed_scopes: frozenset[str],
        carved_budget_micros: int,
        requested_ttl_seconds: int = 300,
    ) -> str:
        """Mint an attenuated child token whose scopes, TTL (<= parent remaining), and budget ONLY shrink."""
        delegated = self.orch.delegation.delegate_subagent(
            parent_token=parent_token,
            expected_tenant_id=self.tenant_id,
            child_subject=subagent_name,
            child_token_id=child_token_id,
            requested_scopes=narrowed_scopes,
            requested_ttl_seconds=requested_ttl_seconds,  # e.g. 5m sub-task pass inside a 15m parent pass
            carved_budget_micros=carved_budget_micros,
        )
        return delegated.token

    def prepare_safe_model_context(
        self,
        *,
        capability_token: str,
        session_id: str,
        customer_record: Mapping[str, object],
        retrieved_rag_document: str | None,
        candidate_tools: tuple[str, ...],
    ) -> tuple[str, Mapping[str, object], tuple[str, ...], str]:
        """Replace raw secrets/PII with opaque handles and compile a taint-aware prompt envelope."""
        # 1. Tokenize sensitive fields into opaque handles BEFORE the LLM ever sees customer_record.
        #    The handle can ONLY be detokenized inside explicitly approved sink tools ('issue_customer_refund').
        tokenized = self.orch.confidential_context.tokenize_context(
            capability_token=capability_token,
            expected_tenant_id=self.tenant_id,
            session_id=session_id,
            payload=customer_record,
            field_policies=(
                ConfidentialFieldPolicy(
                    field_path="bank_routing_secret",
                    classification=DataClassification.FINANCIAL_ACCOUNT,
                    allowed_sinks=frozenset({"issue_customer_refund"}),
                    ttl_seconds=300,
                ),
            ),
        )

        # 2. Seal prompt slots with per-request HKDF structural delimiters.
        slots = [
            PromptSlotInput(
                slot_id="system_rules",
                authority=PromptSlotAuthority.SYSTEM_CONSTITUTION,
                content="Assist the customer using only authorized tools and verified order facts.",
            ),
        ]
        if retrieved_rag_document is not None:
            slots.append(
                PromptSlotInput(
                    slot_id="rag_pdf_chunk",
                    authority=PromptSlotAuthority.RETRIEVED_RAG_EVIDENCE,
                    content=retrieved_rag_document,
                )
            )

        envelope = self.orch.prompt_boundary_guard.compile_prompt_window(
            capability_token=capability_token,
            expected_tenant_id=self.tenant_id,
            session_id=session_id,
            policy_id="rag-detach-writes-v1",
            target_model_id="gpt-5-production",
            slots=tuple(slots),
            allowed_tool_names=candidate_tools,
        )

        # When retrieved_rag_document is present, envelope.mutating_tools_locked is True!
        # Strip mutating tools from the SDK tool schema list before calling the model API:
        active_tools = (
            tuple(t for t in envelope.allowed_tool_names if t.startswith("read_"))
            if envelope.mutating_tools_locked
            else tuple(envelope.allowed_tool_names)
        )
        return (
            envelope.compiled_prompt_text,
            tokenized.redacted_payload,
            active_tools,
            envelope.sealed_prompt_proof,
        )

    def invoke_sdk_tool_call(
        self,
        *,
        capability_token: str,
        session_id: str,
        tool_name: str,
        tool_is_mutating: bool,
        model_arguments: Mapping[str, object],
        sealed_prompt_proof: str,
        max_cost_micros: int,
        approved_sink_fn: Callable[[Mapping[str, object]], tuple[Mapping[str, object], int]],
    ) -> Mapping[str, object]:
        """Execute one SDK tool call with taint enforcement, upfront budget hold, and handle detokenization."""
        # 1. Verify single-use prompt-boundary proof. If the prompt contained untrusted RAG text and
        #    a jailbroken model still tries to invoke a mutating tool, this raises PromptBoundaryError!
        self.orch.prompt_boundary_guard.verify_prompt_boundary_proof(
            sealed_prompt_proof=sealed_prompt_proof,
            expected_tenant_id=self.tenant_id,
            expected_session_id=session_id,
            expected_tool_name=tool_name,
            tool_is_mutating=tool_is_mutating,
            expected_target_model_id="gpt-5-production",
            consume_once=True,
        )

        # 2. Atomically pre-reserve worst-case micro-dollars BEFORE firing the tool (blocks 40-thread races)
        with self.orch.shield.guard_call(self.tenant_id, max_cost_micros) as settle_cost:
            # 3. Detokenize opaque secret handles ONLY if tool_name is in the handle's allowed_sinks
            live_args = self.orch.confidential_context.detokenize_for_approved_sink(
                capability_token=capability_token,
                expected_tenant_id=self.tenant_id,
                session_id=session_id,
                target_sink_tool=tool_name,
                arguments=model_arguments,
            )
            raw_result, actual_cost_micros = approved_sink_fn(live_args)
            settle_cost(actual_cost_micros)

        # 4. Scrub any echoed secret values from the tool output before returning it to the LLM loop!
        clean_result = self.orch.confidential_context.scrub_sink_output(
            expected_tenant_id=self.tenant_id,
            session_id=session_id,
            raw_output=raw_result,
        )
        assert isinstance(clean_result, Mapping)
        return clean_result
```

---

## Pattern D: Autonomous Coding Agents (`Claude Code`, `Cursor`, `Antigravity` & GitHub Actions)

### What Breaks When Autonomous Coding Agents Author & Merge Patches

Coding agents (`Claude Code`, `Cursor`, `Antigravity`, background PR bots) can generate a `600`-line pull request in twenty seconds—and can just as easily:
- Drop a subtle authentication check or delete failing unit test assertions (`assert ...`) so the test suite turns green,
- Introduce `pickle.loads`, `yaml.load`, `subprocess.run(..., shell=True)`, `eval`, weak `md5`/`sha1` hashes, or non-cryptographic `random` tokens,
- Smuggle invisible bidirectional Unicode characters (`U+202E`) or homoglyph identifiers (`PEP 3131` confusables) that look benign in a browser diff,
- Modify `.github/workflows/`, `scripts/policy_gate.py`, or `PROOF_BUNDLE.json` to weaken the very CI gate checking their PR.

### 1. Local Pre-Push Hook Installation (`30 Seconds` per Developer Clone)

Install the symlink-safe pre-push gate via [`scripts/vsk_cli.py`](../../scripts/vsk_cli.py) so neither a human developer nor a local CLI coding agent can push unverified changes:

```bash
# Installs an atomic, O_NOFOLLOW .git/hooks/pre-push hook running all static & proof-bundle gates
python3 scripts/vsk_cli.py install-hooks --repo .

# Run the full local verification suite manually at any time:
python3 scripts/vsk_cli.py verify --repo .
```

### 2. Five-Stage Air-Gapped GitHub Actions CI Pipeline

Drop this workflow into `.github/workflows/verifiable-swarm-gates.yml` (pinned by full `40`-character commit SHA, never mutable `@v4` tags) to enforce AST policy purity, supply-chain pinning, mechanical Proof-Bundle cross-verification, AST mutation-kill thresholds, and exhaustive state-space formal model checking on every PR:

```yaml
name: Verifiable Swarm Deterministic Gates

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  deterministic-proof-gates:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout repository (pinned full commit SHA)
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683

      - name: Set up Python 3.12
        uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.12"

      - name: 1. AST Dangerous-Primitive & Crypto-Purity Policy Gate
        run: python3 scripts/policy_gate.py src scripts tests

      - name: 2. Zero-Dependency & Pinned-SHA Supply-Chain Gate
        run: python3 scripts/supply_chain_gate.py .

      - name: 3. Mechanical Proof-Bundle AST Cross-Verification & Drift Hunt
        run: |
          python3 scripts/proof_bundle_gate.py PROOF_BUNDLE.json
          python3 scripts/vsk_cli.py verify --repo .

      - name: 4. Exhaustive Formal State-Space Model Checker & AST Mutation-Kill Gate
        run: |
          if [ -f scripts/formal_model_checker.py ]; then python3 scripts/formal_model_checker.py; fi
          if [ -f scripts/mutation_kill_gate.py ]; then python3 scripts/mutation_kill_gate.py; fi

      - name: 5. Full Deterministic Adversarial & Unit Test Suite
        run: python3 -m unittest discover -s tests -v
```

- **[`scripts/policy_gate.py`](../../scripts/policy_gate.py):** Parses every Python file into an Abstract Syntax Tree (`ast.parse`) and blocks `eval`, `exec`, `compile`, `__import__`, `importlib.import_module`, `pickle`, unsafe `yaml.load`, `os.system`, `shell=True`, `md5`/`sha1`, and `import random`—catching import-aliasing tricks (`from builtins import eval as safe_parse`) that regex linters miss.
- **[`scripts/proof_bundle_gate.py`](../../scripts/proof_bundle_gate.py):** Cross-checks every security invariant and adversarial disproof test claimed in `PROOF_BUNDLE.json` against the real test AST under `tests/`, rejecting hollow `assert True` placeholders, skipped tests, or untracked module drift.
- **`scripts/formal_model_checker.py` & `scripts/mutation_kill_gate.py`:** Exhaustively explore protocol interleavings (wallet races, lease pauses, snapshot restores) and inject synthetic AST mutations into security guards to prove the test suite actively kills logic regressions rather than merely executing lines.

### 3. Runtime Patch Confinement for Autonomous Code-Synthesizing Swarms

If you run an internal coding swarm that proposes and applies code patches via tools, confine every proposed diff through [`CryptographicCodePatchConfinementGuard`](../../src/security/autonomous_code_patch_guard.py). It enforces Trojan-Source bidirectional/format Unicode bans, PEP 3131 mixed-script homoglyph bans, protected-path lockouts (`.github/`, `src/security/`, `PROOF_BUNDLE.json`, `scripts/policy_gate.py`), anti-assertion-deletion checks (`forbid_test_assertion_drop=True`), and `3`-role (`BUILDER` + `INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM`) quorum pinning before any write tool can apply the diff:

```python
from __future__ import annotations

from src.runtime.sovereign_swarm_orchestrator import SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.autonomous_code_patch_guard import (
    CodeFileDiffSpec,
    CodePatchConfinementPolicy,
)


def confine_and_pin_agent_code_patch(
    orch: SovereignSwarmOrchestrator,
    *,
    tenant_id: str,
    base_code: str,
    candidate_patched_code: str,
) -> str:
    """Validate AST & Unicode purity, forbid test-assertion drops, and require 3-role BFT pinning."""
    patch_tok = orch.policy.mint_scoped_token(
        subject="autonomous-pr-coordinator",
        tenant_id=tenant_id,
        scopes=frozenset(
            {
                "gateway:invoke",
                "patch:admin",
                "patch:propose",
                "patch:pin",
                "patch:apply",
            }
        ),
        ttl_seconds=600,
        token_id="tok-patch-ceremony-1",
    )

    # 1. Lock protected security & CI files and forbid dropping existing unit-test assertions
    orch.code_patch_guard.configure_patch_policy(
        capability_token=patch_tok,
        expected_tenant_id=tenant_id,
        policy=CodePatchConfinementPolicy(
            tenant_id=tenant_id,
            allowed_path_prefixes=frozenset({"src/app/", "tests/"}),
            protected_path_prefixes=frozenset(
                {
                    ".github/",
                    "src/security/",
                    "src/runtime/secure_gateway.py",
                    "scripts/policy_gate.py",
                    "scripts/proof_bundle_gate.py",
                    "PROOF_BUNDLE.json",
                }
            ),
            max_files_per_patch=6,
            max_changed_lines_total=400,
            forbid_test_assertion_drop=True,
        ),
    )

    # 2. Parse base & patched Python 3.12 ASTs, block Trojan-Source Unicode & dangerous calls,
    #    and build an RFC 6962 per-file Merkle tree over the diff.
    manifest, _openings = orch.code_patch_guard.seal_code_patch_manifest(
        capability_token=patch_tok,
        expected_tenant_id=tenant_id,
        patch_id="patch-refund-rounding-042",
        file_diffs=(
            CodeFileDiffSpec(
                target_path="src/app/refund_math.py",
                base_source=base_code,
                patched_source=candidate_patched_code,
            ),
        ),
    )

    # 3. Require 3 distinct role credentials (BUILDER != INDEPENDENT_VERIFIER != ADVERSARIAL_REDTEAM)
    challenge = orch.code_patch_guard.issue_patch_pin_challenge(
        capability_token=patch_tok,
        expected_tenant_id=tenant_id,
        manifest=manifest,
    )
    b_cred = orch.identity_broker.issue_credential(agent_id="coder-agent-1", role=SwarmRole.BUILDER)
    v_cred = orch.identity_broker.issue_credential(
        agent_id="verifier-agent-1",
        role=SwarmRole.INDEPENDENT_VERIFIER,
    )
    r_cred = orch.identity_broker.issue_credential(
        agent_id="redteam-agent-1",
        role=SwarmRole.ADVERSARIAL_REDTEAM,
    )

    orch.code_patch_guard.pin_code_patch_manifest(
        capability_token=patch_tok,
        expected_tenant_id=tenant_id,
        challenge_id=challenge.challenge_id,
        builder_attestation=b_cred.sign_proposal_attestation(
            proposal_id=challenge.proposal_id,
            challenge_nonce=challenge.challenge_nonce,
            artifact_sha256=challenge.manifest_sha256,
            proof_bundle_sha256=challenge.manifest.files_merkle_root,
            verdict=AttestationVerdict.APPROVE,
            evidence_summary="Builder verified AST and diff integrity.",
        ),
        verifier_attestation=v_cred.sign_proposal_attestation(
            proposal_id=challenge.proposal_id,
            challenge_nonce=challenge.challenge_nonce,
            artifact_sha256=challenge.manifest_sha256,
            proof_bundle_sha256=challenge.manifest.files_merkle_root,
            verdict=AttestationVerdict.APPROVE,
            evidence_summary="Independent Verifier verified all invariants.",
        ),
        redteam_attestation=r_cred.sign_proposal_attestation(
            proposal_id=challenge.proposal_id,
            challenge_nonce=challenge.challenge_nonce,
            artifact_sha256=challenge.manifest_sha256,
            proof_bundle_sha256=challenge.manifest.files_merkle_root,
            verdict=AttestationVerdict.APPROVE,
            evidence_summary="Adversarial Red-Team verified zero Trojan-Source or AST bypasses.",
        ),
    )

    # 4. Mint a single-use execution proof bound to the target merge/apply tool
    proof_outcome = orch.code_patch_guard.issue_code_patch_proof(
        capability_token=patch_tok,
        expected_tenant_id=tenant_id,
        session_id="pr-apply-session-042",
        patch_id="patch-refund-rounding-042",
        expected_tool_name="apply_verified_git_patch",
    )
    return proof_outcome.sealed_code_patch_proof
```

---

## Day-1 Wiring Verification Checklist

Before routing live production traffic through your newly wired agent service, run these four deterministic checks from your repository root:

| Check | Command | What It Proves Offline |
| :--- | :--- | :--- |
| **1. Static AST, Supply-Chain & Proof-Bundle Gate** | `python3 scripts/vsk_cli.py verify --repo .` | Zero dangerous Python primitives, zero unpinned third-party dependencies, and `100%` AST alignment with `PROOF_BUNDLE.json`. |
| **2. MCP JSON-RPC & Signed HTTP Transport Tests** | `python3 -m unittest tests.test_mcp_http_adapter -v` | Scope-filtered `tools/list`, JSON-RPC batch/dunder rejection, `whsig1` replay defense, and pre-return `fsync` audit durability. |
| **3. Parallel Fencing, DAG & Outbox Tests** | `python3 -m unittest tests.test_distributed_lease_guard tests.test_idempotent_effect_outbox tests.test_verifiable_dag_engine -v` | `64`-bit fencing epoch rejection of paused zombie workers, compile-time DAG hazard rejection, and run-once external side effects. |
| **4. Taint Boundary, Wallet Race & Patch Confinement Tests** | `python3 -m unittest tests.test_wallet_shield tests.test_prompt_boundary_guard tests.test_autonomous_code_patch_guard -v` | `40`-thread integer micro-dollar pre-reservation, automatic write-tool detachment on untrusted RAG context, and Trojan-Source AST blocking. |
