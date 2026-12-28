"""Capstone End-to-End Zero-Trust Reference Swarm Application (Phases 1–7).

Composes every defense-in-depth layer in `verifiable-swarm-kit` into a concrete,
zero-dependency multi-agent orchestration workflow:
- `CryptoAgileKeyRing` (`HMAC-SHA512` floor) & `PolicyEngine` (short-TTL tokens)
- `WalletShield` & `BoundedAgentLoop` (Denial-of-Wallet & oscillation breakers)
- `TamperEvidentAuditLog` & `CanaryTripwireRegistry` (HMAC ledger & honey-tokens)
- `SelfHealingCoordinator` (single-flight circuit breaker & tenant quarantine)
- `UntrustedOutputFirewall` & `ZeroTrustExecutionGateway` (7-layer kernel + receipts)
- `AttenuatedDelegationAuthority` (monotonic sub-swarm scope/TTL/budget carving)
- `ZeroTrustMemoryGuard` (Biba taint barriers & stored prompt-injection defense)
- `ZeroTrustEgressBroker` (DNS-pinning single-use outbound connect grants)
- `AgentIdentityBroker` & `VerificationQuorumGate` (zero-shared-secret BFT quorum)
- `DeterministicForensicReplayer` (time-travel replay & silent-attacker detection)
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
import secrets
import threading
import time
from typing import Callable

from src.guards.wallet_shield import ShieldConfig, WalletShield
from src.resilience.containment import ContainmentConfig, SelfHealingCoordinator
from src.runtime.secure_gateway import (
    GatewayExecutionResult,
    RegisteredToolBinding,
    ZeroTrustExecutionGateway,
)
from src.runtime.swarm_consensus import (
    AttenuatedDelegationAuthority,
    AttestationVerdict,
    DelegatedGrant,
    QuorumReleaseDecision,
    SwarmRole,
    VerificationQuorumGate,
)
from src.security.agent_identity import AgentIdentityBroker
from src.security.ai_firewall import FieldSpec, ToolSpec, UntrustedOutputFirewall
from src.security.crypto_agility import CryptoAgileKeyRing
from src.security.egress_broker import (
    EgressGrant,
    PinnedEgressDestination,
    ZeroTrustEgressBroker,
)
from src.security.memory_guard import (
    MemoryRecord,
    MemoryTaintViolationError,
    MemoryTrustTier,
    ZeroTrustMemoryGuard,
)
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import CanaryTripwireRegistry, TamperEvidentAuditLog
from src.telemetry.forensic_replay import (
    DeterministicForensicReplayer,
    ForensicTimelineReport,
)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class DelegatedWorkerOutcome:
    """Verified outcome of an attenuated sub-swarm worker task and optional pinned egress."""

    tenant_id: str
    worker_subject: str
    child_token_id: str
    plan_memory_key: str
    gateway_result: GatewayExecutionResult
    verified_receipt_claims: Mapping[str, object]
    egress_grant: EgressGrant | None
    dialed_pinned_ip: str | None
    remaining_child_budget_micros: int


class VerifiableReferenceSwarmApp:
    """Reference multi-agent coordinator enforcing all Phases 1–7 zero-trust invariants."""

    SUMMARIZE_TOOL_MAX_COST = 400
    WEBHOOK_EGRESS_COST = 500

    def __init__(
        self,
        *,
        policy_secret: bytes,
        keyring_secret_512: bytes,
        audit_secret: bytes,
        identity_broker_secret_512: bytes,
        dns_resolver: Callable[[str, int], Sequence[str]],
        clock: Callable[[], float] = time.time,
        per_tenant_budget_micros: int = 25_000,
        global_budget_micros: int = 100_000,
        low_and_slow_threshold: int = 3,
    ) -> None:
        if not callable(dns_resolver):
            raise TypeError("dns_resolver must be callable.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self.clock = clock
        self.keyring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA512")
        self.keyring.add_key(
            kid="swarm-root-k1",
            key_material=keyring_secret_512,
            algorithm="HMAC-SHA512",
            make_active=True,
        )

        self.policy = PolicyEngine(signing_key=policy_secret, clock=clock)
        self.shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=per_tenant_budget_micros,
                global_budget_micros=global_budget_micros,
                window_seconds=60.0,
                max_in_flight_per_tenant=8,
            ),
            clock=clock,
        )
        self.audit = TamperEvidentAuditLog(integrity_key=audit_secret, clock=clock)
        self.canaries = CanaryTripwireRegistry(
            audit_log=self.audit,
            wallet_shield=self.shield,
            policy_engine=self.policy,
        )
        self.canaries.register_canary("secret/prod-root-kms-seed", "Decoy Production KMS Seed")

        self.containment = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="reference-swarm-kernel",
                failure_threshold=3,
                cooldown_seconds=15.0,
                tenant_anomaly_threshold=5,
            ),
            audit_log=self.audit,
            wallet_shield=self.shield,
            clock=clock,
        )
        self.firewall = UntrustedOutputFirewall()
        self.gateway = ZeroTrustExecutionGateway(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            firewall=self.firewall,
            audit_log=self.audit,
            canary_registry=self.canaries,
            containment=self.containment,
            keyring=self.keyring,
        )
        self.delegation = AttenuatedDelegationAuthority(
            policy_engine=self.policy,
            clock=clock,
        )
        self.memory = ZeroTrustMemoryGuard(
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.egress = ZeroTrustEgressBroker(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            firewall=self.firewall,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            dns_resolver=dns_resolver,
            clock=clock,
        )
        self.identity_broker = AgentIdentityBroker(
            root_secret=identity_broker_secret_512,
            clock=clock,
        )
        self.quorum_gate = VerificationQuorumGate(
            keyring=self.keyring,
            audit_log=self.audit,
        )
        self.forensics = DeterministicForensicReplayer(
            audit_log=self.audit,
            keyring=self.keyring,
            low_and_slow_threshold=low_and_slow_threshold,
        )

        self._lock = threading.Lock()
        self._collected_receipts: list[tuple[int, str]] = []
        self._register_default_tools_and_egress()

    def _register_default_tools_and_egress(self) -> None:
        summarize_spec = ToolSpec(
            name="analyze_verified_plan",
            fields={
                "plan_id": FieldSpec(field_type="str", max_length=64),
                "directive": FieldSpec(field_type="str", max_length=512),
                "priority": FieldSpec(field_type="int", min_value=1, max_value=5),
            },
        )

        def _analyze_handler(args: Mapping[str, object], tenant_id: str) -> tuple[object, int]:
            directive = str(args["directive"])
            summary = {
                "plan_id": str(args["plan_id"]),
                "priority": int(args["priority"]),  # type: ignore[arg-type]
                "tenant_id": tenant_id,
                "verified_word_count": len(directive.split()),
            }
            return summary, 250

        self.gateway.register_tool_binding(
            RegisteredToolBinding(
                spec=summarize_spec,
                required_scope="tool:analyze_plan",
                max_cost_micros=self.SUMMARIZE_TOOL_MAX_COST,
                handler=_analyze_handler,
                fallback_handler=lambda args: (
                    {"degraded": True, "plan_id": str(args["plan_id"])},
                    50,
                ),
            )
        )

        self.egress.register_destination(
            PinnedEgressDestination(
                host="hooks.verified-partner.example",
                required_scope="egress:partner_webhook",
                allowed_methods=frozenset({"POST"}),
                allowed_path_prefixes=("/v1/events",),
                max_request_body_bytes=16_384,
                max_response_body_bytes=65_536,
                cost_micros=self.WEBHOOK_EGRESS_COST,
                allow_same_host_https_redirects=False,
            )
        )

    def register_runtime_secret(self, secret_value: str) -> None:
        """Register a runtime secret across both outbound firewall and forensic telemetry redaction."""
        self.firewall.register_sensitive_value(secret_value)
        self.forensics.register_sensitive_value(secret_value)

    def issue_planner_root_grant(
        self,
        *,
        tenant_id: str,
        planner_subject: str,
        scopes: set[str] | frozenset[str],
        ttl_seconds: int = 300,
        budget_micros: int = 5_000,
    ) -> DelegatedGrant:
        token_id = f"root-{secrets.token_hex(8)}"
        return self.delegation.create_root_grant(
            subject=planner_subject,
            tenant_id=tenant_id,
            scopes=scopes,
            ttl_seconds=ttl_seconds,
            token_id=token_id,
            budget_micros=budget_micros,
        )

    def revoke_swarm_lineage(
        self,
        *,
        tenant_id: str,
        actor: str,
        root_or_branch_token_id: str,
    ) -> tuple[str, ...]:
        """Cascade-revoke a delegation subtree and record it in the tamper-evident ledger."""
        revoked_ids = self.delegation.revoke_cascade(root_or_branch_token_id)
        self.audit.append(
            tenant_id=tenant_id,
            actor=actor,
            action="DELEGATION_CASCADE_REVOKED",
            details={
                "revoked_token_id": root_or_branch_token_id,
                "revoked_token_ids": list(revoked_ids),
            },
        )
        return revoked_ids

    def ingest_untrusted_external_note(
        self,
        *,
        tenant_id: str,
        source_id: str,
        memory_key: str,
        raw_content: str,
        ttl_seconds: int = 300,
    ) -> MemoryRecord:
        """Store external data strictly under `MemoryTrustTier.UNTRUSTED_EXTERNAL`."""
        return self.memory.write_entry(
            tenant_id=tenant_id,
            memory_key=memory_key,
            author_agent_id=source_id,
            trust_tier=MemoryTrustTier.UNTRUSTED_EXTERNAL,
            content=raw_content,
            ttl_seconds=ttl_seconds,
        )

    def store_authenticated_plan(
        self,
        *,
        planner_token: str,
        tenant_id: str,
        memory_key: str,
        plan_directive: str,
        ttl_seconds: int = 300,
    ) -> MemoryRecord:
        """Verify planner capability (`memory:write_plan`) and store an authenticated plan cell."""
        claims = self.policy.authorize(
            token=planner_token,
            expected_tenant_id=tenant_id,
            required_scope="memory:write_plan",
        )
        rec = self.memory.write_entry(
            tenant_id=claims.tenant_id,
            memory_key=memory_key,
            author_agent_id=claims.subject,
            trust_tier=MemoryTrustTier.AUTHENTICATED_AGENT,
            content=plan_directive,
            ttl_seconds=ttl_seconds,
        )
        self.audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="MEMORY_CELL_WRITTEN",
            details={
                "memory_key": memory_key,
                "token_id": claims.token_id,
                "trust_tier": MemoryTrustTier.AUTHENTICATED_AGENT.value,
            },
        )
        return rec

    def execute_delegated_worker_task(
        self,
        *,
        parent_token: str,
        tenant_id: str,
        worker_subject: str,
        plan_memory_key: str,
        priority: int,
        carved_budget_micros: int = 1_500,
        worker_ttl_seconds: int = 120,
        webhook_url: str | None = None,
        resource_id: str | None = None,
    ) -> DelegatedWorkerOutcome:
        """Enforce parent worker scopes, Biba memory check, subagent attenuation, gateway & pinned egress."""
        from src.security.policy import AuthorizationError

        if not _is_strict_int(priority) or priority < 1 or priority > 5:
            raise ValueError("priority must be an int between 1 and 5.")

        # 1. Authenticate parent planner AND verify required worker scopes BEFORE touching memory keys!
        parent_claims = self.policy.authenticate_tenant(
            token=parent_token,
            expected_tenant_id=tenant_id,
        )
        needed_scopes: set[str] = {"gateway:invoke", "tool:analyze_plan"}
        if webhook_url is not None:
            needed_scopes.add("egress:partner_webhook")

        if not needed_scopes.issubset(parent_claims.scopes):
            missing = sorted(needed_scopes - parent_claims.scopes)
            raise AuthorizationError(
                f"Parent token lacks required worker delegation scopes: {missing}"
            )

        # 2. Enforce Biba integrity floor: UNTRUSTED_EXTERNAL memory CANNOT drive worker execution
        try:
            plan_record = self.memory.read_entry(
                caller_tenant_id=parent_claims.tenant_id,
                memory_key=plan_memory_key,
                min_trust_tier=MemoryTrustTier.AUTHENTICATED_AGENT,
            )
        except MemoryTaintViolationError:
            self.containment.record_tenant_anomaly(
                parent_claims.tenant_id,
                f"MemoryTaintBlocked:{plan_memory_key}",
            )
            self.audit.append(
                tenant_id=parent_claims.tenant_id,
                actor=parent_claims.subject,
                action="MEMORY_TAINT_BLOCKED",
                details={
                    "memory_key": plan_memory_key,
                    "token_id": parent_claims.token_id,
                },
            )
            raise

        # 3. Attenuate subagent scopes to the exact minimal subset required for this worker task
        child_token_id = f"worker-{secrets.token_hex(8)}"
        child_grant = self.delegation.delegate_subagent(
            parent_token=parent_token,
            expected_tenant_id=tenant_id,
            child_subject=worker_subject,
            child_token_id=child_token_id,
            requested_scopes=needed_scopes,
            requested_ttl_seconds=worker_ttl_seconds,
            carved_budget_micros=carved_budget_micros,
        )

        # 4. Pre-deduct maximum tool cost from the child grant's carved sub-swarm budget
        remaining = self.delegation.consume_grant_budget(
            token=child_grant.token,
            expected_tenant_id=tenant_id,
            required_scope="tool:analyze_plan",
            cost_micros=self.SUMMARIZE_TOOL_MAX_COST,
        )

        tool_args = {
            "directive": plan_record.content,
            "plan_id": plan_memory_key,
            "priority": priority,
        }
        raw_tool_json = json.dumps(
            {"arguments": tool_args, "tool": "analyze_verified_plan"},
            separators=(",", ":"),
            sort_keys=True,
        )
        session_id = f"sess-{child_token_id}"
        gw_result = self.gateway.execute_tool_call(
            token=child_grant.token,
            expected_tenant_id=tenant_id,
            session_id=session_id,
            raw_tool_call_json=raw_tool_json,
            resource_id=resource_id,
        )

        # 5. Downstream single-use verification of the gateway receipt
        verified_receipt = self.gateway.verify_execution_receipt(
            sealed_receipt=gw_result.sealed_receipt,
            expected_tenant_id=tenant_id,
            expected_tool_name="analyze_verified_plan",
            expected_arguments=tool_args,
            consume_once=True,
        )
        with self._lock:
            self._collected_receipts.append((gw_result.audit_seq, gw_result.sealed_receipt))

        # 6. Optional DNS-pinned zero-trust outbound webhook delivery
        egress_grant: EgressGrant | None = None
        dialed_ip: str | None = None
        if webhook_url is not None:
            remaining = self.delegation.consume_grant_budget(
                token=child_grant.token,
                expected_tenant_id=tenant_id,
                required_scope="egress:partner_webhook",
                cost_micros=self.WEBHOOK_EGRESS_COST,
            )
            payload_bytes = json.dumps(
                {
                    "audit_seq": gw_result.audit_seq,
                    "output": gw_result.output,
                    "tenant_id": tenant_id,
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            hdrs = {"content-type": "application/json", "x-swarm-worker": worker_subject}

            egress_grant = self.egress.authorize_and_pin_egress(
                capability_token=child_grant.token,
                expected_tenant_id=tenant_id,
                method="POST",
                url=webhook_url,
                headers=hdrs,
                body=payload_bytes,
                grant_ttl_seconds=30,
            )
            # Transport dialer consumes the single-use grant strictly against `pinned_ip` + `canonical_host`
            self.egress.consume_egress_grant(
                sealed_grant=egress_grant.sealed_grant,
                expected_tenant_id=tenant_id,
                dial_ip=egress_grant.pinned_ip,
                tls_server_hostname=egress_grant.canonical_host,
                port=egress_grant.port,
                method=egress_grant.method,
                path_and_query=egress_grant.canonical_path_and_query,
                headers=hdrs,
                body=payload_bytes,
            )
            dialed_ip = egress_grant.pinned_ip

        return DelegatedWorkerOutcome(
            tenant_id=tenant_id,
            worker_subject=worker_subject,
            child_token_id=child_token_id,
            plan_memory_key=plan_memory_key,
            gateway_result=gw_result,
            verified_receipt_claims=verified_receipt,
            egress_grant=egress_grant,
            dialed_pinned_ip=dialed_ip,
            remaining_child_budget_micros=remaining,
        )

    def run_bft_release_ceremony(
        self,
        *,
        proposal_id: str,
        artifact_sha256: str,
        proof_bundle_sha256: str,
        builder_id: str,
        verifier_id: str,
        redteam_id: str,
        redteam_verdict: AttestationVerdict = AttestationVerdict.APPROVE,
    ) -> QuorumReleaseDecision:
        """Execute a zero-shared-secret 3-role HKDF-brokered release ceremony."""
        from scripts.verify_release_quorum import evaluate_brokered_quorum

        nonce = self.identity_broker.issue_challenge_nonce(proposal_id=proposal_id, ttl_seconds=120)
        b_cred = self.identity_broker.issue_credential(agent_id=builder_id, role=SwarmRole.BUILDER, ttl_seconds=120)
        v_cred = self.identity_broker.issue_credential(
            agent_id=verifier_id,
            role=SwarmRole.INDEPENDENT_VERIFIER,
            ttl_seconds=120,
        )
        r_cred = self.identity_broker.issue_credential(
            agent_id=redteam_id,
            role=SwarmRole.ADVERSARIAL_REDTEAM,
            ttl_seconds=120,
        )

        sigs = [
            b_cred.sign_proposal_attestation(
                proposal_id=proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=artifact_sha256,
                proof_bundle_sha256=proof_bundle_sha256,
                challenge_nonce=nonce,
                evidence_summary="Builder verified deterministic assembly.",
            ),
            v_cred.sign_proposal_attestation(
                proposal_id=proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=artifact_sha256,
                proof_bundle_sha256=proof_bundle_sha256,
                challenge_nonce=nonce,
                evidence_summary="Independent Verifier proved invariants.",
            ),
            r_cred.sign_proposal_attestation(
                proposal_id=proposal_id,
                verdict=redteam_verdict,
                artifact_sha256=artifact_sha256,
                proof_bundle_sha256=proof_bundle_sha256,
                challenge_nonce=nonce,
                evidence_summary=(
                    "Adversarial Red-Team approved release."
                    if redteam_verdict == AttestationVerdict.APPROVE
                    else "Adversarial Red-Team vetoed release on exploit."
                ),
            ),
        ]
        return evaluate_brokered_quorum(
            proposal_id=proposal_id,
            challenge_nonce=nonce,
            expected_artifact_sha256=artifact_sha256,
            expected_proof_bundle_sha256=proof_bundle_sha256,
            agent_attestations=sigs,
            identity_broker=self.identity_broker,
            quorum_gate=self.quorum_gate,
        )

    def run_forensic_audit(
        self,
        *,
        up_to_seq: int | None = None,
        extra_receipts: Sequence[str] | None = None,
    ) -> ForensicTimelineReport:
        """Replay the hash-chained audit ledger and cross-verify all collected gateway receipts."""
        with self._lock:
            if extra_receipts is None:
                receipts = tuple(
                    rcpt
                    for seq, rcpt in self._collected_receipts
                    if up_to_seq is None or (isinstance(up_to_seq, int) and seq <= up_to_seq)
                )
            else:
                receipts = tuple(extra_receipts)
        return self.forensics.replay_timeline(
            up_to_seq=up_to_seq,
            sealed_receipts=receipts,
            expected_full_head_hash=self.audit.head_hash(),
        )
