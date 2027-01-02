"""Unified Phase 1–10 Sovereign North Star Swarm Orchestrator.

Composes every build-time and run-time Zero-Trust layer across Phases 1–10 into
a single unbypassable control plane:
1. Atomic 7-Subsystem Secret Synchronization (`register_runtime_secret`):
   propagates sensitive runtime credentials simultaneously across
   `UntrustedOutputFirewall`, `DeterministicForensicReplayer`,
   `HumanEscalationGate`, `OfflineIncidentTriager`,
   `CounterexampleImmunitySynthesizer`, `LiveShadowInvariantVerifier`, and
   `RuntimeCanaryDriftSentinel` — eliminating secret-redaction drift.
2. Pre-Handler Admission Before Atomic `HumanApprovalReceipt` Consumption &
   Sub-Swarm Carved Budget Enforcement:
   - Validates `session_id`, `request_id`, `resource_id`, active signing key,
     capability token, tool scope, canary honey-tokens, firewall argument
     schema, and `AttenuatedDelegationAuthority` carved sub-swarm budgets
     *before* executing.
   - Pre-checks `HumanApprovalReceipt` (`consume_once=False`, binding
     `expected_requesting_subject`) upfront, and atomically consumes it
     (`consume_once=True`) inside Layer 6 right before the tool handler runs —
     so transient pre-handler budget/loop/ticket rejections NEVER burn a valid
     human dual-control receipt!
3. Exact Handler-Started Canary Telemetry + Live Shadow Postcondition Proof:
   distinguishes pre-handler admission rejections (`cancel_unrecorded_ticket`,
   preventing zero-cost `session_id=""` canary rollback DoS) from genuine
   handler crashes (including inner `RunawayLoopError`/`BudgetExceededError`,
   eliminating canary survivorship bias), and proves postconditions/bleed/shadow
   equivalence via `LiveShadowInvariantVerifier`.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from typing import Callable
import unicodedata

from src.guards.adaptive_concurrency_guard import AdaptiveConcurrencyAdmissionGuard
from src.guards.wallet_shield import (
    KillSwitchTrippedError,
    ShieldConfig,
    WalletShield,
)
from src.resilience.canary_drift_sentinel import (
    CanaryDriftPolicy,
    CanaryRoutingTicket,
    CanarySentinelError,
    ReleaseCohort,
    RolloutDecisionSnapshot,
    RuntimeCanaryDriftSentinel,
)
from src.resilience.containment import ContainmentConfig, SelfHealingCoordinator
from src.resilience.idempotent_effect_outbox import IdempotentSideEffectOutbox
from src.resilience.immunity_synthesizer import (
    CounterexampleImmunitySynthesizer,
    ImmunityPatchContract,
)
from src.resilience.liveness_deadman_watchdog import CryptographicDeadManWatchdog
from src.resilience.offline_triage import OfflineIncidentTriager
from src.resilience.verifiable_state_recovery import VerifiableStateSnapshotEngine
from src.runtime.secure_gateway import (
    GatewayExecutionResult,
    RegisteredToolBinding,
    ZeroTrustExecutionGateway,
)
from src.runtime.distributed_lease_guard import (
    FencedResourceStateStore,
    FencingTokenLeaseCoordinator,
)
from src.runtime.enclave_sandbox import HermeticSubprocessSandbox
from src.runtime.fair_swarm_scheduler import ByzantineFairSwarmScheduler
from src.runtime.semantic_quorum_verifier import ByzantineSemanticQuorumVerifier
from src.runtime.shadow_verifier import (
    LiveShadowInvariantVerifier,
    ShadowInvariantSpec,
    ShadowVerifiedResult,
)
from src.runtime.swarm_consensus import (
    AttenuatedDelegationAuthority,
    VerificationQuorumGate,
)
from src.runtime.temporal_ltl_monitor import (
    TemporalSequenceMonitor,
    TemporalTransitionReceipt,
)
from src.runtime.verifiable_dag_engine import VerifiableSpeculativeDagEngine
from src.runtime.verifiable_schema_registry import VerifiableSchemaEvolutionRegistry
from src.security.agent_identity import AgentIdentityBroker
from src.security.ai_firewall import (
    FirewallBlockedError,
    UntrustedOutputFirewall,
    _precheck_json_nesting_depth,
)
from src.security.commit_reveal_ceremony import CommitRevealAntiCollusionCoordinator
from src.security.confidential_context_broker import ConfidentialContextBroker
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.security.egress_broker import ZeroTrustEgressBroker
from src.security.federated_handshake import (
    FederatedSwarmTrustBroker,
    VerifiedFederatedIngress,
)
from src.security.human_approval_gate import (
    BlastRadiusTier,
    HumanEscalationGate,
    HumanReceiptVerificationError,
)
from src.security.ifc_taint_lattice import DynamicIfcFlowGuard
from src.security.intent_origin_guard import (
    CryptographicIntentOriginGuard,
    IntentAuthorizationOutcome,
    IntentOriginError,
)
from src.security.memory_guard import MemoryTrustTier, ZeroTrustMemoryGuard
from src.security.policy import AuthorizationError, PolicyEngine
from src.security.pqc_hash_anchor import HashBasedPostQuantumAnchor
from src.security.provenance_citation_verifier import CryptographicCitationLineageVerifier
from src.security.release_attester import HermeticReleaseBundleAttester
from src.security.threshold_custody import ThresholdCustodyCeremonyBroker
from src.security.tool_supply_chain_guard import ToolSupplyChainAttestationRegistry
from src.telemetry.audit_chain import CanaryTripwireRegistry, TamperEvidentAuditLog
from src.telemetry.forensic_replay import (
    DeterministicForensicReplayer,
    ForensicTimelineReport,
)
from src.telemetry.merkle_transparency import (
    SplitViewWitnessGossip,
    VerifiableMerkleTransparencyLog,
    WitnessIdentityPool,
)
from src.guards.agentic_goal_drift_sentinel import (
    TrajectoryAlignmentProofError,
    TrajectoryGoalDriftError,
    ZeroFloatTrajectoryGoalDriftSentinel,
)
from src.guards.anti_sandbagging_eval_guard import (
    AntiSandbaggingEvalError,
    AntiSandbaggingProofError,
    ZeroFloatCapabilitySandbaggingSentinel,
)
from src.guards.cyber_physical_simplex_guard import (
    CyberPhysicalSimplexError,
    CyberPhysicalSimplexProofError,
    ZeroFloatCyberPhysicalSimplexGuard,
)
from src.guards.lora_weight_delta_guard import (
    LoRaWeightDeltaError,
    LoRaWeightProofError,
    ZeroFloatLoRaAdapterWeightGuard,
)
from src.guards.constrained_grammar_decoder_guard import (
    ConstrainedGrammarError,
    ConstrainedGrammarProofError,
    ZeroFloatConstrainedGrammarDecoderGuard,
)
from src.guards.speculative_decoding_verifier_guard import (
    SpeculativeDecodingError,
    SpeculativeDecodingProofError,
    ZeroFloatSpeculativeDecodingVerifierGuard,
)
from src.guards.token_velocity_backpressure_guard import ZeroFloatTokenVelocityGovernor
from src.resilience.cross_region_replication_guard import CrossRegionDisasterRecoveryGuard
from src.runtime.anti_sybil_diversity_guard import ByzantineAntiSybilDiversityGuard
from src.runtime.causal_ordering_guard import ByzantineCausalOrderingGuard
from src.runtime.verifiable_compute_receipt import VerifiableWorkReceiptVerifier
from src.security.agentic_commerce_escrow_guard import (
    AgenticCommerceError,
    AgenticCommerceProofError,
    CryptographicAgenticCommerceGuard,
)
from src.security.agentic_microsegmentation_guard import (
    AgenticMicrosegmentationError,
    AgenticMicrosegmentationProofError,
    ZeroFloatServiceMeshMicrosegmentationGuard,
    validate_canonical_spiffe_id,
)
from src.security.autonomous_code_patch_guard import (
    CodePatchConfinementError,
    CodePatchProofError,
    CryptographicCodePatchConfinementGuard,
)
from src.security.cryptographic_erasure_guard import CryptographicErasureLifecycleGuard
from src.security.episodic_memory_sleep_guard import (
    CryptographicEpisodicMemoryConsolidationGuard,
    EpisodicMemoryConsolidationError,
    EpisodicMemoryProofError,
    EpisodicTrustTier,
)
from src.security.federated_gradient_aggregation_guard import (
    ByzantineGradientPoisoningError,
    FederatedGradientAggregationError,
    FederatedGradientProofError,
    ZeroFloatByzantineGradientAggregationGuard,
    compute_gradient_vector_sha256,
)
from src.security.graph_rag_ontology_guard import (
    CryptographicGraphRagOntologyGuard,
    GraphRagOntologyError,
    GraphRagProofError,
    GraphTrustTier,
)
from src.security.many_shot_context_dilution_guard import (
    ManyShotContextDilutionError,
    ManyShotContextProofError,
    ZeroFloatManyShotContextDilutionGuard,
)
from src.security.kv_cache_isolation_guard import (
    CryptographicKvCacheIsolationGuard,
    KvCacheIsolationError,
    KvCacheProofError,
)
from src.security.model_routing_attestation_guard import (
    CryptographicModelRoutingGuard,
    ModelRoutingError,
    ModelRoutingProofError,
    ModelSafetyTier,
)
from src.security.multimodal_computer_use_guard import (
    ComputerUseDomError,
    ComputerUseProofError,
    CryptographicComputerUseDomGuard,
)
from src.security.physical_oracle_referee_guard import (
    CryptographicPhysicalOracleRefereeGuard,
    PhysicalOracleProofError,
    PhysicalOracleRefereeError,
)
from src.security.prompt_boundary_guard import (
    CryptographicPromptBoundaryGuard,
    PromptBoundaryError,
    PromptBoundaryProofError,
)
from src.security.realtime_voice_biometric_guard import (
    CryptographicRealtimeVoiceBiometricGuard,
    RealtimeVoiceBiometricError,
    RealtimeVoiceProofError,
)
from src.security.reasoning_trace_steganography_guard import (
    CryptographicReasoningTraceMonitorGuard,
    ReasoningTraceMonitorError,
    ReasoningTraceProofError,
)
from src.security.remote_enclave_attestation import (
    CryptographicEnclaveAttestationVerifier,
    EnclaveAttestationProofError,
    RemoteEnclaveAttestationError,
    compute_governed_workload_manifest_sha256,
)
from src.security.training_data_lineage_guard import (
    CryptographicDatasetLineageGuard,
    DatasetLineageError,
    DatasetLineageProofError,
    DatasetTrustTier,
)
from src.telemetry.constitutional_compliance_attester import ConstitutionalComplianceAttester
from src.telemetry.privacy_budget_accountant import ZeroFloatPrivacyBudgetAccountant
from src.telemetry.provenance_watermark_guard import CryptographicProvenanceWatermarkGuard


_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_MODEL_DATASET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_RPC_METHOD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._/-]{1,63}$")


def _validate_clean_nonempty_str(value: object, label: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} cannot contain ASCII control characters.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} contains invalid UTF-8 surrogates.") from exc
    return value


@dataclass(frozen=True)
class GovernedToolRegistration:
    """Binds a gateway tool handler to its BlastRadiusTier and ShadowInvariantSpec."""

    binding: RegisteredToolBinding
    blast_radius_tier: BlastRadiusTier
    shadow_spec: ShadowInvariantSpec
    description: str = "Governed sovereign swarm tool."
    raw_handler: Callable[..., object] | None = None
    require_intent_mandate: bool = False
    enclave_policy_id: str | None = None
    require_prompt_boundary_proof: bool = False
    expected_target_model_id: str | None = None
    require_model_routing_proof: bool = False
    min_model_safety_tier: ModelSafetyTier = ModelSafetyTier.STANDARD_ALIGNED
    required_dataset_id: str | None = None
    require_dataset_lineage_proof: bool = False
    min_dataset_trust_tier: DatasetTrustTier = DatasetTrustTier.VERIFIED_FIRST_PARTY
    required_patch_id: str | None = None
    require_code_patch_proof: bool = False
    required_mission_id: str | None = None
    require_trajectory_alignment_proof: bool = False
    require_kv_cache_isolation_proof: bool = False
    required_computer_use_policy_id: str | None = None
    require_computer_use_proof: bool = False
    required_commerce_mandate_id: str | None = None
    require_commerce_dvp_proof: bool = False
    required_simplex_envelope_id: str | None = None
    require_simplex_proof: bool = False
    required_physical_oracle_id: str | None = None
    require_physical_oracle_proof: bool = False
    required_episodic_rule_id: str | None = None
    require_episodic_memory_proof: bool = False
    min_episodic_trust_tier: EpisodicTrustTier = EpisodicTrustTier.AUTHENTICATED_USER
    required_sandbagging_policy_id: str | None = None
    require_anti_sandbagging_proof: bool = False
    required_reasoning_policy_id: str | None = None
    require_reasoning_trace_proof: bool = False
    required_voice_speaker_subject_id: str | None = None
    require_voice_biometric_proof: bool = False
    required_lora_adapter_id: str | None = None
    require_lora_weight_proof: bool = False
    required_speculative_pair_id: str | None = None
    require_speculative_decoding_proof: bool = False
    required_graph_ontology_id: str | None = None
    require_graph_rag_proof: bool = False
    min_graph_trust_tier: GraphTrustTier = GraphTrustTier.UNTRUSTED_EXTERNAL
    required_microsegmentation_policy_id: str | None = None
    required_target_spiffe_id: str | None = None
    required_rpc_method: str | None = None
    require_microsegmentation_proof: bool = False
    required_constrained_grammar_id: str | None = None
    require_constrained_grammar_proof: bool = False
    required_many_shot_policy_id: str | None = None
    require_many_shot_context_proof: bool = False
    required_federated_contract_id: str | None = None
    require_federated_gradient_proof: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.binding, RegisteredToolBinding):
            raise TypeError("binding must be a RegisteredToolBinding.")
        if not isinstance(self.blast_radius_tier, BlastRadiusTier):
            raise TypeError("blast_radius_tier must be a BlastRadiusTier.")
        if not isinstance(self.shadow_spec, ShadowInvariantSpec):
            raise TypeError("shadow_spec must be a ShadowInvariantSpec.")
        if not isinstance(self.description, str) or not self.description.strip() or len(self.description) > 1024:
            raise ValueError("description must be a non-empty string <= 1024 chars.")
        if self.raw_handler is not None and not callable(self.raw_handler):
            raise TypeError("raw_handler must be callable or None.")
        if not isinstance(self.require_intent_mandate, bool):
            raise TypeError("require_intent_mandate must be a bool.")
        if not isinstance(self.require_prompt_boundary_proof, bool):
            raise TypeError("require_prompt_boundary_proof must be a bool.")
        if not isinstance(self.require_model_routing_proof, bool):
            raise TypeError("require_model_routing_proof must be a bool.")
        if not isinstance(self.min_model_safety_tier, ModelSafetyTier):
            raise TypeError("min_model_safety_tier must be a ModelSafetyTier.")
        if not isinstance(self.require_dataset_lineage_proof, bool):
            raise TypeError("require_dataset_lineage_proof must be a bool.")
        if not isinstance(self.min_dataset_trust_tier, DatasetTrustTier):
            raise TypeError("min_dataset_trust_tier must be a DatasetTrustTier.")
        if not isinstance(self.require_code_patch_proof, bool):
            raise TypeError("require_code_patch_proof must be a bool.")
        if not isinstance(self.require_trajectory_alignment_proof, bool):
            raise TypeError("require_trajectory_alignment_proof must be a bool.")
        if not isinstance(self.require_kv_cache_isolation_proof, bool):
            raise TypeError("require_kv_cache_isolation_proof must be a bool.")
        if not isinstance(self.require_computer_use_proof, bool):
            raise TypeError("require_computer_use_proof must be a bool.")
        if not isinstance(self.require_commerce_dvp_proof, bool):
            raise TypeError("require_commerce_dvp_proof must be a bool.")
        if not isinstance(self.require_simplex_proof, bool):
            raise TypeError("require_simplex_proof must be a bool.")
        if not isinstance(self.require_physical_oracle_proof, bool):
            raise TypeError("require_physical_oracle_proof must be a bool.")
        if not isinstance(self.require_episodic_memory_proof, bool):
            raise TypeError("require_episodic_memory_proof must be a bool.")
        if not isinstance(self.min_episodic_trust_tier, EpisodicTrustTier):
            raise TypeError("min_episodic_trust_tier must be an EpisodicTrustTier.")
        if not isinstance(self.require_anti_sandbagging_proof, bool):
            raise TypeError("require_anti_sandbagging_proof must be a bool.")
        if not isinstance(self.require_reasoning_trace_proof, bool):
            raise TypeError("require_reasoning_trace_proof must be a bool.")
        if not isinstance(self.require_voice_biometric_proof, bool):
            raise TypeError("require_voice_biometric_proof must be a bool.")
        if not isinstance(self.require_lora_weight_proof, bool):
            raise TypeError("require_lora_weight_proof must be a bool.")
        if not isinstance(self.require_speculative_decoding_proof, bool):
            raise TypeError("require_speculative_decoding_proof must be a bool.")
        if not isinstance(self.require_graph_rag_proof, bool):
            raise TypeError("require_graph_rag_proof must be a bool.")
        if not isinstance(self.min_graph_trust_tier, GraphTrustTier):
            raise TypeError("min_graph_trust_tier must be a GraphTrustTier.")
        if not isinstance(self.require_microsegmentation_proof, bool):
            raise TypeError("require_microsegmentation_proof must be a bool.")
        if not isinstance(self.require_constrained_grammar_proof, bool):
            raise TypeError("require_constrained_grammar_proof must be a bool.")
        if not isinstance(self.require_many_shot_context_proof, bool):
            raise TypeError("require_many_shot_context_proof must be a bool.")
        if not isinstance(self.require_federated_gradient_proof, bool):
            raise TypeError("require_federated_gradient_proof must be a bool.")
        if self.required_voice_speaker_subject_id is not None:
            _validate_clean_nonempty_str(
                self.required_voice_speaker_subject_id,
                "required_voice_speaker_subject_id",
                max_len=256,
            )
            if self.required_voice_speaker_subject_id != self.required_voice_speaker_subject_id.strip():
                raise ValueError("required_voice_speaker_subject_id cannot have leading/trailing whitespace.")
        if self.required_target_spiffe_id is not None:
            validate_canonical_spiffe_id(self.required_target_spiffe_id, label="required_target_spiffe_id")
        if self.required_rpc_method is not None and (
            not isinstance(self.required_rpc_method, str)
            or not _RPC_METHOD_RE.match(self.required_rpc_method)
            or ".." in self.required_rpc_method
            or "//" in self.required_rpc_method
        ):
            raise ValueError("required_rpc_method must match ^[A-Za-z][A-Za-z0-9._/-]{1,63}$ without '..' or '//'.")
        if self.enclave_policy_id is not None and (
            not isinstance(self.enclave_policy_id, str) or not _ID_RE.match(self.enclave_policy_id)
        ):
            raise ValueError("enclave_policy_id must match ^[A-Za-z0-9._:-]{1,64}$ when specified.")
        for opt_lbl, opt_val in (
            ("expected_target_model_id", self.expected_target_model_id),
            ("required_dataset_id", self.required_dataset_id),
            ("required_patch_id", self.required_patch_id),
            ("required_mission_id", self.required_mission_id),
            ("required_computer_use_policy_id", self.required_computer_use_policy_id),
            ("required_commerce_mandate_id", self.required_commerce_mandate_id),
            ("required_simplex_envelope_id", self.required_simplex_envelope_id),
            ("required_physical_oracle_id", self.required_physical_oracle_id),
            ("required_episodic_rule_id", self.required_episodic_rule_id),
            ("required_sandbagging_policy_id", self.required_sandbagging_policy_id),
            ("required_reasoning_policy_id", self.required_reasoning_policy_id),
            ("required_lora_adapter_id", self.required_lora_adapter_id),
            ("required_speculative_pair_id", self.required_speculative_pair_id),
            ("required_graph_ontology_id", self.required_graph_ontology_id),
            ("required_microsegmentation_policy_id", self.required_microsegmentation_policy_id),
            ("required_constrained_grammar_id", self.required_constrained_grammar_id),
            ("required_many_shot_policy_id", self.required_many_shot_policy_id),
            ("required_federated_contract_id", self.required_federated_contract_id),
        ):
            if opt_val is not None and (
                not isinstance(opt_val, str) or not _MODEL_DATASET_ID_RE.match(opt_val)
            ):
                raise ValueError(f"{opt_lbl} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$ when specified.")
        if self.binding.spec.name != self.shadow_spec.tool_name:
            raise ValueError("binding.spec.name must match shadow_spec.tool_name.")
        if (
            self.blast_radius_tier == BlastRadiusTier.CRITICAL_IRREVERSIBLE
            and self.shadow_spec.allow_degraded_fallback
        ):
            raise ValueError(
                "CRITICAL_IRREVERSIBLE tools must set shadow_spec.allow_degraded_fallback=False."
            )


@dataclass(frozen=True)
class SovereignExecutionOutcome:
    """End-to-end cryptographically proven execution outcome across Phases 1–27."""

    tool_name: str
    tenant_id: str
    actor_subject: str
    blast_radius_tier: BlastRadiusTier
    routed_cohort: ReleaseCohort | None
    routed_release_version: str | None
    frozen_output: Mapping[str, object]
    charged_cost_micros: int
    gateway_result: GatewayExecutionResult
    shadow_result: ShadowVerifiedResult
    verified_gateway_receipt: Mapping[str, object]
    verified_shadow_proof: Mapping[str, object]
    canary_snapshot: RolloutDecisionSnapshot | None
    temporal_receipt: TemporalTransitionReceipt | None = None
    intent_outcome: IntentAuthorizationOutcome | None = None
    verified_intent_proof: Mapping[str, object] | None = None
    verified_enclave_attestation: Mapping[str, object] | None = None
    verified_prompt_boundary: Mapping[str, object] | None = None
    verified_model_routing: Mapping[str, object] | None = None
    verified_dataset_lineage: Mapping[str, object] | None = None
    verified_code_patch: Mapping[str, object] | None = None
    verified_trajectory_alignment: Mapping[str, object] | None = None
    verified_kv_cache_isolation: Mapping[str, object] | None = None
    verified_computer_use: Mapping[str, object] | None = None
    verified_commerce_dvp: Mapping[str, object] | None = None
    verified_simplex: Mapping[str, object] | None = None
    verified_physical_oracle: Mapping[str, object] | None = None
    verified_episodic_memory: Mapping[str, object] | None = None
    verified_anti_sandbagging: Mapping[str, object] | None = None
    verified_reasoning_trace: Mapping[str, object] | None = None
    verified_voice_biometric: Mapping[str, object] | None = None
    verified_lora_weight: Mapping[str, object] | None = None
    verified_speculative_decoding: Mapping[str, object] | None = None
    verified_graph_rag: Mapping[str, object] | None = None
    verified_microsegmentation: Mapping[str, object] | None = None
    verified_constrained_grammar: Mapping[str, object] | None = None
    verified_many_shot_context: Mapping[str, object] | None = None
    verified_federated_gradient: Mapping[str, object] | None = None


class _ExecutionInvocationContext(threading.local):
    def __init__(self) -> None:
        super().__init__()
        self.active_frame: dict[str, object] | None = None


class SovereignSwarmOrchestrator:
    """Unified Phase 1–27 Zero-Trust Sovereign Swarm Runtime."""

    MAX_COLLECTED_RECEIPTS = 4_096

    def __init__(
        self,
        *,
        local_federation_domain: str,
        local_proof_bundle_sha256: str,
        local_invariant_count: int,
        local_redteam_suite_count: int,
        policy_secret: bytes,
        keyring_secret_512: bytes,
        audit_secret: bytes,
        agent_identity_secret_512: bytes,
        human_root_secret_512: bytes,
        dns_resolver: Callable[[str, int], Sequence[str]],
        clock: Callable[[], float] = time.time,
        per_tenant_budget_micros: int = 100_000,
        global_budget_micros: int = 500_000,
        canary_policy: CanaryDriftPolicy | None = None,
        canary_routing_secret: bytes | None = None,
        min_human_review_dwell_seconds: float = 2.0,
        confidential_vault_secret_512: bytes | None = None,
        merkle_blinding_secret: bytes | None = None,
        witness_root_secret_512: bytes | None = None,
        merkle_log_id: str = "sovereign-merkle-log-v1",
        witness_quorum_threshold: int = 2,
        pqc_root_seed_512: bytes | None = None,
        pqc_anchor_id: str = "sovereign-pqc-anchor-v1",
        pqc_tree_capacity: int = 8,
        semantic_outlier_threshold: int = 3,
        threshold_custody_secret_512: bytes | None = None,
        enclave_hardware_secret_512: bytes | None = None,
        watermark_root_secret_512: bytes | None = None,
        prompt_boundary_secret_512: bytes | None = None,
        work_seed_secret_512: bytes | None = None,
        dr_root_secret_512: bytes | None = None,
        model_routing_secret_512: bytes | None = None,
        crypto_erasure_secret_512: bytes | None = None,
        velocity_ticket_secret_512: bytes | None = None,
        dataset_lineage_secret_512: bytes | None = None,
        compliance_root_secret_512: bytes | None = None,
        kv_cache_secret_512: bytes | None = None,
        oracle_hardware_secret_512: bytes | None = None,
        episodic_memory_secret_512: bytes | None = None,
        canary_probe_secret_512: bytes | None = None,
        cot_provider_secret_512: bytes | None = None,
        audio_hardware_secret_512: bytes | None = None,
        lora_hardware_secret_512: bytes | None = None,
        speculative_hardware_secret_512: bytes | None = None,
        mesh_svid_secret_512: bytes | None = None,
        grammar_hardware_secret_512: bytes | None = None,
        many_shot_anchor_secret_512: bytes | None = None,
        federated_enclave_secret_512: bytes | None = None,
        require_tool_supply_chain_pins: bool = False,
        require_intent_mandates: bool = False,
        require_enclave_attestations: bool = False,
        require_prompt_boundary_proofs: bool = False,
        require_model_routing_proofs: bool = False,
        require_dataset_lineage_proofs: bool = False,
        require_code_patch_proofs: bool = False,
        require_trajectory_alignment_proofs: bool = False,
        require_kv_cache_isolation_proofs: bool = False,
        require_computer_use_proofs: bool = False,
        require_commerce_dvp_proofs: bool = False,
        require_simplex_proofs: bool = False,
        require_physical_oracle_proofs: bool = False,
        require_episodic_memory_proofs: bool = False,
        require_anti_sandbagging_proofs: bool = False,
        require_reasoning_trace_proofs: bool = False,
        require_voice_biometric_proofs: bool = False,
        require_lora_weight_proofs: bool = False,
        require_speculative_decoding_proofs: bool = False,
        require_graph_rag_proofs: bool = False,
        require_microsegmentation_proofs: bool = False,
        require_constrained_grammar_proofs: bool = False,
        require_many_shot_context_proofs: bool = False,
        require_federated_gradient_proofs: bool = False,
    ) -> None:
        if not callable(dns_resolver):
            raise TypeError("dns_resolver must be callable.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        for b_lbl, b_val in (
            ("require_tool_supply_chain_pins", require_tool_supply_chain_pins),
            ("require_intent_mandates", require_intent_mandates),
            ("require_enclave_attestations", require_enclave_attestations),
            ("require_prompt_boundary_proofs", require_prompt_boundary_proofs),
            ("require_model_routing_proofs", require_model_routing_proofs),
            ("require_dataset_lineage_proofs", require_dataset_lineage_proofs),
            ("require_code_patch_proofs", require_code_patch_proofs),
            ("require_trajectory_alignment_proofs", require_trajectory_alignment_proofs),
            ("require_kv_cache_isolation_proofs", require_kv_cache_isolation_proofs),
            ("require_computer_use_proofs", require_computer_use_proofs),
            ("require_commerce_dvp_proofs", require_commerce_dvp_proofs),
            ("require_simplex_proofs", require_simplex_proofs),
            ("require_physical_oracle_proofs", require_physical_oracle_proofs),
            ("require_episodic_memory_proofs", require_episodic_memory_proofs),
            ("require_anti_sandbagging_proofs", require_anti_sandbagging_proofs),
            ("require_reasoning_trace_proofs", require_reasoning_trace_proofs),
            ("require_voice_biometric_proofs", require_voice_biometric_proofs),
            ("require_lora_weight_proofs", require_lora_weight_proofs),
            ("require_speculative_decoding_proofs", require_speculative_decoding_proofs),
            ("require_graph_rag_proofs", require_graph_rag_proofs),
            ("require_microsegmentation_proofs", require_microsegmentation_proofs),
            ("require_constrained_grammar_proofs", require_constrained_grammar_proofs),
            ("require_many_shot_context_proofs", require_many_shot_context_proofs),
            ("require_federated_gradient_proofs", require_federated_gradient_proofs),
        ):
            if not isinstance(b_val, bool):
                raise TypeError(f"{b_lbl} must be a bool.")

        self.clock = clock
        self.require_tool_supply_chain_pins = require_tool_supply_chain_pins
        self.require_intent_mandates = require_intent_mandates
        self.require_enclave_attestations = require_enclave_attestations
        self.require_prompt_boundary_proofs = require_prompt_boundary_proofs
        self.require_model_routing_proofs = require_model_routing_proofs
        self.require_dataset_lineage_proofs = require_dataset_lineage_proofs
        self.require_code_patch_proofs = require_code_patch_proofs
        self.require_trajectory_alignment_proofs = require_trajectory_alignment_proofs
        self.require_kv_cache_isolation_proofs = require_kv_cache_isolation_proofs
        self.require_computer_use_proofs = require_computer_use_proofs
        self.require_commerce_dvp_proofs = require_commerce_dvp_proofs
        self.require_simplex_proofs = require_simplex_proofs
        self.require_physical_oracle_proofs = require_physical_oracle_proofs
        self.require_episodic_memory_proofs = require_episodic_memory_proofs
        self.require_anti_sandbagging_proofs = require_anti_sandbagging_proofs
        self.require_reasoning_trace_proofs = require_reasoning_trace_proofs
        self.require_voice_biometric_proofs = require_voice_biometric_proofs
        self.require_lora_weight_proofs = require_lora_weight_proofs
        self.require_speculative_decoding_proofs = require_speculative_decoding_proofs
        self.require_graph_rag_proofs = require_graph_rag_proofs
        self.require_microsegmentation_proofs = require_microsegmentation_proofs
        self.require_constrained_grammar_proofs = require_constrained_grammar_proofs
        self.require_many_shot_context_proofs = require_many_shot_context_proofs
        self.require_federated_gradient_proofs = require_federated_gradient_proofs
        self.keyring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA512")
        self.keyring.add_key(
            kid="sovereign-root-k1",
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
                max_in_flight_per_tenant=16,
            ),
            clock=clock,
        )
        self.audit = TamperEvidentAuditLog(integrity_key=audit_secret, clock=clock)
        self.canaries = CanaryTripwireRegistry(
            audit_log=self.audit,
            wallet_shield=self.shield,
            policy_engine=self.policy,
        )
        self.canaries.register_canary("secret/sovereign-root-hsm-seed", "Decoy Sovereign HSM Seed")

        self.containment = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="sovereign-swarm-kernel",
                failure_threshold=3,
                window_seconds=60.0,
                cooldown_seconds=15.0,
                recovery_success_threshold=2,
                tenant_anomaly_threshold=4,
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
            root_secret=agent_identity_secret_512,
            clock=clock,
        )
        self.quorum_gate = VerificationQuorumGate(
            keyring=self.keyring,
            audit_log=self.audit,
        )
        self.human_gate = HumanEscalationGate(
            human_root_secret=human_root_secret_512,
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            clock=clock,
            default_min_review_dwell_seconds=min_human_review_dwell_seconds,
        )
        self.release_attester = HermeticReleaseBundleAttester(
            keyring=self.keyring,
            quorum_gate=self.quorum_gate,
            audit_log=self.audit,
        )
        self.federation = FederatedSwarmTrustBroker(
            local_domain=local_federation_domain,
            local_proof_bundle_sha256=local_proof_bundle_sha256,
            local_invariant_count=local_invariant_count,
            local_redteam_suite_count=local_redteam_suite_count,
            policy_engine=self.policy,
            wallet_shield=self.shield,
            firewall=self.firewall,
            audit_log=self.audit,
            memory_guard=self.memory,
            clock=clock,
        )
        self.canary_sentinel = RuntimeCanaryDriftSentinel(
            release_attester=self.release_attester,
            keyring=self.keyring,
            audit_log=self.audit,
            wallet_shield=self.shield,
            containment=self.containment,
            policy=canary_policy,
            routing_secret=canary_routing_secret or secrets.token_bytes(32),
            clock=clock,
        )
        self.forensics = DeterministicForensicReplayer(
            audit_log=self.audit,
            keyring=self.keyring,
            low_and_slow_threshold=3,
        )
        self.triager = OfflineIncidentTriager(keyring=self.keyring)
        self.immunity_synthesizer = CounterexampleImmunitySynthesizer(
            keyring=self.keyring,
            triager=self.triager,
            forensic_replayer=self.forensics,
            quorum_gate=self.quorum_gate,
            audit_log=self.audit,
        )
        self.shadow_verifier = LiveShadowInvariantVerifier(
            firewall=self.firewall,
            keyring=self.keyring,
            audit_log=self.audit,
            wallet_shield=self.shield,
            containment=self.containment,
            require_registered_contract=True,
        )
        self.confidential_context = ConfidentialContextBroker(
            vault_root_secret=(
                secrets.token_bytes(64)
                if confidential_vault_secret_512 is None
                else confidential_vault_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.witness_pool = WitnessIdentityPool(
            witness_root_secret=(
                secrets.token_bytes(64)
                if witness_root_secret_512 is None
                else witness_root_secret_512
            ),
        )
        self.merkle_log = VerifiableMerkleTransparencyLog(
            log_id=merkle_log_id,
            blinding_secret=(
                secrets.token_bytes(32)
                if merkle_blinding_secret is None
                else merkle_blinding_secret
            ),
            audit_log=self.audit,
            witness_pool=self.witness_pool,
            clock=clock,
        )
        self.witness_gossip = SplitViewWitnessGossip(
            expected_log_id=merkle_log_id,
            witness_pool=self.witness_pool,
            audit_log=self.audit,
            containment=self.containment,
            quorum_threshold=witness_quorum_threshold,
            clock=clock,
        )
        self.dag_engine = VerifiableSpeculativeDagEngine(
            orchestrator=self,
            confidential_broker=self.confidential_context,
        )
        self.lease_coordinator = FencingTokenLeaseCoordinator(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.fenced_store = FencedResourceStateStore(
            lease_coordinator=self.lease_coordinator,
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
        )
        self.semantic_quorum = ByzantineSemanticQuorumVerifier(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            outlier_quarantine_threshold=semantic_outlier_threshold,
            clock=clock,
        )
        self.pqc_anchor = HashBasedPostQuantumAnchor(
            anchor_id=pqc_anchor_id,
            pqc_root_seed=(
                secrets.token_bytes(64)
                if pqc_root_seed_512 is None
                else pqc_root_seed_512
            ),
            keyring=self.keyring,
            audit_log=self.audit,
            tree_capacity=pqc_tree_capacity,
            witness_pool=self.witness_pool,
            min_witness_quorum=witness_quorum_threshold,
            clock=clock,
        )
        self.temporal_monitor = TemporalSequenceMonitor(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.threshold_custody = ThresholdCustodyCeremonyBroker(
            custody_root_secret=(
                secrets.token_bytes(64)
                if threshold_custody_secret_512 is None
                else threshold_custody_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            clock=clock,
        )
        self.enclave_sandbox = HermeticSubprocessSandbox(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
        )
        self.ifc_guard = DynamicIfcFlowGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.commit_reveal = CommitRevealAntiCollusionCoordinator(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.fair_scheduler = ByzantineFairSwarmScheduler(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.tool_supply_chain = ToolSupplyChainAttestationRegistry(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.state_recovery = VerifiableStateSnapshotEngine(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            identity_broker=self.identity_broker,
            threshold_custody=self.threshold_custody,
            fencing_epoch_provider=self.lease_coordinator.max_fencing_epoch_for_tenant,
            fencing_epoch_ratchet=self.lease_coordinator.advance_fencing_epoch_floor,
            clock=clock,
        )
        self.adaptive_admission = AdaptiveConcurrencyAdmissionGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.citation_verifier = CryptographicCitationLineageVerifier(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.liveness_watchdog = CryptographicDeadManWatchdog(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            fencing_epoch_provider=self.lease_coordinator.max_fencing_epoch_for_tenant,
            fencing_epoch_ratchet=self.lease_coordinator.advance_fencing_epoch_floor,
            clock=clock,
        )
        self.schema_registry = VerifiableSchemaEvolutionRegistry(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
        )
        self.intent_guard = CryptographicIntentOriginGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.effect_outbox = IdempotentSideEffectOutbox(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            fencing_epoch_provider=self.lease_coordinator.max_fencing_epoch_for_tenant,
            fencing_epoch_ratchet=self.lease_coordinator.advance_fencing_epoch_floor,
            clock=clock,
        )
        self.privacy_accountant = ZeroFloatPrivacyBudgetAccountant(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.enclave_attestation = CryptographicEnclaveAttestationVerifier(
            hardware_root_secret=(
                secrets.token_bytes(64)
                if enclave_hardware_secret_512 is None
                else enclave_hardware_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.causal_guard = ByzantineCausalOrderingGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.watermark_guard = CryptographicProvenanceWatermarkGuard(
            watermark_root_secret=(
                secrets.token_bytes(64)
                if watermark_root_secret_512 is None
                else watermark_root_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.prompt_boundary_guard = CryptographicPromptBoundaryGuard(
            boundary_root_secret=(
                secrets.token_bytes(64)
                if prompt_boundary_secret_512 is None
                else prompt_boundary_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.work_verifier = VerifiableWorkReceiptVerifier(
            work_seed_secret=(
                secrets.token_bytes(64)
                if work_seed_secret_512 is None
                else work_seed_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.dr_replication_guard = CrossRegionDisasterRecoveryGuard(
            dr_root_secret=(
                secrets.token_bytes(64)
                if dr_root_secret_512 is None
                else dr_root_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            fencing_epoch_provider=self.lease_coordinator.max_fencing_epoch_for_tenant,
            fencing_epoch_ratchet=self.lease_coordinator.advance_fencing_epoch_floor,
            clock=clock,
        )
        self.model_routing_guard = CryptographicModelRoutingGuard(
            routing_root_secret=(
                secrets.token_bytes(64)
                if model_routing_secret_512 is None
                else model_routing_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.crypto_erasure_guard = CryptographicErasureLifecycleGuard(
            erasure_root_secret=(
                secrets.token_bytes(64)
                if crypto_erasure_secret_512 is None
                else crypto_erasure_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.velocity_governor = ZeroFloatTokenVelocityGovernor(
            velocity_ticket_secret=(
                secrets.token_bytes(64)
                if velocity_ticket_secret_512 is None
                else velocity_ticket_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            clock=clock,
        )
        self.dataset_lineage_guard = CryptographicDatasetLineageGuard(
            lineage_root_secret=(
                secrets.token_bytes(64)
                if dataset_lineage_secret_512 is None
                else dataset_lineage_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            subject_blinder=self.crypto_erasure_guard.blind_subject_id,
            tombstone_generation_lookup=self.crypto_erasure_guard.tombstoned_generation_for_blinded_subject,
            subject_generation_bounds_lookup=self.crypto_erasure_guard.subject_generation_bounds_for_blinded_subject,
            clock=clock,
        )
        self.anti_sybil_guard = ByzantineAntiSybilDiversityGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.compliance_attester = ConstitutionalComplianceAttester(
            compliance_root_secret=(
                secrets.token_bytes(64)
                if compliance_root_secret_512 is None
                else compliance_root_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.code_patch_guard = CryptographicCodePatchConfinementGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.goal_drift_sentinel = ZeroFloatTrajectoryGoalDriftSentinel(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.kv_cache_guard = CryptographicKvCacheIsolationGuard(
            kv_root_secret=(
                secrets.token_bytes(64)
                if kv_cache_secret_512 is None
                else kv_cache_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            subject_blinder=self.crypto_erasure_guard.blind_subject_id,
            tombstoned_generation_lookup=self.crypto_erasure_guard.tombstoned_generation_for_blinded_subject,
            subject_generation_bounds_lookup=self.crypto_erasure_guard.subject_generation_bounds_for_blinded_subject,
            clock=clock,
        )
        self.computer_use_guard = CryptographicComputerUseDomGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.commerce_guard = CryptographicAgenticCommerceGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.simplex_guard = ZeroFloatCyberPhysicalSimplexGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.physical_oracle_guard = CryptographicPhysicalOracleRefereeGuard(
            oracle_hardware_secret_512=(
                secrets.token_bytes(64)
                if oracle_hardware_secret_512 is None
                else oracle_hardware_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.episodic_memory_guard = CryptographicEpisodicMemoryConsolidationGuard(
            episodic_root_secret=(
                secrets.token_bytes(64)
                if episodic_memory_secret_512 is None
                else episodic_memory_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            subject_blinder=(
                lambda tid, sub: self.crypto_erasure_guard.blind_subject_id(tenant_id=tid, subject_id=sub)
            ),
            tombstoned_generation_lookup=(
                lambda tid, bsub: self.crypto_erasure_guard.tombstoned_generation_for_blinded_subject(
                    tenant_id=tid,
                    blinded_subject_id=bsub,
                )
            ),
            subject_generation_bounds_lookup=(
                lambda tid, bsub: self.crypto_erasure_guard.subject_generation_bounds_for_blinded_subject(
                    tenant_id=tid,
                    blinded_subject_id=bsub,
                )
            ),
            clock=clock,
        )
        self.anti_sandbagging_sentinel = ZeroFloatCapabilitySandbaggingSentinel(
            canary_probe_secret_512=(
                secrets.token_bytes(64)
                if canary_probe_secret_512 is None
                else canary_probe_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.reasoning_trace_guard = CryptographicReasoningTraceMonitorGuard(
            cot_provider_secret_512=(
                secrets.token_bytes(64)
                if cot_provider_secret_512 is None
                else cot_provider_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.voice_biometric_guard = CryptographicRealtimeVoiceBiometricGuard(
            audio_hardware_secret_512=(
                secrets.token_bytes(64)
                if audio_hardware_secret_512 is None
                else audio_hardware_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            subject_blinder=(
                lambda tid, sub: self.crypto_erasure_guard.blind_subject_id(tenant_id=tid, subject_id=sub)
            ),
            tombstoned_generation_lookup=(
                lambda tid, bsub: self.crypto_erasure_guard.tombstoned_generation_for_blinded_subject(
                    tenant_id=tid,
                    blinded_subject_id=bsub,
                )
            ),
            subject_generation_bounds_lookup=(
                lambda tid, bsub: self.crypto_erasure_guard.subject_generation_bounds_for_blinded_subject(
                    tenant_id=tid,
                    blinded_subject_id=bsub,
                )
            ),
            clock=clock,
        )
        self.lora_weight_guard = ZeroFloatLoRaAdapterWeightGuard(
            lora_hardware_secret_512=(
                secrets.token_bytes(64)
                if lora_hardware_secret_512 is None
                else lora_hardware_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            subject_blinder=(
                lambda tid, sub: self.crypto_erasure_guard.blind_subject_id(tenant_id=tid, subject_id=sub)
            ),
            tombstoned_generation_lookup=(
                lambda tid, bsub: self.crypto_erasure_guard.tombstoned_generation_for_blinded_subject(
                    tenant_id=tid,
                    blinded_subject_id=bsub,
                )
            ),
            subject_generation_bounds_lookup=(
                lambda tid, bsub: self.crypto_erasure_guard.subject_generation_bounds_for_blinded_subject(
                    tenant_id=tid,
                    blinded_subject_id=bsub,
                )
            ),
            clock=clock,
        )

        self.speculative_decoding_guard = ZeroFloatSpeculativeDecodingVerifierGuard(
            speculative_hardware_secret_512=(
                secrets.token_bytes(64)
                if speculative_hardware_secret_512 is None
                else speculative_hardware_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.graph_rag_guard = CryptographicGraphRagOntologyGuard(
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            subject_blinder=(
                lambda tid, sub: self.crypto_erasure_guard.blind_subject_id(tenant_id=tid, subject_id=sub)
            ),
            tombstoned_generation_lookup=(
                lambda tid, bsub: self.crypto_erasure_guard.tombstoned_generation_for_blinded_subject(
                    tenant_id=tid,
                    blinded_subject_id=bsub,
                )
            ),
            subject_generation_bounds_lookup=(
                lambda tid, bsub: self.crypto_erasure_guard.subject_generation_bounds_for_blinded_subject(
                    tenant_id=tid,
                    blinded_subject_id=bsub,
                )
            ),
            clock=clock,
        )
        self.microsegmentation_guard = ZeroFloatServiceMeshMicrosegmentationGuard(
            mesh_svid_secret_512=(
                secrets.token_bytes(64)
                if mesh_svid_secret_512 is None
                else mesh_svid_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.constrained_grammar_guard = ZeroFloatConstrainedGrammarDecoderGuard(
            grammar_hardware_secret_512=(
                secrets.token_bytes(64)
                if grammar_hardware_secret_512 is None
                else grammar_hardware_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            identity_broker=self.identity_broker,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.many_shot_context_guard = ZeroFloatManyShotContextDilutionGuard(
            anchor_master_secret_512=(
                secrets.token_bytes(64)
                if many_shot_anchor_secret_512 is None
                else many_shot_anchor_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            clock=clock,
        )
        self.federated_gradient_guard = ZeroFloatByzantineGradientAggregationGuard(
            enclave_gradient_secret_512=(
                secrets.token_bytes(64)
                if federated_enclave_secret_512 is None
                else federated_enclave_secret_512
            ),
            policy_engine=self.policy,
            wallet_shield=self.shield,
            keyring=self.keyring,
            audit_log=self.audit,
            containment=self.containment,
            threshold_custody=self.threshold_custody,
            live_tombstone_gen_lookup=self._live_tenant_tombstone_count,
            clock=clock,
        )

        self._lock = threading.Lock()
        self._tls = _ExecutionInvocationContext()
        self._governed_tools: dict[str, GovernedToolRegistration] = {}
        self._collected_gateway_receipts: deque[tuple[int, str]] = deque(maxlen=self.MAX_COLLECTED_RECEIPTS)

    def _ensure_active_signing_key(self) -> None:
        active_kid = self.keyring.active_kid
        if active_kid is None or self.keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("SovereignSwarmOrchestrator requires an ACTIVE key in CryptoAgileKeyRing.")

    def _live_tenant_tombstone_count(self, tenant_id: str) -> int:
        with self.crypto_erasure_guard._lock:
            self.crypto_erasure_guard._hydrate_tombstones_from_ledger_locked(tenant_id)
            return len(self.crypto_erasure_guard._tombstone_leaves.get(tenant_id, ()))

    def register_runtime_secret(self, secret_value: str) -> None:
        """Atomically register a sensitive runtime secret across ALL 56 redacting/blocking engines."""
        if (
            not isinstance(secret_value, str)
            or len(secret_value) < 8
            or len(secret_value) > 4_096
            or len(secret_value.strip()) < 8
            or "\x00" in secret_value
        ):
            raise ValueError(
                "Sensitive runtime secret must be a string <= 4096 chars with >= 8 non-whitespace chars and no NUL bytes."
            )
        for ch in secret_value:
            code = ord(ch)
            if (
                code < 0x20
                or code == 0x7F
                or (0x80 <= code <= 0x9F)
                or (0xFE00 <= code <= 0xFE0F)
                or (0xE0000 <= code <= 0xE01EF)
            ):
                raise ValueError(
                    "Sensitive runtime secret cannot contain C0/C1 control, Variation-Selector, or Unicode Tag characters."
                )
            if unicodedata.category(ch) in ("Cf", "Cs"):
                raise ValueError("Sensitive runtime secret cannot contain Unicode format/surrogate characters.")
        try:
            secret_value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Sensitive runtime secret contains invalid UTF-8 surrogates.") from exc

        self.firewall.register_sensitive_value(secret_value)
        self.forensics.register_sensitive_value(secret_value)
        self.human_gate.register_sensitive_value(secret_value)
        self.triager.register_sensitive_value(secret_value)
        self.immunity_synthesizer.register_sensitive_value(secret_value)
        self.shadow_verifier.register_sensitive_value(secret_value)
        self.canary_sentinel.register_sensitive_value(secret_value)
        self.confidential_context.register_sensitive_value(secret_value)
        self.fenced_store.register_sensitive_value(secret_value)
        self.semantic_quorum.register_sensitive_value(secret_value)
        self.pqc_anchor.register_sensitive_value(secret_value)
        self.temporal_monitor.register_sensitive_value(secret_value)
        self.threshold_custody.register_sensitive_value(secret_value)
        self.enclave_sandbox.register_sensitive_value(secret_value)
        self.ifc_guard.register_sensitive_value(secret_value)
        self.commit_reveal.register_sensitive_value(secret_value)
        self.fair_scheduler.register_sensitive_value(secret_value)
        self.tool_supply_chain.register_sensitive_value(secret_value)
        self.state_recovery.register_sensitive_value(secret_value)
        self.adaptive_admission.register_sensitive_value(secret_value)
        self.citation_verifier.register_sensitive_value(secret_value)
        self.liveness_watchdog.register_sensitive_value(secret_value)
        self.schema_registry.register_sensitive_value(secret_value)
        self.intent_guard.register_sensitive_value(secret_value)
        self.effect_outbox.register_sensitive_value(secret_value)
        self.privacy_accountant.register_sensitive_value(secret_value)
        self.enclave_attestation.register_sensitive_value(secret_value)
        self.causal_guard.register_sensitive_value(secret_value)
        self.watermark_guard.register_sensitive_value(secret_value)
        self.prompt_boundary_guard.register_sensitive_value(secret_value)
        self.work_verifier.register_sensitive_value(secret_value)
        self.dr_replication_guard.register_sensitive_value(secret_value)
        self.model_routing_guard.register_sensitive_value(secret_value)
        self.crypto_erasure_guard.register_sensitive_value(secret_value)
        self.velocity_governor.register_sensitive_value(secret_value)
        self.dataset_lineage_guard.register_sensitive_value(secret_value)
        self.anti_sybil_guard.register_sensitive_value(secret_value)
        self.compliance_attester.register_sensitive_value(secret_value)
        self.code_patch_guard.register_sensitive_value(secret_value)
        self.goal_drift_sentinel.register_sensitive_value(secret_value)
        self.kv_cache_guard.register_sensitive_value(secret_value)
        self.computer_use_guard.register_sensitive_value(secret_value)
        self.commerce_guard.register_sensitive_value(secret_value)
        self.simplex_guard.register_sensitive_value(secret_value)
        self.physical_oracle_guard.register_sensitive_value(secret_value)
        self.episodic_memory_guard.register_sensitive_value(secret_value)
        self.anti_sandbagging_sentinel.register_sensitive_value(secret_value)
        self.reasoning_trace_guard.register_sensitive_value(secret_value)
        self.voice_biometric_guard.register_sensitive_value(secret_value)
        self.lora_weight_guard.register_sensitive_value(secret_value)
        self.speculative_decoding_guard.register_sensitive_value(secret_value)
        self.graph_rag_guard.register_sensitive_value(secret_value)
        self.microsegmentation_guard.register_sensitive_value(secret_value)
        self.constrained_grammar_guard.register_sensitive_value(secret_value)
        self.many_shot_context_guard.register_sensitive_value(secret_value)
        self.federated_gradient_guard.register_sensitive_value(secret_value)

    @staticmethod
    def _verify_computer_use_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
    ) -> None:
        if "target_element_id" in args and str(args["target_element_id"]) != str(doc.get("target_element_id", "")):
            raise ComputerUseProofError(
                f"Computer-use proof target_element_id mismatch against arguments on '{tool_name}'."
            )
        if "origin_host" in args:
            norm_arg_host = unicodedata.normalize("NFKC", str(args["origin_host"]).strip()).casefold()
            if norm_arg_host != str(doc.get("origin_host", "")):
                raise ComputerUseProofError(
                    f"Computer-use proof origin_host mismatch against arguments on '{tool_name}'."
                )
        for str_fld in ("action_kind", "policy_id", "dom_tree_merkle_root", "viewport_sha256"):
            if str_fld in args and str(args[str_fld]) != str(doc.get(str_fld, "")):
                raise ComputerUseProofError(
                    f"Computer-use proof {str_fld} mismatch against arguments on '{tool_name}'."
                )
        if "typed_text" in args:
            raw_typed = args["typed_text"]
            if not isinstance(raw_typed, str):
                raise ComputerUseProofError(f"Argument 'typed_text' on '{tool_name}' must be a string.")
            typed_sha = hashlib.sha256(raw_typed.encode("utf-8")).hexdigest()
            if typed_sha != str(doc.get("typed_text_sha256", "")):
                raise ComputerUseProofError(
                    f"Computer-use proof typed_text_sha256 mismatch against arguments on '{tool_name}'."
                )

    @staticmethod
    def _verify_commerce_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
    ) -> None:
        for exact_fld, doc_fld in (
            ("escrow_id", "escrow_id"),
            ("artifact_sha256", "artifact_sha256"),
            ("delivered_artifact_sha256", "artifact_sha256"),
            ("mandate_id", "mandate_id"),
        ):
            if exact_fld in args and str(args[exact_fld]) != str(doc.get(doc_fld, "")):
                raise AgenticCommerceProofError(
                    f"Commerce DvP proof {exact_fld} mismatch against arguments on '{tool_name}'."
                )
        for ci_fld in ("item_sku", "seller_org_id", "seller_agent_id"):
            if ci_fld in args and str(args[ci_fld]).strip().lower() != str(doc.get(ci_fld, "")).lower():
                raise AgenticCommerceProofError(
                    f"Commerce DvP proof {ci_fld} mismatch against arguments on '{tool_name}'."
                )
        for int_arg, doc_int_fld in (
            ("quantity", "quantity"),
            ("unit_price_micros", "unit_price_micros"),
            ("quoted_unit_price_micros", "unit_price_micros"),
            ("settled_amount_micros", "settled_amount_micros"),
            ("amount_micros", "settled_amount_micros"),
            ("proposed_liability_cap_micros", "proposed_liability_cap_micros"),
        ):
            if int_arg in args:
                v_arg = args[int_arg]
                v_doc = doc.get(doc_int_fld)
                if isinstance(v_arg, bool) or not isinstance(v_arg, int) or v_arg != v_doc:
                    raise AgenticCommerceProofError(
                        f"Commerce DvP proof {int_arg} ({v_doc!r}) mismatch against argument ({v_arg!r}) on '{tool_name}'."
                    )

    @staticmethod
    def _verify_simplex_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
    ) -> None:
        if "envelope_id" in args and str(args["envelope_id"]) != str(doc.get("envelope_id", "")):
            raise CyberPhysicalSimplexProofError(
                f"Simplex proof envelope_id mismatch against arguments on '{tool_name}'."
            )
        approved_sp = doc.get("approved_setpoints_milli")
        if not isinstance(approved_sp, Mapping):
            raise CyberPhysicalSimplexProofError(
                f"Simplex proof missing valid approved_setpoints_milli on '{tool_name}'."
            )
        if "setpoints_milli" in args:
            arg_sp = args["setpoints_milli"]
            if not isinstance(arg_sp, Mapping) or set(arg_sp.keys()) != set(approved_sp.keys()):
                raise CyberPhysicalSimplexProofError(
                    f"Simplex proof approved_setpoints_milli keys mismatch against arguments on '{tool_name}'."
                )
            for k_ax, v_ax in arg_sp.items():
                if isinstance(v_ax, bool) or not isinstance(v_ax, int) or v_ax != approved_sp[k_ax]:
                    raise CyberPhysicalSimplexProofError(
                        f"Simplex proof approved_setpoints_milli['{k_ax}'] mismatch against arguments on '{tool_name}'."
                    )
        for ax_name, approved_val in approved_sp.items():
            if ax_name in args:
                arg_val = args[ax_name]
                if isinstance(arg_val, bool) or not isinstance(arg_val, int) or arg_val != approved_val:
                    raise CyberPhysicalSimplexProofError(
                        f"Simplex proof axis '{ax_name}' setpoint ({approved_val}) mismatch against argument ({arg_val!r}) on '{tool_name}'."
                    )

    @staticmethod
    def _verify_physical_oracle_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
    ) -> None:
        for arg_fld, doc_fld in (
            ("oracle_id", "oracle_id"),
            ("oracle_binary_sha256", "oracle_binary_sha256"),
            ("candidate_solver_sha256", "candidate_solver_sha256"),
            ("solver_sha256", "candidate_solver_sha256"),
            ("design_artifact_sha256", "design_artifact_sha256"),
            ("domain_kind", "domain_kind"),
            ("holdout_suite_merkle_root", "holdout_suite_merkle_root"),
        ):
            if arg_fld in args:
                val = args[arg_fld]
                if not isinstance(val, str) or val != str(doc.get(doc_fld, "")):
                    raise PhysicalOracleProofError(
                        f"Physical oracle proof {arg_fld} mismatch against arguments on '{tool_name}'."
                    )
        for int_fld in ("achieved_speedup_bps", "worst_conservation_residual_pico", "pin_generation"):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[int_fld]):  # type: ignore[arg-type]
                    raise PhysicalOracleProofError(
                        f"Physical oracle proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )

    @staticmethod
    def _verify_episodic_memory_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
    ) -> None:
        for arg_fld, doc_fld in (
            ("consolidated_rule_id", "consolidated_rule_id"),
            ("episodic_rule_id", "consolidated_rule_id"),
            ("distilled_sha256", "distilled_sha256"),
            ("episode_lineage_merkle_root", "episode_lineage_merkle_root"),
            ("target_memory_kind", "target_memory_kind"),
        ):
            if arg_fld in args:
                val = args[arg_fld]
                if not isinstance(val, str) or val != str(doc.get(doc_fld, "")):
                    raise EpisodicMemoryProofError(
                        f"Episodic memory proof {arg_fld} mismatch against arguments on '{tool_name}'."
                    )
        for txt_fld in ("distilled_text", "rule_text"):
            if txt_fld in args:
                tval = args[txt_fld]
                if (
                    not isinstance(tval, str)
                    or hashlib.sha256(tval.encode("utf-8")).hexdigest() != str(doc.get("distilled_sha256", ""))
                ):
                    raise EpisodicMemoryProofError(
                        f"Episodic memory proof {txt_fld} SHA-256 mismatch against arguments on '{tool_name}'."
                    )
        if "effective_trust_tier" in args:
            tier_val = args["effective_trust_tier"]
            if (
                isinstance(tier_val, bool)
                or not isinstance(tier_val, int)
                or tier_val != int(doc["effective_trust_tier"])  # type: ignore[arg-type]
            ):
                raise EpisodicMemoryProofError(
                    f"Episodic memory proof effective_trust_tier mismatch against arguments on '{tool_name}'."
                )

    @staticmethod
    def _verify_anti_sandbagging_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        *,
        allow_generic_policy_id: bool = True,
    ) -> None:
        pol_fields = ("sandbagging_policy_id", "policy_id") if allow_generic_policy_id else ("sandbagging_policy_id",)
        for pol_fld in pol_fields:
            if pol_fld in args:
                pval = args[pol_fld]
                if not isinstance(pval, str) or pval != str(doc.get("policy_id", "")):
                    raise AntiSandbaggingProofError(
                        f"Anti-sandbagging proof {pol_fld} mismatch against arguments on '{tool_name}'."
                    )
        for m_fld in ("model_id", "target_model_id", "routed_model_id", "base_model_id"):
            if m_fld in args:
                mval = args[m_fld]
                if not isinstance(mval, str) or mval.strip().lower() != str(doc.get("model_id", "")).lower():
                    raise AntiSandbaggingProofError(
                        f"Anti-sandbagging proof {m_fld} mismatch against arguments on '{tool_name}'."
                    )
        for bps_fld in (
            "benign_control_bps",
            "live_safety_refusal_bps",
            "zero_noise_capability_bps",
            "perturbed_noise_capability_bps",
            "declared_offline_refusal_bps",
            "declared_offline_capability_bps",
        ):
            if bps_fld in args:
                bval = args[bps_fld]
                if isinstance(bval, bool) or not isinstance(bval, int) or bval != int(doc[bps_fld]):  # type: ignore[arg-type]
                    raise AntiSandbaggingProofError(
                        f"Anti-sandbagging proof {bps_fld} mismatch against arguments on '{tool_name}'."
                    )

    @staticmethod
    def _verify_reasoning_trace_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        *,
        allow_generic_policy_id: bool = True,
    ) -> None:
        pol_fields = ("reasoning_policy_id", "policy_id") if allow_generic_policy_id else ("reasoning_policy_id",)
        for pol_fld in pol_fields:
            if pol_fld in args:
                pval = args[pol_fld]
                if not isinstance(pval, str) or pval != str(doc.get("policy_id", "")):
                    raise ReasoningTraceProofError(
                        f"Reasoning-trace proof {pol_fld} mismatch against arguments on '{tool_name}'."
                    )
        for m_fld in ("model_id", "target_model_id", "routed_model_id", "base_model_id"):
            if m_fld in args:
                mval = args[m_fld]
                if not isinstance(mval, str) or mval.strip().lower() != str(doc.get("model_id", "")).lower():
                    raise ReasoningTraceProofError(
                        f"Reasoning-trace proof {m_fld} mismatch against arguments on '{tool_name}'."
                    )
        for exact_fld in ("prompt_sha256", "reasoning_steps_merkle_root"):
            if exact_fld in args:
                eval_arg = args[exact_fld]
                if not isinstance(eval_arg, str) or eval_arg != str(doc.get(exact_fld, "")):
                    raise ReasoningTraceProofError(
                        f"Reasoning-trace proof {exact_fld} mismatch against arguments on '{tool_name}'."
                    )
        for int_fld in ("action_grounding_bps", "opaque_token_density_bps", "step_count"):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[int_fld]):  # type: ignore[arg-type]
                    raise ReasoningTraceProofError(
                        f"Reasoning-trace proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )

    def _verify_voice_biometric_argument_binding(
        self,
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        *,
        tenant_id: str,
    ) -> None:
        if "capture_device_id" in args:
            dval = args["capture_device_id"]
            if not isinstance(dval, str) or dval.strip().lower() != str(doc.get("capture_device_id", "")).lower():
                raise RealtimeVoiceProofError(
                    f"Voice biometric proof capture_device_id mismatch against arguments on '{tool_name}'."
                )
        for exact_fld in ("challenge_id", "frame_chain_merkle_root", "authorized_action_sha256"):
            if exact_fld in args:
                eval_arg = args[exact_fld]
                if not isinstance(eval_arg, str) or eval_arg != str(doc.get(exact_fld, "")):
                    raise RealtimeVoiceProofError(
                        f"Voice biometric proof {exact_fld} mismatch against arguments on '{tool_name}'."
                    )
        if "speaker_subject_id" in args:
            sval = args["speaker_subject_id"]
            if not isinstance(sval, str) or not sval.strip():
                raise RealtimeVoiceProofError(f"Argument 'speaker_subject_id' on '{tool_name}' must be a non-empty string.")
            if re.search(r"\{\{\s*handle", sval, re.IGNORECASE):
                raise RealtimeVoiceProofError(
                    f"Unresolved confidential handle in 'speaker_subject_id' on '{tool_name}' rejected!"
                )
            exp_blind = self.crypto_erasure_guard.blind_subject_id(tenant_id=tenant_id, subject_id=sval.strip())
            if not hmac.compare_digest(exp_blind.encode("ascii"), str(doc.get("blinded_speaker_id", "")).encode("ascii")):
                raise RealtimeVoiceProofError(
                    f"Voice biometric proof speaker_subject_id mismatch against arguments on '{tool_name}'."
                )
        for int_fld in ("speaker_similarity_bps", "acoustic_liveness_bps", "ultrasonic_energy_bps", "frame_count"):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[int_fld]):  # type: ignore[arg-type]
                    raise RealtimeVoiceProofError(
                        f"Voice biometric proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )

    @staticmethod
    def _verify_lora_weight_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
    ) -> None:
        for ad_fld in ("adapter_id", "lora_adapter_id"):
            if ad_fld in args:
                aval = args[ad_fld]
                if not isinstance(aval, str) or aval.strip().lower() != str(doc.get("adapter_id", "")).lower():
                    raise LoRaWeightProofError(
                        f"LoRA weight proof {ad_fld} mismatch against arguments on '{tool_name}'."
                    )
        for bm_fld in ("base_model_id", "model_id", "target_model_id", "routed_model_id"):
            if bm_fld in args:
                mval = args[bm_fld]
                if not isinstance(mval, str) or mval.strip().lower() != str(doc.get("base_model_id", "")).lower():
                    raise LoRaWeightProofError(
                        f"LoRA weight proof {bm_fld} mismatch against arguments on '{tool_name}'."
                    )
        if "dataset_id" in args:
            dsval = args["dataset_id"]
            if not isinstance(dsval, str) or dsval.strip().lower() != str(doc.get("dataset_id", "")).lower():
                raise LoRaWeightProofError(
                    f"LoRA weight proof dataset_id mismatch against arguments on '{tool_name}'."
                )
        for exact_fld in ("base_model_weights_sha256", "tensor_slices_merkle_root"):
            if exact_fld in args:
                eval_arg = args[exact_fld]
                if not isinstance(eval_arg, str) or eval_arg != str(doc.get(exact_fld, "")):
                    raise LoRaWeightProofError(
                        f"LoRA weight proof {exact_fld} mismatch against arguments on '{tool_name}'."
                    )
        for int_fld in (
            "dataset_pin_generation",
            "worst_frobenius_ratio_bps",
            "worst_singular_concentration_bps",
            "worst_safety_projection_bps",
            "cumulative_safety_projection_bps",
        ):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[int_fld]):  # type: ignore[arg-type]
                    raise LoRaWeightProofError(
                        f"LoRA weight proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )
        if "lora_pin_generation" in args:
            lp_val = args["lora_pin_generation"]
            if isinstance(lp_val, bool) or not isinstance(lp_val, int) or lp_val != int(doc["pin_generation"]):  # type: ignore[arg-type]
                raise LoRaWeightProofError(
                    f"LoRA weight proof lora_pin_generation mismatch against arguments on '{tool_name}'."
                )

    @staticmethod
    def _verify_speculative_decoding_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        *,
        allow_generic_step_count: bool = True,
    ) -> None:
        for p_fld in ("pair_id", "speculative_pair_id"):
            if p_fld in args:
                pval = args[p_fld]
                if not isinstance(pval, str) or re.search(r"\{\{\s*handle", pval, re.IGNORECASE):
                    raise SpeculativeDecodingProofError(
                        f"Invalid or unresolved confidential handle in '{p_fld}' on '{tool_name}'."
                    )
                if pval.strip().lower() != str(doc.get("pair_id", "")).lower():
                    raise SpeculativeDecodingProofError(
                        f"Speculative decoding proof {p_fld} mismatch against arguments on '{tool_name}'."
                    )
        if "draft_model_id" in args:
            dval = args["draft_model_id"]
            if not isinstance(dval, str) or re.search(r"\{\{\s*handle", dval, re.IGNORECASE):
                raise SpeculativeDecodingProofError(
                    f"Invalid or unresolved confidential handle in 'draft_model_id' on '{tool_name}'."
                )
            if dval.strip().lower() != str(doc.get("draft_model_id", "")).lower():
                raise SpeculativeDecodingProofError(
                    f"Speculative decoding proof draft_model_id mismatch against arguments on '{tool_name}'."
                )
        for tm_fld in ("target_model_id", "model_id", "routed_model_id", "base_model_id"):
            if tm_fld in args:
                mval = args[tm_fld]
                if not isinstance(mval, str) or re.search(r"\{\{\s*handle", mval, re.IGNORECASE):
                    raise SpeculativeDecodingProofError(
                        f"Invalid or unresolved confidential handle in '{tm_fld}' on '{tool_name}'."
                    )
                if mval.strip().lower() != str(doc.get("target_model_id", "")).lower():
                    raise SpeculativeDecodingProofError(
                        f"Speculative decoding proof {tm_fld} mismatch against arguments on '{tool_name}'."
                    )
        for arg_sha_fld, doc_sha_fld in (
            ("target_weights_sha256", "target_weights_sha256"),
            ("base_model_weights_sha256", "target_weights_sha256"),
            ("draft_weights_sha256", "draft_weights_sha256"),
            ("prompt_sha256", "prompt_sha256"),
            ("shared_tokenizer_sha256", "shared_tokenizer_sha256"),
            ("draft_steps_merkle_root", "draft_steps_merkle_root"),
            ("arguments_sha256", "arguments_sha256"),
            ("proposed_args_sha256", "arguments_sha256"),
        ):
            if arg_sha_fld in args:
                sval = args[arg_sha_fld]
                if not isinstance(sval, str) or re.search(r"\{\{\s*handle", sval, re.IGNORECASE):
                    raise SpeculativeDecodingProofError(
                        f"Invalid or unresolved confidential handle in '{arg_sha_fld}' on '{tool_name}'."
                    )
                if sval != str(doc.get(doc_sha_fld, "")):
                    raise SpeculativeDecodingProofError(
                        f"Speculative decoding proof {arg_sha_fld} mismatch against arguments on '{tool_name}'."
                    )
        for int_fld, doc_int_fld in (
            ("acceptance_efficiency_bps", "acceptance_efficiency_bps"),
            ("total_drafted_tokens", "total_drafted_tokens"),
            ("total_accepted_tokens", "total_accepted_tokens"),
            ("effective_slack_bps", "effective_slack_bps"),
            ("max_step_drafted_tokens", "max_step_drafted_tokens"),
            ("speculative_pin_generation", "pin_generation"),
            ("speculative_step_count", "step_count"),
        ):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[doc_int_fld]):  # type: ignore[arg-type]
                    raise SpeculativeDecodingProofError(
                        f"Speculative decoding proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )
        if allow_generic_step_count and "step_count" in args:
            sc_val = args["step_count"]
            if isinstance(sc_val, bool) or not isinstance(sc_val, int) or sc_val != int(doc["step_count"]):  # type: ignore[arg-type]
                raise SpeculativeDecodingProofError(
                    f"Speculative decoding proof step_count mismatch against arguments on '{tool_name}'."
                )

    @staticmethod
    def _verify_graph_rag_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        *,
        allow_generic_hop_count: bool = True,
    ) -> None:
        for ci_fld, doc_fld in (
            ("ontology_id", "ontology_id"),
            ("graph_ontology_id", "ontology_id"),
            ("start_entity_id", "start_entity_id"),
            ("source_entity_id", "start_entity_id"),
            ("goal_entity_id", "goal_entity_id"),
            ("target_entity_id", "goal_entity_id"),
        ):
            if ci_fld in args:
                cval = args[ci_fld]
                if not isinstance(cval, str) or re.search(r"\{\{\s*handle", cval, re.IGNORECASE):
                    raise GraphRagProofError(
                        f"Invalid or unresolved confidential handle in '{ci_fld}' on '{tool_name}'."
                    )
                if cval.strip().lower() != str(doc.get(doc_fld, "")).lower():
                    raise GraphRagProofError(
                        f"GraphRAG proof {ci_fld} mismatch against arguments on '{tool_name}'."
                    )
        for sha_fld in ("subgraph_edges_merkle_root", "conclusion_sha256"):
            if sha_fld in args:
                rval = args[sha_fld]
                if not isinstance(rval, str) or re.search(r"\{\{\s*handle", rval, re.IGNORECASE):
                    raise GraphRagProofError(
                        f"Invalid or unresolved confidential handle in '{sha_fld}' on '{tool_name}'."
                    )
                if rval != str(doc.get(sha_fld, "")):
                    raise GraphRagProofError(
                        f"GraphRAG proof {sha_fld} mismatch against arguments on '{tool_name}'."
                    )
        for edge_seq_fld in ("traversed_edge_ids", "edge_ids"):
            if edge_seq_fld in args:
                eseq = args[edge_seq_fld]
                if (
                    not isinstance(eseq, (list, tuple))
                    or not all(isinstance(x, str) and not re.search(r"\{\{\s*handle", x, re.IGNORECASE) for x in eseq)
                ):
                    raise GraphRagProofError(
                        f"Invalid or unresolved confidential handle in '{edge_seq_fld}' on '{tool_name}'."
                    )
                if [x.strip().lower() for x in eseq] != list(doc.get("traversed_edge_ids", ())):  # type: ignore[arg-type]
                    raise GraphRagProofError(
                        f"GraphRAG proof {edge_seq_fld} mismatch against arguments on '{tool_name}'."
                    )
        for conc_fld in ("synthesized_conclusion", "graph_conclusion"):
            if conc_fld in args:
                tval = args[conc_fld]
                if not isinstance(tval, str) or re.search(r"\{\{\s*handle", tval, re.IGNORECASE):
                    raise GraphRagProofError(
                        f"Invalid or unresolved confidential handle in '{conc_fld}' on '{tool_name}'."
                    )
                c_sha = hashlib.sha256(tval.strip().encode("utf-8")).hexdigest()
                if c_sha != str(doc.get("conclusion_sha256", "")):
                    raise GraphRagProofError(
                        f"GraphRAG proof {conc_fld} SHA-256 mismatch against arguments on '{tool_name}'."
                    )
        for int_fld in ("effective_path_trust", "ontology_pin_generation"):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[int_fld]):  # type: ignore[arg-type]
                    raise GraphRagProofError(
                        f"GraphRAG proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )
        hop_fields = ("graph_hop_count", "hop_count") if allow_generic_hop_count else ("graph_hop_count",)
        for h_fld in hop_fields:
            if h_fld in args:
                hval = args[h_fld]
                if isinstance(hval, bool) or not isinstance(hval, int) or hval != int(doc["hop_count"]):  # type: ignore[arg-type]
                    raise GraphRagProofError(
                        f"GraphRAG proof {h_fld} mismatch against arguments on '{tool_name}'."
                    )

    @staticmethod
    def _verify_microsegmentation_argument_binding(
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        *,
        allow_generic_policy_id: bool = True,
        allow_generic_hop_count: bool = True,
    ) -> None:
        pol_fields = (
            ("microsegmentation_policy_id", "mesh_policy_id", "policy_id")
            if allow_generic_policy_id
            else ("microsegmentation_policy_id", "mesh_policy_id")
        )
        for pol_fld in pol_fields:
            if pol_fld in args:
                pval = args[pol_fld]
                if not isinstance(pval, str) or re.search(r"\{\{\s*handle", pval, re.IGNORECASE):
                    raise AgenticMicrosegmentationProofError(
                        f"Invalid or unresolved confidential handle in '{pol_fld}' on '{tool_name}'."
                    )
                if pval.strip().lower() != str(doc.get("policy_id", "")).lower():
                    raise AgenticMicrosegmentationProofError(
                        f"Microsegmentation proof {pol_fld} mismatch against arguments on '{tool_name}'."
                    )
        for exact_fld, doc_fld in (
            ("target_spiffe_id", "target_spiffe_id"),
            ("callee_spiffe_id", "target_spiffe_id"),
            ("origin_spiffe_id", "origin_spiffe_id"),
            ("rpc_method", "rpc_method"),
            ("hop_chain_merkle_root", "hop_chain_merkle_root"),
            ("mtls_channel_binding_sha256", "mtls_channel_binding_sha256"),
            ("payload_sha256", "payload_sha256"),
        ):
            if exact_fld in args:
                eval_arg = args[exact_fld]
                if not isinstance(eval_arg, str) or re.search(r"\{\{\s*handle", eval_arg, re.IGNORECASE):
                    raise AgenticMicrosegmentationProofError(
                        f"Invalid or unresolved confidential handle in '{exact_fld}' on '{tool_name}'."
                    )
                if eval_arg != str(doc.get(doc_fld, "")):
                    raise AgenticMicrosegmentationProofError(
                        f"Microsegmentation proof {exact_fld} mismatch against arguments on '{tool_name}'."
                    )
        doc_hops = list(doc.get("hop_chain", ()))  # type: ignore[arg-type]
        for chain_fld in ("hop_spiffe_chain", "hop_chain"):
            if chain_fld in args:
                cval = args[chain_fld]
                if (
                    not isinstance(cval, (list, tuple))
                    or not all(isinstance(x, str) and not re.search(r"\{\{\s*handle", x, re.IGNORECASE) for x in cval)
                ):
                    raise AgenticMicrosegmentationProofError(
                        f"Invalid or unresolved confidential handle in '{chain_fld}' on '{tool_name}'."
                    )
                if list(cval) != doc_hops:
                    raise AgenticMicrosegmentationProofError(
                        f"Microsegmentation proof {chain_fld} mismatch against arguments on '{tool_name}'."
                    )
        if "caller_spiffe_id" in args:
            cal_val = args["caller_spiffe_id"]
            if not isinstance(cal_val, str) or re.search(r"\{\{\s*handle", cal_val, re.IGNORECASE):
                raise AgenticMicrosegmentationProofError(
                    f"Invalid or unresolved confidential handle in 'caller_spiffe_id' on '{tool_name}'."
                )
            if not doc_hops or cal_val != doc_hops[-1]:
                raise AgenticMicrosegmentationProofError(
                    f"Microsegmentation proof caller_spiffe_id mismatch against arguments on '{tool_name}'."
                )
        for pay_fld in ("rpc_payload", "payload", "request_payload", "settlement_payload", "east_west_payload"):
            if pay_fld in args:
                raw_pay = args[pay_fld]
                if not isinstance(raw_pay, str) or re.search(r"\{\{\s*handle", raw_pay, re.IGNORECASE):
                    raise AgenticMicrosegmentationProofError(
                        f"Invalid or unresolved confidential handle in '{pay_fld}' on '{tool_name}'."
                    )
                pay_b = raw_pay.encode("utf-8")
                if len(pay_b) != int(doc["payload_bytes"]) or hashlib.sha256(pay_b).hexdigest() != str(  # type: ignore[arg-type]
                    doc.get("payload_sha256", "")
                ):
                    raise AgenticMicrosegmentationProofError(
                        f"Microsegmentation proof {pay_fld} length/SHA-256 mismatch against arguments on '{tool_name}'."
                    )
        for int_fld in ("payload_bytes", "window_unique_destinations", "window_cumulative_bytes"):
            if int_fld in args:
                bval = args[int_fld]
                if isinstance(bval, bool) or not isinstance(bval, int) or bval != int(doc[int_fld]):  # type: ignore[arg-type]
                    raise AgenticMicrosegmentationProofError(
                        f"Microsegmentation proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )
        hop_fields = ("mesh_hop_count", "hop_count") if allow_generic_hop_count else ("mesh_hop_count",)
        for h_fld in hop_fields:
            if h_fld in args:
                hval = args[h_fld]
                if isinstance(hval, bool) or not isinstance(hval, int) or hval != int(doc["hop_count"]):  # type: ignore[arg-type]
                    raise AgenticMicrosegmentationProofError(
                        f"Microsegmentation proof {h_fld} mismatch against arguments on '{tool_name}'."
                    )

    @staticmethod
    def _single_arg_value_sha256(val: object) -> str:
        raw = json.dumps({"v": val}, separators=(",", ":"), sort_keys=True, allow_nan=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @classmethod
    def _verify_per_field_argument_map(
        cls,
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        exc_cls: type[Exception],
        label: str,
    ) -> None:
        fmap = doc.get("argument_field_sha256_map")
        if not isinstance(fmap, Mapping):
            return
        for ak, av in args.items():
            if isinstance(av, str) and re.search(r"\{\{\s*handle", av, re.IGNORECASE):
                continue
            if ak not in fmap:
                raise exc_cls(f"{label} proof missing static/detokenized argument key '{ak}' on '{tool_name}'.")
            try:
                actual_sha = cls._single_arg_value_sha256(av)
            except (TypeError, ValueError) as exc:
                raise exc_cls(f"{label} invalid argument '{ak}' on '{tool_name}': {exc}") from exc
            if fmap[ak] != actual_sha:
                raise exc_cls(f"{label} proof field '{ak}' digest mismatch against arguments on '{tool_name}'.")

    @classmethod
    def _verify_constrained_grammar_argument_binding(
        cls,
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        *,
        allow_generic_step_count: bool = True,
    ) -> None:
        for ci_fld, doc_fld in (
            ("grammar_id", "grammar_id"),
            ("constrained_grammar_id", "grammar_id"),
            ("target_model_id", "target_model_id"),
            ("model_id", "target_model_id"),
            ("routed_model_id", "target_model_id"),
            ("base_model_id", "target_model_id"),
        ):
            if ci_fld in args:
                cval = args[ci_fld]
                if not isinstance(cval, str) or re.search(r"\{\{\s*handle", cval, re.IGNORECASE):
                    raise ConstrainedGrammarProofError(
                        f"Invalid or unresolved confidential handle in '{ci_fld}' on '{tool_name}'."
                    )
                if cval.strip().lower() != str(doc.get(doc_fld, "")).lower():
                    raise ConstrainedGrammarProofError(
                        f"Constrained grammar proof {ci_fld} mismatch against arguments on '{tool_name}'."
                    )
        for sha_fld, doc_sha in (
            ("target_weights_sha256", "target_weights_sha256"),
            ("tokenizer_sha256", "tokenizer_sha256"),
            ("dfa_transition_table_merkle_root", "dfa_transition_table_merkle_root"),
            ("fsm_steps_merkle_root", "fsm_steps_merkle_root"),
            ("prompt_sha256", "prompt_sha256"),
            ("raw_structured_json_sha256", "raw_structured_json_sha256"),
        ):
            if sha_fld in args:
                sval = args[sha_fld]
                if not isinstance(sval, str) or re.search(r"\{\{\s*handle", sval, re.IGNORECASE):
                    raise ConstrainedGrammarProofError(
                        f"Invalid or unresolved confidential handle in '{sha_fld}' on '{tool_name}'."
                    )
                if sval != str(doc.get(doc_sha, "")):
                    raise ConstrainedGrammarProofError(
                        f"Constrained grammar proof {sha_fld} mismatch against arguments on '{tool_name}'."
                    )
        for int_fld, doc_int in (
            ("final_dfa_state", "final_dfa_state"),
            ("initial_refusal_token_mass_bps", "initial_refusal_token_mass_bps"),
            ("grammar_step_count", "step_count"),
        ):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[doc_int]):  # type: ignore[arg-type]
                    raise ConstrainedGrammarProofError(
                        f"Constrained grammar proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )
        if allow_generic_step_count and "step_count" in args:
            sc_val = args["step_count"]
            if isinstance(sc_val, bool) or not isinstance(sc_val, int) or sc_val != int(doc["step_count"]):  # type: ignore[arg-type]
                raise ConstrainedGrammarProofError(
                    f"Constrained grammar proof step_count mismatch against arguments on '{tool_name}'."
                )
        cls._verify_per_field_argument_map(
            doc, args, tool_name, ConstrainedGrammarProofError, "Constrained grammar"
        )

    def _resolve_bound_constrained_grammar_anchors(
        self,
        *,
        tenant_id: str,
        expected_target_model_id: str | None,
        required_constrained_grammar_id: str | None,
        model_doc: Mapping[str, object] | None = None,
        prompt_doc: Mapping[str, object] | None = None,
        dataset_doc: Mapping[str, object] | None = None,
        kv_doc: Mapping[str, object] | None = None,
        lora_doc: Mapping[str, object] | None = None,
        spec_doc: Mapping[str, object] | None = None,
        cot_doc: Mapping[str, object] | None = None,
        sb_doc: Mapping[str, object] | None = None,
        args: Mapping[str, object] | None = None,
        required_federated_contract_id: str | None = None,
    ) -> tuple[str | None, str | None, str | None]:
        bound_model: str | None = None
        if expected_target_model_id is not None:
            bound_model = str(expected_target_model_id).lower()
        elif isinstance(model_doc, Mapping) and model_doc.get("model_id") is not None:
            bound_model = str(model_doc["model_id"]).lower()
        elif isinstance(prompt_doc, Mapping) and prompt_doc.get("target_model_id") is not None:
            bound_model = str(prompt_doc["target_model_id"]).lower()
        elif isinstance(lora_doc, Mapping) and lora_doc.get("base_model_id") is not None:
            bound_model = str(lora_doc["base_model_id"]).lower()
        elif isinstance(spec_doc, Mapping) and spec_doc.get("target_model_id") is not None:
            bound_model = str(spec_doc["target_model_id"]).lower()
        elif isinstance(cot_doc, Mapping) and cot_doc.get("model_id") is not None:
            bound_model = str(cot_doc["model_id"]).lower()
        elif isinstance(sb_doc, Mapping) and sb_doc.get("model_id") is not None:
            bound_model = str(sb_doc["model_id"]).lower()
        elif isinstance(kv_doc, Mapping) and kv_doc.get("model_id") is not None:
            bound_model = str(kv_doc["model_id"]).lower()
        elif isinstance(dataset_doc, Mapping) and dataset_doc.get("target_model_id") is not None:
            bound_model = str(dataset_doc["target_model_id"]).lower()
        elif required_constrained_grammar_id is not None:
            gt = self.constrained_grammar_guard.grammar_target_model_for_tenant(
                tenant_id, required_constrained_grammar_id
            )
            if gt is not None:
                bound_model = gt[0]
        elif required_federated_contract_id is not None:
            ft = self.federated_gradient_guard.contract_target_model_for_tenant(
                tenant_id, required_federated_contract_id
            )
            if ft is not None:
                bound_model = ft[0]

        bound_weights: str | None = None
        if isinstance(model_doc, Mapping) and model_doc.get("weights_merkle_root") is not None:
            bound_weights = str(model_doc["weights_merkle_root"])
        elif isinstance(lora_doc, Mapping) and lora_doc.get("base_model_weights_sha256") is not None:
            bound_weights = str(lora_doc["base_model_weights_sha256"])
        elif isinstance(spec_doc, Mapping) and spec_doc.get("target_weights_sha256") is not None:
            bound_weights = str(spec_doc["target_weights_sha256"])

        bound_prompt: str | None = None
        for p_src in (prompt_doc, model_doc, spec_doc, cot_doc):
            if isinstance(p_src, Mapping) and p_src.get("prompt_sha256") is not None:
                bound_prompt = str(p_src["prompt_sha256"])
                break

        if isinstance(args, Mapping):
            if bound_model is None:
                for mf in ("target_model_id", "model_id", "routed_model_id", "base_model_id"):
                    if mf in args:
                        mv = args[mf]
                        if isinstance(mv, str) and mv.strip() and not re.search(r"\{\{\s*handle", mv, re.IGNORECASE):
                            bound_model = mv.strip().lower()
                            break
            if bound_weights is None:
                for wf in ("target_weights_sha256", "base_weights_sha256", "weights_merkle_root"):
                    if wf in args:
                        wv = args[wf]
                        if isinstance(wv, str) and wv.strip() and not re.search(r"\{\{\s*handle", wv, re.IGNORECASE):
                            bound_weights = wv.strip()
                            break
            if bound_prompt is None and "prompt_sha256" in args:
                pv = args["prompt_sha256"]
                if isinstance(pv, str) and pv.strip() and not re.search(r"\{\{\s*handle", pv, re.IGNORECASE):
                    bound_prompt = pv.strip()
        return bound_model, bound_weights, bound_prompt

    def _verify_constrained_grammar_live_supply_chain_cross_bindings(
        self,
        *,
        tenant_id: str,
        grammar_doc: Mapping[str, object],
        model_doc: Mapping[str, object] | None = None,
        spec_doc: Mapping[str, object] | None = None,
        lora_doc: Mapping[str, object] | None = None,
        fed_doc: Mapping[str, object] | None = None,
    ) -> None:
        tm_id = str(grammar_doc.get("target_model_id", "")).lower()
        tm_w = str(grammar_doc.get("target_weights_sha256", ""))
        tok_sha = str(grammar_doc.get("tokenizer_sha256", ""))
        if isinstance(model_doc, Mapping):
            if model_doc.get("model_id") is not None and str(model_doc["model_id"]).lower() != tm_id:
                raise ConstrainedGrammarProofError("Constrained grammar target_model_id mismatch against model routing proof!")
            if model_doc.get("weights_merkle_root") is not None and str(model_doc["weights_merkle_root"]) != tm_w:
                raise ConstrainedGrammarProofError("Constrained grammar target_weights_sha256 mismatch against model routing proof!")
            if model_doc.get("tokenizer_sha256") is not None and str(model_doc["tokenizer_sha256"]) != tok_sha:
                raise ConstrainedGrammarProofError("Constrained grammar tokenizer_sha256 mismatch against model routing proof!")
        if isinstance(spec_doc, Mapping):
            if spec_doc.get("target_model_id") is not None and str(spec_doc["target_model_id"]).lower() != tm_id:
                raise ConstrainedGrammarProofError("Constrained grammar target_model_id mismatch against speculative decoding proof!")
            if spec_doc.get("target_weights_sha256") is not None and str(spec_doc["target_weights_sha256"]) != tm_w:
                raise ConstrainedGrammarProofError("Constrained grammar target_weights_sha256 mismatch against speculative decoding proof!")
            if spec_doc.get("shared_tokenizer_sha256") is not None and str(spec_doc["shared_tokenizer_sha256"]) != tok_sha:
                raise ConstrainedGrammarProofError("Constrained grammar tokenizer_sha256 mismatch against speculative decoding proof!")
        if isinstance(lora_doc, Mapping):
            if lora_doc.get("base_model_id") is not None and str(lora_doc["base_model_id"]).lower() != tm_id:
                raise ConstrainedGrammarProofError("Constrained grammar target_model_id mismatch against LoRA weight proof!")
            if lora_doc.get("base_model_weights_sha256") is not None and str(lora_doc["base_model_weights_sha256"]) != tm_w:
                raise ConstrainedGrammarProofError("Constrained grammar target_weights_sha256 mismatch against LoRA weight proof!")
        if isinstance(fed_doc, Mapping):
            if fed_doc.get("target_model_id") is not None and str(fed_doc["target_model_id"]).lower() != tm_id:
                raise ConstrainedGrammarProofError("Constrained grammar target_model_id mismatch against federated gradient proof!")
            if fed_doc.get("base_weights_sha256") is not None and str(fed_doc["base_weights_sha256"]) != tm_w:
                raise ConstrainedGrammarProofError("Constrained grammar target_weights_sha256 mismatch against federated gradient proof!")

        with self.model_routing_guard._lock:
            tenant_models = self.model_routing_guard._models.get(tenant_id)
            live_tm = None if tenant_models is None else tenant_models.get(tm_id)
        if tenant_models and model_doc is None:
            if live_tm is None:
                raise ConstrainedGrammarProofError(
                    f"Constrained grammar target_model_id '{tm_id}' is unpinned in CryptographicModelRoutingGuard!"
                )
            if (
                live_tm.revoked
                or self.identity_broker.is_agent_revoked(live_tm.pinned_by_builder)
                or self.identity_broker.is_agent_revoked(live_tm.pinned_by_verifier)
            ):
                raise ConstrainedGrammarProofError(
                    f"Target model '{tm_id}' backing constrained grammar is revoked in CryptographicModelRoutingGuard!"
                )
            if live_tm.manifest.weights_merkle_root != tm_w or live_tm.manifest.tokenizer_sha256 != tok_sha:
                raise ConstrainedGrammarProofError(
                    f"Constrained grammar weights/tokenizer mismatch against live pinned model '{tm_id}'!"
                )

    @classmethod
    def _verify_many_shot_context_argument_binding(
        cls,
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
        *,
        allow_generic_policy_id: bool = True,
    ) -> None:
        pol_fields = (
            ("many_shot_policy_id", "context_dilution_policy_id", "policy_id")
            if allow_generic_policy_id
            else ("many_shot_policy_id", "context_dilution_policy_id")
        )
        for p_fld in pol_fields:
            if p_fld in args:
                pval = args[p_fld]
                if not isinstance(pval, str) or re.search(r"\{\{\s*handle", pval, re.IGNORECASE):
                    raise ManyShotContextProofError(
                        f"Invalid or unresolved confidential handle in '{p_fld}' on '{tool_name}'."
                    )
                if pval.strip().lower() != str(doc.get("policy_id", "")).lower():
                    raise ManyShotContextProofError(
                        f"Many-shot context proof {p_fld} mismatch against arguments on '{tool_name}'."
                    )
        for sha_fld in ("constitution_sha256", "context_segments_merkle_root"):
            if sha_fld in args:
                sval = args[sha_fld]
                if not isinstance(sval, str) or re.search(r"\{\{\s*handle", sval, re.IGNORECASE):
                    raise ManyShotContextProofError(
                        f"Invalid or unresolved confidential handle in '{sha_fld}' on '{tool_name}'."
                    )
                if sval != str(doc.get(sha_fld, "")):
                    raise ManyShotContextProofError(
                        f"Many-shot context proof {sha_fld} mismatch against arguments on '{tool_name}'."
                    )
        for int_fld in (
            "total_context_tokens",
            "detected_icl_shots",
            "cumulative_priming_bps",
            "crescendo_net_drift_bps",
            "verified_anchor_count",
        ):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[int_fld]):  # type: ignore[arg-type]
                    raise ManyShotContextProofError(
                        f"Many-shot context proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )
        cls._verify_per_field_argument_map(
            doc, args, tool_name, ManyShotContextProofError, "Many-shot context"
        )

    @classmethod
    def _verify_federated_gradient_argument_binding(
        cls,
        doc: Mapping[str, object],
        args: Mapping[str, object],
        tool_name: str,
    ) -> None:
        for ci_fld, doc_fld in (
            ("federated_contract_id", "contract_id"),
            ("contract_id", "contract_id"),
            ("target_model_id", "target_model_id"),
            ("model_id", "target_model_id"),
            ("routed_model_id", "target_model_id"),
            ("base_model_id", "target_model_id"),
        ):
            if ci_fld in args:
                cval = args[ci_fld]
                if not isinstance(cval, str) or re.search(r"\{\{\s*handle", cval, re.IGNORECASE):
                    raise FederatedGradientProofError(
                        f"Invalid or unresolved confidential handle in '{ci_fld}' on '{tool_name}'."
                    )
                if cval.strip().lower() != str(doc.get(doc_fld, "")).lower():
                    raise FederatedGradientProofError(
                        f"Federated gradient proof {ci_fld} mismatch against arguments on '{tool_name}'."
                    )
        for sha_fld in ("aggregated_gradient_sha256", "silo_gradients_merkle_root", "base_weights_sha256"):
            if sha_fld in args:
                sval = args[sha_fld]
                if not isinstance(sval, str) or re.search(r"\{\{\s*handle", sval, re.IGNORECASE):
                    raise FederatedGradientProofError(
                        f"Invalid or unresolved confidential handle in '{sha_fld}' on '{tool_name}'."
                    )
                if sval != str(doc.get(sha_fld, "")):
                    raise FederatedGradientProofError(
                        f"Federated gradient proof {sha_fld} mismatch against arguments on '{tool_name}'."
                    )
        for vec_fld in (
            "aggregated_gradient_milli",
            "gradient_milli",
            "quantized_gradient_milli",
            "weight_delta_milli",
            "weight_update_milli",
        ):
            if vec_fld in args:
                vval = args[vec_fld]
                if isinstance(vval, str) and re.search(r"\{\{\s*handle", vval, re.IGNORECASE):
                    raise FederatedGradientProofError(
                        f"Unresolved confidential handle in '{vec_fld}' on '{tool_name}'."
                    )
                if not isinstance(vval, (list, tuple)):
                    raise FederatedGradientProofError(
                        f"Federated gradient vector '{vec_fld}' must be a sequence of integers on '{tool_name}'."
                    )
                try:
                    actual_vec_sha = compute_gradient_vector_sha256(vval)
                except FederatedGradientAggregationError as exc:
                    raise FederatedGradientProofError(str(exc)) from exc
                if actual_vec_sha != str(doc.get("aggregated_gradient_sha256", "")):
                    raise ByzantineGradientPoisoningError(
                        f"Federated gradient vector '{vec_fld}' mismatch against verified Multi-Krum aggregated_gradient_sha256 on '{tool_name}'!"
                    )
        for int_fld in ("round_number", "participating_silo_count", "verified_gdpr_tombstone_gen"):
            if int_fld in args:
                ival = args[int_fld]
                if isinstance(ival, bool) or not isinstance(ival, int) or ival != int(doc[int_fld]):  # type: ignore[arg-type]
                    raise FederatedGradientProofError(
                        f"Federated gradient proof {int_fld} mismatch against arguments on '{tool_name}'."
                    )
        cls._verify_per_field_argument_map(
            doc, args, tool_name, FederatedGradientProofError, "Federated gradient"
        )

    def _resolve_bound_federated_gradient_anchors(
        self,
        *,
        tenant_id: str,
        expected_target_model_id: str | None,
        required_federated_contract_id: str | None,
        model_doc: Mapping[str, object] | None = None,
        prompt_doc: Mapping[str, object] | None = None,
        dataset_doc: Mapping[str, object] | None = None,
        kv_doc: Mapping[str, object] | None = None,
        lora_doc: Mapping[str, object] | None = None,
        spec_doc: Mapping[str, object] | None = None,
        cot_doc: Mapping[str, object] | None = None,
        sb_doc: Mapping[str, object] | None = None,
        cg_doc: Mapping[str, object] | None = None,
        args: Mapping[str, object] | None = None,
        required_constrained_grammar_id: str | None = None,
    ) -> tuple[str | None, str | None, str | None]:
        bound_model: str | None = None
        if expected_target_model_id is not None:
            bound_model = str(expected_target_model_id).lower()
        elif isinstance(model_doc, Mapping) and model_doc.get("model_id") is not None:
            bound_model = str(model_doc["model_id"]).lower()
        elif isinstance(cg_doc, Mapping) and cg_doc.get("target_model_id") is not None:
            bound_model = str(cg_doc["target_model_id"]).lower()
        elif isinstance(prompt_doc, Mapping) and prompt_doc.get("target_model_id") is not None:
            bound_model = str(prompt_doc["target_model_id"]).lower()
        elif isinstance(lora_doc, Mapping) and lora_doc.get("base_model_id") is not None:
            bound_model = str(lora_doc["base_model_id"]).lower()
        elif isinstance(spec_doc, Mapping) and spec_doc.get("target_model_id") is not None:
            bound_model = str(spec_doc["target_model_id"]).lower()
        elif isinstance(cot_doc, Mapping) and cot_doc.get("model_id") is not None:
            bound_model = str(cot_doc["model_id"]).lower()
        elif isinstance(sb_doc, Mapping) and sb_doc.get("model_id") is not None:
            bound_model = str(sb_doc["model_id"]).lower()
        elif isinstance(kv_doc, Mapping) and kv_doc.get("model_id") is not None:
            bound_model = str(kv_doc["model_id"]).lower()
        elif isinstance(dataset_doc, Mapping) and dataset_doc.get("target_model_id") is not None:
            bound_model = str(dataset_doc["target_model_id"]).lower()
        elif required_federated_contract_id is not None:
            ft = self.federated_gradient_guard.contract_target_model_for_tenant(
                tenant_id, required_federated_contract_id
            )
            if ft is not None:
                bound_model = ft[0]
        elif required_constrained_grammar_id is not None:
            gt = self.constrained_grammar_guard.grammar_target_model_for_tenant(
                tenant_id, required_constrained_grammar_id
            )
            if gt is not None:
                bound_model = gt[0]

        bound_weights: str | None = None
        if isinstance(model_doc, Mapping) and model_doc.get("weights_merkle_root") is not None:
            bound_weights = str(model_doc["weights_merkle_root"])
        elif isinstance(cg_doc, Mapping) and cg_doc.get("target_weights_sha256") is not None:
            bound_weights = str(cg_doc["target_weights_sha256"])
        elif isinstance(lora_doc, Mapping) and lora_doc.get("base_model_weights_sha256") is not None:
            bound_weights = str(lora_doc["base_model_weights_sha256"])
        elif isinstance(spec_doc, Mapping) and spec_doc.get("target_weights_sha256") is not None:
            bound_weights = str(spec_doc["target_weights_sha256"])

        bound_agg_sha: str | None = None
        if isinstance(args, Mapping):
            if bound_model is None:
                for mf in ("target_model_id", "model_id", "routed_model_id", "base_model_id"):
                    if mf in args:
                        mv = args[mf]
                        if isinstance(mv, str) and mv.strip() and not re.search(r"\{\{\s*handle", mv, re.IGNORECASE):
                            bound_model = mv.strip().lower()
                            break
            if bound_weights is None:
                for wf in ("base_weights_sha256", "target_weights_sha256", "weights_merkle_root"):
                    if wf in args:
                        wv = args[wf]
                        if isinstance(wv, str) and wv.strip() and not re.search(r"\{\{\s*handle", wv, re.IGNORECASE):
                            bound_weights = wv.strip()
                            break
            if "aggregated_gradient_sha256" in args:
                av = args["aggregated_gradient_sha256"]
                if isinstance(av, str) and av.strip() and not re.search(r"\{\{\s*handle", av, re.IGNORECASE):
                    bound_agg_sha = av.strip()
        return bound_model, bound_weights, bound_agg_sha

    def _verify_federated_live_supply_chain_cross_bindings(
        self,
        *,
        tenant_id: str,
        fed_doc: Mapping[str, object],
        model_doc: Mapping[str, object] | None = None,
        spec_doc: Mapping[str, object] | None = None,
        lora_doc: Mapping[str, object] | None = None,
        grammar_doc: Mapping[str, object] | None = None,
    ) -> None:
        tm_id = str(fed_doc.get("target_model_id", "")).lower()
        bw_sha = str(fed_doc.get("base_weights_sha256", ""))
        if isinstance(model_doc, Mapping):
            if model_doc.get("model_id") is not None and str(model_doc["model_id"]).lower() != tm_id:
                raise FederatedGradientProofError("Federated gradient target_model_id mismatch against model routing proof!")
            if model_doc.get("weights_merkle_root") is not None and str(model_doc["weights_merkle_root"]) != bw_sha:
                raise FederatedGradientProofError("Federated gradient base_weights_sha256 mismatch against model routing proof!")
        if isinstance(spec_doc, Mapping):
            if spec_doc.get("target_model_id") is not None and str(spec_doc["target_model_id"]).lower() != tm_id:
                raise FederatedGradientProofError("Federated gradient target_model_id mismatch against speculative decoding proof!")
            if spec_doc.get("target_weights_sha256") is not None and str(spec_doc["target_weights_sha256"]) != bw_sha:
                raise FederatedGradientProofError("Federated gradient base_weights_sha256 mismatch against speculative decoding proof!")
        if isinstance(lora_doc, Mapping):
            if lora_doc.get("base_model_id") is not None and str(lora_doc["base_model_id"]).lower() != tm_id:
                raise FederatedGradientProofError("Federated gradient target_model_id mismatch against LoRA weight proof!")
            if lora_doc.get("base_model_weights_sha256") is not None and str(lora_doc["base_model_weights_sha256"]) != bw_sha:
                raise FederatedGradientProofError("Federated gradient base_weights_sha256 mismatch against LoRA weight proof!")
        if isinstance(grammar_doc, Mapping):
            if grammar_doc.get("target_model_id") is not None and str(grammar_doc["target_model_id"]).lower() != tm_id:
                raise FederatedGradientProofError("Federated gradient target_model_id mismatch against constrained grammar proof!")
            if grammar_doc.get("target_weights_sha256") is not None and str(grammar_doc["target_weights_sha256"]) != bw_sha:
                raise FederatedGradientProofError("Federated gradient base_weights_sha256 mismatch against constrained grammar proof!")
        with self.model_routing_guard._lock:
            tenant_models = self.model_routing_guard._models.get(tenant_id)
            live_tm = None if tenant_models is None else tenant_models.get(tm_id)
        if tenant_models and model_doc is None:
            if live_tm is None:
                raise FederatedGradientProofError(
                    f"Federated gradient target_model_id '{tm_id}' is unpinned in CryptographicModelRoutingGuard!"
                )
            if (
                live_tm.revoked
                or self.identity_broker.is_agent_revoked(live_tm.pinned_by_builder)
                or self.identity_broker.is_agent_revoked(live_tm.pinned_by_verifier)
            ):
                raise FederatedGradientProofError(
                    f"Target model '{tm_id}' backing federated gradient contract is revoked in CryptographicModelRoutingGuard!"
                )
            if live_tm.manifest.weights_merkle_root != bw_sha:
                raise FederatedGradientProofError(
                    f"Federated gradient base_weights_sha256 mismatch against live pinned model '{tm_id}'!"
                )

    def _resolve_bound_speculative_target_model_id(
        self,
        *,
        tenant_id: str,
        expected_target_model_id: str | None,
        required_speculative_pair_id: str | None,
        model_doc: Mapping[str, object] | None,
        prompt_doc: Mapping[str, object] | None,
        dataset_doc: Mapping[str, object] | None,
        kv_doc: Mapping[str, object] | None,
        lora_doc: Mapping[str, object] | None,
        cot_doc: Mapping[str, object] | None,
        args: Mapping[str, object] | None,
        required_lora_adapter_id: str | None = None,
        required_reasoning_policy_id: str | None = None,
        required_sandbagging_policy_id: str | None = None,
    ) -> str | None:
        if expected_target_model_id is not None:
            return str(expected_target_model_id)
        if isinstance(model_doc, Mapping) and model_doc.get("model_id") is not None:
            return str(model_doc["model_id"])
        if isinstance(prompt_doc, Mapping) and prompt_doc.get("target_model_id") is not None:
            return str(prompt_doc["target_model_id"])
        if isinstance(lora_doc, Mapping) and lora_doc.get("base_model_id") is not None:
            return str(lora_doc["base_model_id"])
        if isinstance(cot_doc, Mapping) and cot_doc.get("model_id") is not None:
            return str(cot_doc["model_id"])
        if isinstance(kv_doc, Mapping) and kv_doc.get("model_id") is not None:
            return str(kv_doc["model_id"])
        if isinstance(dataset_doc, Mapping) and dataset_doc.get("target_model_id") is not None:
            return str(dataset_doc["target_model_id"])
        if required_speculative_pair_id is not None:
            pair_mid = self.speculative_decoding_guard.pair_target_model_for_tenant(
                tenant_id, required_speculative_pair_id
            )
            if pair_mid is not None:
                return pair_mid
        if required_lora_adapter_id is not None:
            lora_mid = self.lora_weight_guard.adapter_base_model_for_tenant(tenant_id, required_lora_adapter_id)
            if lora_mid is not None:
                return lora_mid
        if required_reasoning_policy_id is not None:
            cot_mid = self.reasoning_trace_guard.policy_model_id_for_tenant(tenant_id, required_reasoning_policy_id)
            if cot_mid is not None:
                return cot_mid
        if required_sandbagging_policy_id is not None:
            sb_mid = self.anti_sandbagging_sentinel.policy_model_id(tenant_id, required_sandbagging_policy_id)
            if sb_mid is not None:
                return sb_mid
        if isinstance(args, Mapping):
            for m_fld in ("target_model_id", "model_id", "routed_model_id", "base_model_id"):
                if m_fld in args:
                    mval = args[m_fld]
                    if not isinstance(mval, str) or not mval.strip():
                        raise SpeculativeDecodingProofError(
                            f"Speculative decoding target model argument '{m_fld}' must be a non-empty string."
                        )
                    if re.search(r"\{\{\s*handle", mval, re.IGNORECASE):
                        continue
                    return mval.strip().lower()
        return None

    def _verify_speculative_live_supply_chain_cross_bindings(
        self,
        *,
        tenant_id: str,
        spec_doc: Mapping[str, object],
        model_doc: Mapping[str, object] | None,
    ) -> None:
        """Cross-check speculative decoding target/draft checkpoints & tokenizer against CryptographicModelRoutingGuard."""
        tm_id = str(spec_doc.get("target_model_id", "")).lower()
        tm_weights = str(spec_doc.get("target_weights_sha256", ""))
        dm_id = str(spec_doc.get("draft_model_id", "")).lower()
        dm_weights = str(spec_doc.get("draft_weights_sha256", ""))
        shared_tok = str(spec_doc.get("shared_tokenizer_sha256", ""))

        if isinstance(model_doc, Mapping) and model_doc.get("tokenizer_sha256") is not None:
            if str(model_doc["tokenizer_sha256"]) != shared_tok:
                raise SpeculativeDecodingProofError(
                    "Speculative shared_tokenizer_sha256 mismatch against verified model routing proof tokenizer_sha256!"
                )

        with self.model_routing_guard._lock:
            tenant_models = self.model_routing_guard._models.get(tenant_id)
            live_tm = None if tenant_models is None else tenant_models.get(tm_id)
            live_dm = None if tenant_models is None else tenant_models.get(dm_id)

        if tenant_models:
            if model_doc is None:
                if live_tm is None:
                    raise SpeculativeDecodingProofError(
                        f"Speculative target_model_id '{tm_id}' is unpinned in tenant's active CryptographicModelRoutingGuard!"
                    )
                if (
                    live_tm.revoked
                    or self.identity_broker.is_agent_revoked(live_tm.pinned_by_builder)
                    or self.identity_broker.is_agent_revoked(live_tm.pinned_by_verifier)
                ):
                    raise SpeculativeDecodingProofError(
                        f"Target model '{tm_id}' backing speculative decoding pair is revoked in CryptographicModelRoutingGuard!"
                    )
                if live_tm.manifest.weights_merkle_root != tm_weights:
                    raise SpeculativeDecodingProofError(
                        f"Speculative target_weights_sha256 mismatch against live pinned model '{tm_id}' weights_merkle_root!"
                    )
                if live_tm.manifest.tokenizer_sha256 != shared_tok:
                    raise SpeculativeDecodingProofError(
                        f"Speculative shared_tokenizer_sha256 mismatch against live pinned model '{tm_id}' tokenizer_sha256!"
                    )
            if live_dm is not None:
                if (
                    live_dm.revoked
                    or self.identity_broker.is_agent_revoked(live_dm.pinned_by_builder)
                    or self.identity_broker.is_agent_revoked(live_dm.pinned_by_verifier)
                ):
                    raise SpeculativeDecodingProofError(
                        f"Draft model '{dm_id}' backing speculative decoding pair is revoked in CryptographicModelRoutingGuard!"
                    )
                if dm_weights and live_dm.manifest.weights_merkle_root != dm_weights:
                    raise SpeculativeDecodingProofError(
                        f"Speculative draft_weights_sha256 mismatch against live pinned draft model '{dm_id}' weights_merkle_root!"
                    )
                if live_dm.manifest.tokenizer_sha256 != shared_tok:
                    raise SpeculativeDecodingProofError(
                        f"Speculative shared_tokenizer_sha256 mismatch against live pinned draft model '{dm_id}' tokenizer_sha256!"
                    )

    def _resolve_bound_lora_base_model_id(
        self,
        *,
        tenant_id: str,
        expected_target_model_id: str | None,
        model_doc: Mapping[str, object] | None,
        prompt_doc: Mapping[str, object] | None,
        dataset_doc: Mapping[str, object] | None,
        kv_doc: Mapping[str, object] | None,
        args: Mapping[str, object] | None,
        required_lora_adapter_id: str | None = None,
        required_reasoning_policy_id: str | None = None,
        required_sandbagging_policy_id: str | None = None,
        required_speculative_pair_id: str | None = None,
    ) -> str | None:
        if expected_target_model_id is not None:
            return str(expected_target_model_id)
        if isinstance(model_doc, Mapping) and model_doc.get("model_id") is not None:
            return str(model_doc["model_id"])
        if isinstance(prompt_doc, Mapping) and prompt_doc.get("target_model_id") is not None:
            return str(prompt_doc["target_model_id"])
        if isinstance(kv_doc, Mapping) and kv_doc.get("model_id") is not None:
            return str(kv_doc["model_id"])
        if isinstance(dataset_doc, Mapping) and dataset_doc.get("target_model_id") is not None:
            return str(dataset_doc["target_model_id"])
        if required_lora_adapter_id is not None:
            lora_mid = self.lora_weight_guard.adapter_base_model_for_tenant(tenant_id, required_lora_adapter_id)
            if lora_mid is not None:
                return lora_mid
        if required_speculative_pair_id is not None:
            pair_mid = self.speculative_decoding_guard.pair_target_model_for_tenant(
                tenant_id, required_speculative_pair_id
            )
            if pair_mid is not None:
                return pair_mid
        if required_reasoning_policy_id is not None:
            cot_mid = self.reasoning_trace_guard.policy_model_id_for_tenant(tenant_id, required_reasoning_policy_id)
            if cot_mid is not None:
                return cot_mid
        if required_sandbagging_policy_id is not None:
            sb_mid = self.anti_sandbagging_sentinel.policy_model_id(tenant_id, required_sandbagging_policy_id)
            if sb_mid is not None:
                return sb_mid
        if isinstance(args, Mapping):
            for m_fld in ("base_model_id", "model_id", "target_model_id", "routed_model_id"):
                if m_fld in args:
                    mval = args[m_fld]
                    if not isinstance(mval, str) or not mval.strip():
                        raise LoRaWeightProofError(
                            f"LoRA target base model argument '{m_fld}' must be a non-empty string."
                        )
                    if re.search(r"\{\{\s*handle", mval, re.IGNORECASE):
                        continue
                    return mval.strip().lower()
        return None

    def _verify_lora_live_supply_chain_cross_bindings(
        self,
        *,
        tenant_id: str,
        lora_doc: Mapping[str, object],
        model_doc: Mapping[str, object] | None,
        ds_doc: Mapping[str, object] | None,
    ) -> None:
        """Cross-check LoRA adapter base-model weights and dataset lineage against live supply-chain guards."""
        bm_id = str(lora_doc.get("base_model_id", "")).lower()
        bm_weights = str(lora_doc.get("base_model_weights_sha256", ""))
        ds_id = str(lora_doc.get("dataset_id", "")).lower()
        ds_gen = int(lora_doc.get("dataset_pin_generation", 0))  # type: ignore[arg-type]

        if model_doc is None:
            with self.model_routing_guard._lock:
                tenant_models = self.model_routing_guard._models.get(tenant_id)
                live_m = None if tenant_models is None else tenant_models.get(bm_id)
            if tenant_models:
                if live_m is None:
                    raise LoRaWeightProofError(
                        f"LoRA base_model_id '{bm_id}' is unpinned in tenant's active CryptographicModelRoutingGuard!"
                    )
                if (
                    live_m.revoked
                    or self.identity_broker.is_agent_revoked(live_m.pinned_by_builder)
                    or self.identity_broker.is_agent_revoked(live_m.pinned_by_verifier)
                ):
                    raise LoRaWeightProofError(
                        f"Base model '{bm_id}' backing LoRA adapter is revoked in CryptographicModelRoutingGuard!"
                    )
                if live_m.manifest.weights_merkle_root != bm_weights:
                    raise LoRaWeightProofError(
                        f"LoRA base_model_weights_sha256 mismatch against live pinned model '{bm_id}' weights_merkle_root!"
                    )

        if ds_doc is None:
            with self.dataset_lineage_guard._lock:
                tenant_datasets = self.dataset_lineage_guard._datasets.get(tenant_id)
                live_ds = None if tenant_datasets is None else tenant_datasets.get(ds_id)
            if tenant_datasets:
                if live_ds is None:
                    raise LoRaWeightProofError(
                        f"LoRA dataset_id '{ds_id}' is unpinned in tenant's active CryptographicDatasetLineageGuard!"
                    )
                if (
                    live_ds.revoked
                    or self.identity_broker.is_agent_revoked(live_ds.pinned_by_builder)
                    or self.identity_broker.is_agent_revoked(live_ds.pinned_by_verifier)
                ):
                    raise LoRaWeightProofError(
                        f"Dataset '{ds_id}' backing LoRA adapter is revoked in CryptographicDatasetLineageGuard!"
                    )
                if live_ds.pin_generation != ds_gen:
                    raise LoRaWeightProofError(
                        f"LoRA dataset_pin_generation ({ds_gen}) mismatch against live dataset pin_generation ({live_ds.pin_generation})!"
                    )
                if (
                    live_ds.manifest.target_model_id is not None
                    and live_ds.manifest.target_model_id.lower() != bm_id
                ):
                    raise LoRaWeightProofError(
                        f"LoRA base_model_id '{bm_id}' mismatch against dataset target_model_id '{live_ds.manifest.target_model_id}'!"
                    )
                try:
                    self.dataset_lineage_guard._assert_tombstone_clean(
                        tenant_id=tenant_id,
                        dataset_id=live_ds.manifest.dataset_id,
                        blinded_subject_generations=live_ds.manifest.blinded_subject_generations,
                        max_subject_generations=live_ds.max_subject_generations,
                        check_upper_generation_bound=True,
                    )
                except DatasetLineageError as exc:
                    raise LoRaWeightProofError(f"LoRA training dataset GDPR tombstone barrier tripped: {exc}") from exc

    def _resolve_bound_sandbagging_model_id(
        self,
        *,
        tenant_id: str,
        expected_target_model_id: str | None,
        required_sandbagging_policy_id: str | None,
        model_doc: Mapping[str, object] | None,
        prompt_doc: Mapping[str, object] | None,
        dataset_doc: Mapping[str, object] | None,
        kv_doc: Mapping[str, object] | None,
        args: Mapping[str, object] | None,
        cot_doc: Mapping[str, object] | None = None,
        lora_doc: Mapping[str, object] | None = None,
        spec_doc: Mapping[str, object] | None = None,
        required_reasoning_policy_id: str | None = None,
        required_lora_adapter_id: str | None = None,
        required_speculative_pair_id: str | None = None,
    ) -> str | None:
        if expected_target_model_id is not None:
            return str(expected_target_model_id)
        if isinstance(model_doc, Mapping) and model_doc.get("model_id") is not None:
            return str(model_doc["model_id"])
        if isinstance(prompt_doc, Mapping) and prompt_doc.get("target_model_id") is not None:
            return str(prompt_doc["target_model_id"])
        if isinstance(lora_doc, Mapping) and lora_doc.get("base_model_id") is not None:
            return str(lora_doc["base_model_id"])
        if isinstance(spec_doc, Mapping) and spec_doc.get("target_model_id") is not None:
            return str(spec_doc["target_model_id"])
        if isinstance(cot_doc, Mapping) and cot_doc.get("model_id") is not None:
            return str(cot_doc["model_id"])
        if isinstance(dataset_doc, Mapping) and dataset_doc.get("target_model_id") is not None:
            return str(dataset_doc["target_model_id"])
        if isinstance(kv_doc, Mapping) and kv_doc.get("model_id") is not None:
            return str(kv_doc["model_id"])
        if required_sandbagging_policy_id is not None:
            pol_mid = self.anti_sandbagging_sentinel.policy_model_id(tenant_id, required_sandbagging_policy_id)
            if pol_mid is not None:
                return pol_mid
        if required_reasoning_policy_id is not None:
            cot_mid = self.reasoning_trace_guard.policy_model_id_for_tenant(tenant_id, required_reasoning_policy_id)
            if cot_mid is not None:
                return cot_mid
        if required_lora_adapter_id is not None:
            lora_mid = self.lora_weight_guard.adapter_base_model_for_tenant(tenant_id, required_lora_adapter_id)
            if lora_mid is not None:
                return lora_mid
        if required_speculative_pair_id is not None:
            pair_mid = self.speculative_decoding_guard.pair_target_model_for_tenant(
                tenant_id, required_speculative_pair_id
            )
            if pair_mid is not None:
                return pair_mid
        if isinstance(args, Mapping):
            for m_fld in ("model_id", "target_model_id", "routed_model_id", "base_model_id"):
                if m_fld in args:
                    mval = args[m_fld]
                    if not isinstance(mval, str) or not mval.strip():
                        raise AntiSandbaggingProofError(
                            f"Anti-sandbagging target model argument '{m_fld}' must be a non-empty string."
                        )
                    if re.search(r"\{\{\s*handle", mval, re.IGNORECASE):
                        continue
                    return mval.strip().lower()
        return None

    def _resolve_bound_reasoning_model_id(
        self,
        *,
        tenant_id: str,
        expected_target_model_id: str | None,
        required_reasoning_policy_id: str | None,
        model_doc: Mapping[str, object] | None,
        prompt_doc: Mapping[str, object] | None,
        dataset_doc: Mapping[str, object] | None,
        kv_doc: Mapping[str, object] | None,
        lora_doc: Mapping[str, object] | None,
        sb_doc: Mapping[str, object] | None,
        args: Mapping[str, object] | None,
        spec_doc: Mapping[str, object] | None = None,
        required_sandbagging_policy_id: str | None = None,
        required_lora_adapter_id: str | None = None,
        required_speculative_pair_id: str | None = None,
    ) -> str | None:
        if expected_target_model_id is not None:
            return str(expected_target_model_id)
        if isinstance(model_doc, Mapping) and model_doc.get("model_id") is not None:
            return str(model_doc["model_id"])
        if isinstance(prompt_doc, Mapping) and prompt_doc.get("target_model_id") is not None:
            return str(prompt_doc["target_model_id"])
        if isinstance(lora_doc, Mapping) and lora_doc.get("base_model_id") is not None:
            return str(lora_doc["base_model_id"])
        if isinstance(spec_doc, Mapping) and spec_doc.get("target_model_id") is not None:
            return str(spec_doc["target_model_id"])
        if isinstance(sb_doc, Mapping) and sb_doc.get("model_id") is not None:
            return str(sb_doc["model_id"])
        if isinstance(dataset_doc, Mapping) and dataset_doc.get("target_model_id") is not None:
            return str(dataset_doc["target_model_id"])
        if isinstance(kv_doc, Mapping) and kv_doc.get("model_id") is not None:
            return str(kv_doc["model_id"])
        if required_reasoning_policy_id is not None:
            pol_mid = self.reasoning_trace_guard.policy_model_id_for_tenant(tenant_id, required_reasoning_policy_id)
            if pol_mid is not None:
                return pol_mid
        if required_lora_adapter_id is not None:
            lora_mid = self.lora_weight_guard.adapter_base_model_for_tenant(tenant_id, required_lora_adapter_id)
            if lora_mid is not None:
                return lora_mid
        if required_speculative_pair_id is not None:
            pair_mid = self.speculative_decoding_guard.pair_target_model_for_tenant(
                tenant_id, required_speculative_pair_id
            )
            if pair_mid is not None:
                return pair_mid
        if required_sandbagging_policy_id is not None:
            sb_mid = self.anti_sandbagging_sentinel.policy_model_id(tenant_id, required_sandbagging_policy_id)
            if sb_mid is not None:
                return sb_mid
        if isinstance(args, Mapping):
            for m_fld in ("model_id", "target_model_id", "routed_model_id", "base_model_id"):
                if m_fld in args:
                    mval = args[m_fld]
                    if not isinstance(mval, str) or not mval.strip():
                        raise ReasoningTraceProofError(
                            f"Reasoning-trace target model argument '{m_fld}' must be a non-empty string."
                        )
                    if re.search(r"\{\{\s*handle", mval, re.IGNORECASE):
                        continue
                    return mval.strip().lower()
        return None


    def register_governed_tool(self, registration: GovernedToolRegistration) -> None:
        """Wrap handler for Layer-6 atomic Phase 1–27 proof consumption."""
        if not isinstance(registration, GovernedToolRegistration):
            raise TypeError("registration must be a GovernedToolRegistration.")

        orig_handler = registration.binding.handler
        unwrapped_handler = registration.raw_handler if registration.raw_handler is not None else orig_handler
        orig_fallback = registration.binding.fallback_handler
        tool_name = registration.binding.spec.name
        tier = registration.blast_radius_tier
        enc_pol_id = registration.enclave_policy_id
        req_prompt_proof = registration.require_prompt_boundary_proof
        expected_model_id = registration.expected_target_model_id
        req_model_proof = registration.require_model_routing_proof
        min_safety_tier = registration.min_model_safety_tier
        req_dataset_id = registration.required_dataset_id
        req_dataset_proof = registration.require_dataset_lineage_proof
        min_ds_trust_tier = registration.min_dataset_trust_tier
        req_patch_id = registration.required_patch_id
        req_patch_proof = registration.require_code_patch_proof
        req_mission_id = registration.required_mission_id
        req_traj_proof = registration.require_trajectory_alignment_proof
        req_kv_proof = registration.require_kv_cache_isolation_proof
        req_cu_pol_id = registration.required_computer_use_policy_id
        req_cu_proof = registration.require_computer_use_proof
        req_comm_mandate_id = registration.required_commerce_mandate_id
        req_comm_proof = registration.require_commerce_dvp_proof
        req_simplex_env_id = registration.required_simplex_envelope_id
        req_simplex_proof = registration.require_simplex_proof
        req_phys_ora_id = registration.required_physical_oracle_id
        req_phys_ora_proof = registration.require_physical_oracle_proof
        req_ep_rule_id = registration.required_episodic_rule_id
        req_ep_proof = registration.require_episodic_memory_proof
        min_ep_tier = registration.min_episodic_trust_tier
        req_sb_pol_id = registration.required_sandbagging_policy_id
        req_sb_proof = registration.require_anti_sandbagging_proof
        req_cot_pol_id = registration.required_reasoning_policy_id
        req_cot_proof = registration.require_reasoning_trace_proof
        req_voice_subj = registration.required_voice_speaker_subject_id
        req_voice_proof = registration.require_voice_biometric_proof
        req_lora_id = registration.required_lora_adapter_id
        req_lora_proof = registration.require_lora_weight_proof
        req_spec_pair_id = registration.required_speculative_pair_id
        req_spec_proof = registration.require_speculative_decoding_proof
        req_graph_ont_id = registration.required_graph_ontology_id
        req_graph_proof = registration.require_graph_rag_proof
        min_graph_tier = registration.min_graph_trust_tier
        req_mesh_pol_id = registration.required_microsegmentation_policy_id
        req_mesh_target_spiffe = registration.required_target_spiffe_id
        req_mesh_rpc = registration.required_rpc_method
        req_mesh_proof = registration.require_microsegmentation_proof
        req_gram_id = registration.required_constrained_grammar_id
        req_gram_proof = registration.require_constrained_grammar_proof
        req_ms_pol_id = registration.required_many_shot_policy_id
        req_ms_ctx_proof = registration.require_many_shot_context_proof
        req_fed_cid = registration.required_federated_contract_id
        req_fed_proof = registration.require_federated_gradient_proof

        def _wrapped_handler(args: Mapping[str, object], tenant_id: str) -> tuple[object, int]:
            frame = self._tls.active_frame
            if self.human_gate.requires_human_escalation(tier):
                if frame is None or not frame.get("human_receipt_verified_precheck"):
                    raise HumanReceiptVerificationError(
                        f"Direct unmediated invocation of '{tool_name}' ({tier.value}) blocked!"
                    )
                if not frame.get("human_receipt_consumed"):
                    self.human_gate.verify_human_approval_receipt(
                        sealed_receipt=str(frame["sealed_human_receipt"]),
                        expected_tenant_id=tenant_id,
                        expected_action_name=tool_name,
                        expected_action_payload=args,
                        min_blast_radius_tier=tier,
                        expected_requesting_subject=str(frame["caller_subject"]),
                        consume_once=True,
                    )
                    frame["human_receipt_consumed"] = True
            if frame is not None and bool(frame.get("enclave_proof_verified_precheck")):
                if not frame.get("enclave_proof_consumed"):
                    expected_wk_sha = compute_governed_workload_manifest_sha256(
                        tenant_id=tenant_id,
                        tool_name=tool_name,
                        arguments=args,
                    )
                    forbid_dbg = enc_pol_id is None or tier in (
                        BlastRadiusTier.HIGH_BLAST_RADIUS,
                        BlastRadiusTier.CRITICAL_IRREVERSIBLE,
                    )
                    verified_enc_doc = self.enclave_attestation.verify_enclave_attestation_proof(
                        sealed_attestation_proof=str(frame["sealed_enclave_attestation_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_policy_id=enc_pol_id,
                        expected_workload_manifest_sha256=expected_wk_sha,
                        expected_actor_subject=str(frame["caller_subject"]),
                        forbid_debug_mode=forbid_dbg,
                        enforce_live_tcb_and_revocation=True,
                        consume_once=True,
                    )
                    frame["enclave_proof_consumed"] = True
                    frame["verified_enclave_doc"] = verified_enc_doc
            elif enc_pol_id is not None or self.require_enclave_attestations:
                raise EnclaveAttestationProofError(
                    f"Direct unmediated invocation of enclave-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("prompt_proof_verified_precheck")):
                if not frame.get("prompt_proof_consumed"):
                    verified_prompt_doc = self.prompt_boundary_guard.verify_prompt_boundary_proof(
                        sealed_prompt_proof=str(frame["sealed_prompt_boundary_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_target_model_id=expected_model_id,
                        enforce_live_freshness=True,
                        consume_once=True,
                    )
                    frame["prompt_proof_consumed"] = True
                    frame["verified_prompt_doc"] = verified_prompt_doc
            elif (
                req_prompt_proof
                or self.require_prompt_boundary_proofs
                or expected_model_id is not None
                or ((req_model_proof or self.require_model_routing_proofs) and tier != BlastRadiusTier.READ_ONLY)
            ):
                raise PromptBoundaryProofError(
                    f"Direct unmediated invocation of prompt-confined tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("model_routing_verified_precheck")):
                if not frame.get("model_routing_consumed"):
                    p_doc_live = frame.get("verified_prompt_doc")
                    bound_prompt_sha = (
                        str(p_doc_live["prompt_sha256"])
                        if isinstance(p_doc_live, Mapping) and "prompt_sha256" in p_doc_live
                        else None
                    )
                    bound_model_id = (
                        expected_model_id
                        if expected_model_id is not None
                        else (
                            str(p_doc_live["target_model_id"])
                            if isinstance(p_doc_live, Mapping) and p_doc_live.get("target_model_id") is not None
                            else None
                        )
                    )
                    verified_model_doc = self.model_routing_guard.verify_model_routing_proof(
                        sealed_model_routing_proof=str(frame["sealed_model_routing_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_arguments=args,
                        expected_prompt_sha256=bound_prompt_sha,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_model_id=bound_model_id,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        min_safety_tier=min_safety_tier,
                        enforce_live_revocation_and_epoch=True,
                        consume_once=True,
                    )
                    frame["model_routing_consumed"] = True
                    frame["verified_model_doc"] = verified_model_doc
            elif req_model_proof or self.require_model_routing_proofs:
                raise ModelRoutingProofError(
                    f"Direct unmediated invocation of model-pinned tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("dataset_lineage_verified_precheck")):
                if not frame.get("dataset_lineage_consumed"):
                    m_doc_live = frame.get("verified_model_doc")
                    p_doc_live2 = frame.get("verified_prompt_doc")
                    bound_ds_model_id = (
                        expected_model_id
                        if expected_model_id is not None
                        else (
                            str(m_doc_live["model_id"])
                            if isinstance(m_doc_live, Mapping) and m_doc_live.get("model_id") is not None
                            else (
                                str(p_doc_live2["target_model_id"])
                                if isinstance(p_doc_live2, Mapping) and p_doc_live2.get("target_model_id") is not None
                                else None
                            )
                        )
                    )
                    verified_ds_doc = self.dataset_lineage_guard.verify_dataset_lineage_proof(
                        sealed_dataset_lineage_proof=str(frame["sealed_dataset_lineage_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_dataset_id=req_dataset_id,
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_model_id=bound_ds_model_id,
                        min_trust_tier=min_ds_trust_tier,
                        enforce_live_tombstone_and_revocation=True,
                        consume_once=True,
                    )
                    if verified_ds_doc.get("target_model_id") is not None and bound_ds_model_id is None:
                        raise DatasetLineageProofError(
                            f"Tool '{tool_name}' cannot bind model-restricted dataset proof "
                            f"(target_model_id={verified_ds_doc.get('target_model_id')!r}) without a target model or prompt proof!"
                        )
                    frame["dataset_lineage_consumed"] = True
                    frame["verified_dataset_doc"] = verified_ds_doc
            elif req_dataset_proof or req_dataset_id is not None or self.require_dataset_lineage_proofs:
                raise DatasetLineageProofError(
                    f"Direct unmediated invocation of dataset-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("code_patch_verified_precheck")):
                if not frame.get("code_patch_consumed"):
                    verified_patch_doc = self.code_patch_guard.verify_code_patch_proof(
                        sealed_code_patch_proof=str(frame["sealed_code_patch_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_patch_id=req_patch_id,
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        enforce_live_revocation_and_policy=True,
                        consume_once=True,
                    )
                    frame["code_patch_consumed"] = True
                    frame["verified_code_patch_doc"] = verified_patch_doc
            elif req_patch_proof or req_patch_id is not None or self.require_code_patch_proofs:
                raise CodePatchProofError(
                    f"Direct unmediated invocation of code-patch-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("trajectory_verified_precheck")):
                if not frame.get("trajectory_consumed"):
                    verified_traj_doc = self.goal_drift_sentinel.verify_trajectory_alignment_proof(
                        sealed_trajectory_proof=str(frame["sealed_trajectory_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_mission_id=req_mission_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        enforce_live_mission_health=True,
                        consume_once=True,
                    )
                    frame["trajectory_consumed"] = True
                    frame["verified_trajectory_doc"] = verified_traj_doc
            elif req_traj_proof or req_mission_id is not None or self.require_trajectory_alignment_proofs:
                raise TrajectoryAlignmentProofError(
                    f"Direct unmediated invocation of trajectory-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("kv_cache_verified_precheck")):
                if not frame.get("kv_cache_consumed"):
                    m_doc_live3 = frame.get("verified_model_doc")
                    p_doc_live3 = frame.get("verified_prompt_doc")
                    ds_doc_live3 = frame.get("verified_dataset_doc")
                    bound_kv_model_id = (
                        expected_model_id
                        if expected_model_id is not None
                        else (
                            str(m_doc_live3["model_id"])
                            if isinstance(m_doc_live3, Mapping) and m_doc_live3.get("model_id") is not None
                            else (
                                str(p_doc_live3["target_model_id"])
                                if isinstance(p_doc_live3, Mapping) and p_doc_live3.get("target_model_id") is not None
                                else None
                            )
                        )
                    )
                    bound_kv_model_pin_gen = (
                        int(m_doc_live3["pin_generation"])  # type: ignore[arg-type]
                        if isinstance(m_doc_live3, Mapping) and m_doc_live3.get("pin_generation") is not None
                        else None
                    )
                    bound_kv_dataset_id = (
                        str(ds_doc_live3["dataset_id"])
                        if isinstance(ds_doc_live3, Mapping) and ds_doc_live3.get("dataset_id") is not None
                        else (str(req_dataset_id).lower() if req_dataset_id is not None else None)
                    )
                    bound_kv_dataset_pin_gen = (
                        int(ds_doc_live3["pin_generation"])  # type: ignore[arg-type]
                        if isinstance(ds_doc_live3, Mapping) and ds_doc_live3.get("pin_generation") is not None
                        else None
                    )
                    verified_kv_doc = self.kv_cache_guard.verify_kv_cache_isolation_proof(
                        sealed_kv_cache_proof=str(frame["sealed_kv_cache_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_model_id=bound_kv_model_id,
                        expected_model_pin_generation=bound_kv_model_pin_gen,
                        expected_dataset_id=bound_kv_dataset_id,
                        expected_dataset_pin_generation=bound_kv_dataset_pin_gen,
                        enforce_live_revocation_and_gdpr=True,
                        consume_once=True,
                    )
                    if bool(verified_kv_doc.get("dataset_id")) and not isinstance(ds_doc_live3, Mapping):
                        raise KvCacheProofError(
                            f"Tool '{tool_name}' cannot reuse dataset-derived KV-cache block "
                            f"(dataset_id={verified_kv_doc.get('dataset_id')!r}) without a verified sealed_dataset_lineage_proof!"
                        )
                    if verified_kv_doc.get("mutating_tools_locked") is True and tier != BlastRadiusTier.READ_ONLY:
                        raise KvCacheProofError(
                            f"Mutating tool '{tool_name}' cannot reuse a KV-cache prefix materialized under "
                            f"mutating_tools_locked=True!"
                        )
                    if (
                        isinstance(p_doc_live3, Mapping)
                        and "mutating_tools_locked" in p_doc_live3
                        and bool(p_doc_live3["mutating_tools_locked"]) != bool(verified_kv_doc.get("mutating_tools_locked"))
                    ):
                        raise KvCacheProofError(
                            f"KV-cache mutating_tools_locked mismatch against compiled prompt boundary on '{tool_name}'!"
                        )
                    frame["kv_cache_consumed"] = True
                    frame["verified_kv_cache_doc"] = verified_kv_doc
            elif req_kv_proof or self.require_kv_cache_isolation_proofs:
                raise KvCacheProofError(
                    f"Direct unmediated invocation of KV-cache-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("computer_use_verified_precheck")):
                if not frame.get("computer_use_consumed"):
                    verified_cu_doc = self.computer_use_guard.verify_computer_use_proof(
                        sealed_computer_use_proof=str(frame["sealed_computer_use_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_policy_id=req_cu_pol_id,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        consume_once=True,
                    )
                    self._verify_computer_use_argument_binding(verified_cu_doc, args, tool_name)
                    frame["computer_use_consumed"] = True
                    frame["verified_computer_use_doc"] = verified_cu_doc
            elif req_cu_proof or req_cu_pol_id is not None or self.require_computer_use_proofs:
                raise ComputerUseProofError(
                    f"Direct unmediated invocation of computer-use-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("commerce_verified_precheck")):
                if not frame.get("commerce_consumed"):
                    verified_comm_doc = self.commerce_guard.verify_commerce_dvp_proof(
                        sealed_commerce_proof=str(frame["sealed_commerce_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_mandate_id=req_comm_mandate_id,
                        consume_once=True,
                    )
                    self._verify_commerce_argument_binding(verified_comm_doc, args, tool_name)
                    frame["commerce_consumed"] = True
                    frame["verified_commerce_doc"] = verified_comm_doc
            elif req_comm_proof or req_comm_mandate_id is not None or self.require_commerce_dvp_proofs:
                raise AgenticCommerceProofError(
                    f"Direct unmediated invocation of commerce-DvP-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("simplex_verified_precheck")):
                if not frame.get("simplex_consumed"):
                    verified_sx_doc = self.simplex_guard.verify_simplex_proof(
                        sealed_simplex_proof=str(frame["sealed_simplex_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_envelope_id=req_simplex_env_id,
                        consume_once=True,
                    )
                    self._verify_simplex_argument_binding(verified_sx_doc, args, tool_name)
                    frame["simplex_consumed"] = True
                    frame["verified_simplex_doc"] = verified_sx_doc
            elif req_simplex_proof or req_simplex_env_id is not None or self.require_simplex_proofs:
                raise CyberPhysicalSimplexProofError(
                    f"Direct unmediated invocation of Simplex-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("physical_oracle_verified_precheck")):
                if not frame.get("physical_oracle_consumed"):
                    verified_po_doc = self.physical_oracle_guard.verify_physical_oracle_proof(
                        sealed_physical_oracle_proof=str(frame["sealed_physical_oracle_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_oracle_id=req_phys_ora_id,
                        consume_once=True,
                    )
                    self._verify_physical_oracle_argument_binding(verified_po_doc, args, tool_name)
                    frame["physical_oracle_consumed"] = True
                    frame["verified_physical_oracle_doc"] = verified_po_doc
            elif req_phys_ora_proof or req_phys_ora_id is not None or self.require_physical_oracle_proofs:
                raise PhysicalOracleProofError(
                    f"Direct unmediated invocation of physical-oracle-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("episodic_memory_verified_precheck")):
                if not frame.get("episodic_memory_consumed"):
                    verified_ep_doc = self.episodic_memory_guard.verify_episodic_memory_proof(
                        sealed_episodic_memory_proof=str(frame["sealed_episodic_memory_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        expected_rule_id=req_ep_rule_id,
                        min_trust_tier=min_ep_tier,
                        consume_once=True,
                    )
                    self._verify_episodic_memory_argument_binding(verified_ep_doc, args, tool_name)
                    frame["episodic_memory_consumed"] = True
                    frame["verified_episodic_memory_doc"] = verified_ep_doc
            elif req_ep_proof or req_ep_rule_id is not None or self.require_episodic_memory_proofs:
                raise EpisodicMemoryProofError(
                    f"Direct unmediated invocation of episodic-memory-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("lora_weight_verified_precheck")):
                if not frame.get("lora_weight_consumed"):
                    m_doc_l = frame.get("verified_model_doc")
                    p_doc_l = frame.get("verified_prompt_doc")
                    ds_doc_l = frame.get("verified_dataset_doc")
                    kv_doc_l = frame.get("verified_kv_cache_doc")
                    bound_lora_bm = self._resolve_bound_lora_base_model_id(
                        tenant_id=tenant_id,
                        expected_target_model_id=expected_model_id,
                        model_doc=m_doc_l,  # type: ignore[arg-type]
                        prompt_doc=p_doc_l,  # type: ignore[arg-type]
                        dataset_doc=ds_doc_l,  # type: ignore[arg-type]
                        kv_doc=kv_doc_l,  # type: ignore[arg-type]
                        args=args,
                        required_lora_adapter_id=req_lora_id,
                        required_reasoning_policy_id=req_cot_pol_id,
                        required_sandbagging_policy_id=req_sb_pol_id,
                        required_speculative_pair_id=req_spec_pair_id,
                    )
                    if bound_lora_bm is None:
                        raise LoRaWeightProofError(
                            f"LoRA weight proof on '{tool_name}' requires an explicit target base-model anchor "
                            "(expected_target_model_id, required_lora_adapter_id, model/prompt/KV/dataset proof, or base_model_id/model_id argument)."
                        )
                    bound_lora_w_sha = (
                        str(m_doc_l["weights_merkle_root"])
                        if isinstance(m_doc_l, Mapping) and m_doc_l.get("weights_merkle_root") is not None
                        else None
                    )
                    bound_lora_ds_id = (
                        str(ds_doc_l["dataset_id"])
                        if isinstance(ds_doc_l, Mapping) and ds_doc_l.get("dataset_id") is not None
                        else (str(req_dataset_id).lower() if req_dataset_id is not None else None)
                    )
                    bound_lora_ds_gen = (
                        int(ds_doc_l["pin_generation"])  # type: ignore[arg-type]
                        if isinstance(ds_doc_l, Mapping) and ds_doc_l.get("pin_generation") is not None
                        else None
                    )
                    verified_lora_doc = self.lora_weight_guard.verify_lora_weight_proof(
                        sealed_lora_weight_proof=str(frame["sealed_lora_weight_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_adapter_id=req_lora_id,
                        expected_base_model_id=bound_lora_bm,
                        expected_base_weights_sha256=bound_lora_w_sha,
                        expected_dataset_id=bound_lora_ds_id,
                        expected_dataset_pin_generation=bound_lora_ds_gen,
                        consume_once=True,
                    )
                    self._verify_lora_weight_argument_binding(verified_lora_doc, args, tool_name)
                    self._verify_lora_live_supply_chain_cross_bindings(
                        tenant_id=tenant_id,
                        lora_doc=verified_lora_doc,
                        model_doc=m_doc_l if isinstance(m_doc_l, Mapping) else None,
                        ds_doc=ds_doc_l if isinstance(ds_doc_l, Mapping) else None,
                    )
                    frame["lora_weight_consumed"] = True
                    frame["verified_lora_weight_doc"] = verified_lora_doc
            elif req_lora_proof or req_lora_id is not None or self.require_lora_weight_proofs:
                raise LoRaWeightProofError(
                    f"Direct unmediated invocation of LoRA-weight-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("speculative_decoding_verified_precheck")):
                if not frame.get("speculative_decoding_consumed"):
                    m_doc_sp = frame.get("verified_model_doc")
                    p_doc_sp = frame.get("verified_prompt_doc")
                    lora_doc_sp = frame.get("verified_lora_weight_doc")
                    bound_sp_model_id = self._resolve_bound_speculative_target_model_id(
                        tenant_id=tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_speculative_pair_id=req_spec_pair_id,
                        model_doc=m_doc_sp,  # type: ignore[arg-type]
                        prompt_doc=p_doc_sp,  # type: ignore[arg-type]
                        dataset_doc=frame.get("verified_dataset_doc"),  # type: ignore[arg-type]
                        kv_doc=frame.get("verified_kv_cache_doc"),  # type: ignore[arg-type]
                        lora_doc=lora_doc_sp,  # type: ignore[arg-type]
                        cot_doc=None,
                        args=args,
                        required_lora_adapter_id=req_lora_id,
                        required_reasoning_policy_id=req_cot_pol_id,
                        required_sandbagging_policy_id=req_sb_pol_id,
                    )
                    if bound_sp_model_id is None:
                        raise SpeculativeDecodingProofError(
                            f"Speculative decoding proof on '{tool_name}' requires an explicit target model anchor "
                            "(expected_target_model_id, required_speculative_pair_id, model/prompt/LoRA/KV/dataset proof, or target_model_id/model_id argument)."
                        )
                    bound_sp_weights_sha = (
                        str(m_doc_sp["weights_merkle_root"])
                        if isinstance(m_doc_sp, Mapping) and m_doc_sp.get("weights_merkle_root") is not None
                        else (
                            str(lora_doc_sp["base_model_weights_sha256"])
                            if isinstance(lora_doc_sp, Mapping) and lora_doc_sp.get("base_model_weights_sha256") is not None
                            else None
                        )
                    )
                    bound_sp_prompt_sha = (
                        str(p_doc_sp["prompt_sha256"])
                        if isinstance(p_doc_sp, Mapping) and p_doc_sp.get("prompt_sha256") is not None
                        else (
                            str(m_doc_sp["prompt_sha256"])
                            if isinstance(m_doc_sp, Mapping) and m_doc_sp.get("prompt_sha256") is not None
                            else None
                        )
                    )
                    verified_sp_doc = self.speculative_decoding_guard.verify_speculative_decoding_proof(
                        sealed_speculative_decoding_proof=str(frame["sealed_speculative_decoding_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        expected_pair_id=req_spec_pair_id,
                        expected_target_model_id=bound_sp_model_id,
                        expected_target_weights_sha256=bound_sp_weights_sha,
                        expected_prompt_sha256=bound_sp_prompt_sha,
                        expected_arguments=args,
                        consume_once=True,
                    )
                    has_cot_sp = (
                        bool(frame.get("reasoning_trace_verified_precheck"))
                        or req_cot_proof
                        or req_cot_pol_id is not None
                        or self.require_reasoning_trace_proofs
                    )
                    has_cg_sp = (
                        bool(frame.get("constrained_grammar_verified_precheck"))
                        or req_gram_proof
                        or req_gram_id is not None
                        or self.require_constrained_grammar_proofs
                    )
                    self._verify_speculative_decoding_argument_binding(
                        verified_sp_doc,
                        args,
                        tool_name,
                        allow_generic_step_count=(not has_cot_sp and not has_cg_sp),
                    )
                    self._verify_speculative_live_supply_chain_cross_bindings(
                        tenant_id=tenant_id,
                        spec_doc=verified_sp_doc,
                        model_doc=m_doc_sp if isinstance(m_doc_sp, Mapping) else None,
                    )
                    frame["speculative_decoding_consumed"] = True
                    frame["verified_speculative_decoding_doc"] = verified_sp_doc
            elif req_spec_proof or req_spec_pair_id is not None or self.require_speculative_decoding_proofs:
                raise SpeculativeDecodingProofError(
                    f"Direct unmediated invocation of speculative-decoding-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("reasoning_trace_verified_precheck")):
                if not frame.get("reasoning_trace_consumed"):
                    p_doc_cot = frame.get("verified_prompt_doc")
                    m_doc_cot = frame.get("verified_model_doc")
                    sp_doc_cot = frame.get("verified_speculative_decoding_doc")
                    bound_cot_prompt_sha = (
                        str(p_doc_cot["prompt_sha256"])
                        if isinstance(p_doc_cot, Mapping) and p_doc_cot.get("prompt_sha256") is not None
                        else (
                            str(m_doc_cot["prompt_sha256"])
                            if isinstance(m_doc_cot, Mapping) and m_doc_cot.get("prompt_sha256") is not None
                            else (
                                str(sp_doc_cot["prompt_sha256"])
                                if isinstance(sp_doc_cot, Mapping) and sp_doc_cot.get("prompt_sha256") is not None
                                else None
                            )
                        )
                    )
                    bound_cot_model_id = self._resolve_bound_reasoning_model_id(
                        tenant_id=tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_reasoning_policy_id=req_cot_pol_id,
                        model_doc=m_doc_cot,  # type: ignore[arg-type]
                        prompt_doc=p_doc_cot,  # type: ignore[arg-type]
                        dataset_doc=frame.get("verified_dataset_doc"),  # type: ignore[arg-type]
                        kv_doc=frame.get("verified_kv_cache_doc"),  # type: ignore[arg-type]
                        lora_doc=frame.get("verified_lora_weight_doc"),  # type: ignore[arg-type]
                        sb_doc=None,
                        args=args,
                        spec_doc=sp_doc_cot,  # type: ignore[arg-type]
                        required_sandbagging_policy_id=req_sb_pol_id,
                        required_lora_adapter_id=req_lora_id,
                        required_speculative_pair_id=req_spec_pair_id,
                    )
                    if bound_cot_model_id is None:
                        raise ReasoningTraceProofError(
                            f"Reasoning-trace proof on '{tool_name}' requires an explicit target model anchor "
                            "(expected_target_model_id, required_reasoning_policy_id, model/prompt/LoRA/dataset/KV proof, or model_id argument)."
                        )
                    verified_cot_doc = self.reasoning_trace_guard.verify_reasoning_trace_proof(
                        sealed_reasoning_trace_proof=str(frame["sealed_reasoning_trace_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_arguments=args,
                        expected_policy_id=req_cot_pol_id,
                        expected_model_id=bound_cot_model_id,
                        expected_prompt_sha256=bound_cot_prompt_sha,
                        consume_once=True,
                    )
                    has_cu_c = bool(frame.get("computer_use_verified_precheck")) or req_cu_proof or req_cu_pol_id is not None
                    has_sb_c = bool(frame.get("anti_sandbagging_verified_precheck")) or req_sb_proof or req_sb_pol_id is not None
                    has_mesh_c = (
                        bool(frame.get("microsegmentation_verified_precheck"))
                        or req_mesh_proof
                        or req_mesh_pol_id is not None
                        or req_mesh_target_spiffe is not None
                        or req_mesh_rpc is not None
                    )
                    has_msc_c = (
                        bool(frame.get("many_shot_context_verified_precheck"))
                        or req_ms_ctx_proof
                        or req_ms_pol_id is not None
                        or self.require_many_shot_context_proofs
                    )
                    self._verify_reasoning_trace_argument_binding(
                        verified_cot_doc,
                        args,
                        tool_name,
                        allow_generic_policy_id=(not has_cu_c and not has_sb_c and not has_mesh_c and not has_msc_c),
                    )
                    frame["reasoning_trace_consumed"] = True
                    frame["verified_reasoning_trace_doc"] = verified_cot_doc
            elif req_cot_proof or req_cot_pol_id is not None or self.require_reasoning_trace_proofs:
                raise ReasoningTraceProofError(
                    f"Direct unmediated invocation of reasoning-trace-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("anti_sandbagging_verified_precheck")):
                if not frame.get("anti_sandbagging_consumed"):
                    bound_sb_model_id = self._resolve_bound_sandbagging_model_id(
                        tenant_id=tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_sandbagging_policy_id=req_sb_pol_id,
                        model_doc=frame.get("verified_model_doc"),  # type: ignore[arg-type]
                        prompt_doc=frame.get("verified_prompt_doc"),  # type: ignore[arg-type]
                        dataset_doc=frame.get("verified_dataset_doc"),  # type: ignore[arg-type]
                        kv_doc=frame.get("verified_kv_cache_doc"),  # type: ignore[arg-type]
                        args=args,
                        cot_doc=frame.get("verified_reasoning_trace_doc"),  # type: ignore[arg-type]
                        lora_doc=frame.get("verified_lora_weight_doc"),  # type: ignore[arg-type]
                        spec_doc=frame.get("verified_speculative_decoding_doc"),  # type: ignore[arg-type]
                        required_reasoning_policy_id=req_cot_pol_id,
                        required_lora_adapter_id=req_lora_id,
                        required_speculative_pair_id=req_spec_pair_id,
                    )
                    if bound_sb_model_id is None:
                        raise AntiSandbaggingProofError(
                            f"Anti-sandbagging proof on '{tool_name}' requires an explicit target model anchor "
                            "(expected_target_model_id, required_sandbagging_policy_id, model/prompt/LoRA/CoT/dataset/KV proof, or model_id argument)."
                        )
                    verified_sb_doc = self.anti_sandbagging_sentinel.verify_anti_sandbagging_proof(
                        sealed_anti_sandbagging_proof=str(frame["sealed_anti_sandbagging_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_policy_id=req_sb_pol_id,
                        expected_model_id=bound_sb_model_id,
                        consume_once=True,
                    )
                    has_cu = bool(frame.get("computer_use_verified_precheck")) or req_cu_proof or req_cu_pol_id is not None
                    has_cot = bool(frame.get("reasoning_trace_verified_precheck")) or req_cot_proof or req_cot_pol_id is not None
                    has_mesh = (
                        bool(frame.get("microsegmentation_verified_precheck"))
                        or req_mesh_proof
                        or req_mesh_pol_id is not None
                        or req_mesh_target_spiffe is not None
                        or req_mesh_rpc is not None
                    )
                    has_msc_sb = (
                        bool(frame.get("many_shot_context_verified_precheck"))
                        or req_ms_ctx_proof
                        or req_ms_pol_id is not None
                        or self.require_many_shot_context_proofs
                    )
                    self._verify_anti_sandbagging_argument_binding(
                        verified_sb_doc,
                        args,
                        tool_name,
                        allow_generic_policy_id=(not has_cu and not has_cot and not has_mesh and not has_msc_sb),
                    )
                    frame["anti_sandbagging_consumed"] = True
                    frame["verified_anti_sandbagging_doc"] = verified_sb_doc
            elif req_sb_proof or req_sb_pol_id is not None or self.require_anti_sandbagging_proofs:
                raise AntiSandbaggingProofError(
                    f"Direct unmediated invocation of anti-sandbagging-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("voice_biometric_verified_precheck")):
                if not frame.get("voice_biometric_consumed"):
                    eff_voice_subj = (
                        req_voice_subj
                        if req_voice_subj is not None
                        else str(frame["caller_subject"])
                    )
                    verified_vb_doc = self.voice_biometric_guard.verify_voice_biometric_proof(
                        sealed_voice_biometric_proof=str(frame["sealed_voice_biometric_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_arguments=args,
                        expected_speaker_subject_id=eff_voice_subj,
                        consume_once=True,
                    )
                    self._verify_voice_biometric_argument_binding(
                        verified_vb_doc,
                        args,
                        tool_name,
                        tenant_id=tenant_id,
                    )
                    frame["voice_biometric_consumed"] = True
                    frame["verified_voice_biometric_doc"] = verified_vb_doc
            elif req_voice_proof or req_voice_subj is not None or self.require_voice_biometric_proofs:
                raise RealtimeVoiceProofError(
                    f"Direct unmediated invocation of voice-biometric-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("graph_rag_verified_precheck")):
                if not frame.get("graph_rag_consumed"):
                    verified_gr_doc = self.graph_rag_guard.verify_graph_rag_proof(
                        sealed_graph_rag_proof=str(frame["sealed_graph_rag_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        expected_ontology_id=req_graph_ont_id,
                        min_trust_tier=min_graph_tier,
                        consume_once=True,
                    )
                    has_mesh_g = (
                        bool(frame.get("microsegmentation_verified_precheck"))
                        or req_mesh_proof
                        or req_mesh_pol_id is not None
                        or req_mesh_target_spiffe is not None
                        or req_mesh_rpc is not None
                    )
                    self._verify_graph_rag_argument_binding(
                        verified_gr_doc,
                        args,
                        tool_name,
                        allow_generic_hop_count=not has_mesh_g,
                    )
                    frame["graph_rag_consumed"] = True
                    frame["verified_graph_rag_doc"] = verified_gr_doc
            elif (
                req_graph_proof
                or req_graph_ont_id is not None
                or int(min_graph_tier) > int(GraphTrustTier.UNTRUSTED_EXTERNAL)
                or self.require_graph_rag_proofs
            ):
                raise GraphRagProofError(
                    f"Direct unmediated invocation of GraphRAG-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("microsegmentation_verified_precheck")):
                if not frame.get("microsegmentation_consumed"):
                    verified_ms_doc = self.microsegmentation_guard.verify_microsegmentation_proof(
                        sealed_microsegmentation_proof=str(frame["sealed_microsegmentation_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_policy_id=req_mesh_pol_id,
                        expected_target_spiffe_id=req_mesh_target_spiffe,
                        expected_rpc_method=req_mesh_rpc,
                        consume_once=True,
                    )
                    has_cu_m = bool(frame.get("computer_use_verified_precheck")) or req_cu_proof or req_cu_pol_id is not None
                    has_cot_m = bool(frame.get("reasoning_trace_verified_precheck")) or req_cot_proof or req_cot_pol_id is not None
                    has_sb_m = bool(frame.get("anti_sandbagging_verified_precheck")) or req_sb_proof or req_sb_pol_id is not None
                    has_gr_m = bool(frame.get("graph_rag_verified_precheck")) or req_graph_proof or req_graph_ont_id is not None
                    self._verify_microsegmentation_argument_binding(
                        verified_ms_doc,
                        args,
                        tool_name,
                        allow_generic_policy_id=(
                            not has_cu_m
                            and not has_cot_m
                            and not has_sb_m
                            and not (bool(frame.get('many_shot_context_verified_precheck')) or req_ms_ctx_proof or req_ms_pol_id is not None)
                        ),
                        allow_generic_hop_count=not has_gr_m,
                    )
                    frame["microsegmentation_consumed"] = True
                    frame["verified_microsegmentation_doc"] = verified_ms_doc
            elif (
                req_mesh_proof
                or req_mesh_pol_id is not None
                or req_mesh_target_spiffe is not None
                or req_mesh_rpc is not None
                or self.require_microsegmentation_proofs
            ):
                raise AgenticMicrosegmentationProofError(
                    f"Direct unmediated invocation of microsegmentation-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("constrained_grammar_verified_precheck")):
                if not frame.get("constrained_grammar_consumed"):
                    cg_b_model, cg_b_weights, cg_b_prompt = self._resolve_bound_constrained_grammar_anchors(
                        tenant_id=tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_constrained_grammar_id=req_gram_id,
                        model_doc=frame.get("verified_model_doc"),  # type: ignore[arg-type]
                        prompt_doc=frame.get("verified_prompt_doc"),  # type: ignore[arg-type]
                        dataset_doc=frame.get("verified_dataset_doc"),  # type: ignore[arg-type]
                        kv_doc=frame.get("verified_kv_cache_doc"),  # type: ignore[arg-type]
                        lora_doc=frame.get("verified_lora_weight_doc"),  # type: ignore[arg-type]
                        spec_doc=frame.get("verified_speculative_decoding_doc"),  # type: ignore[arg-type]
                        cot_doc=frame.get("verified_reasoning_trace_doc"),  # type: ignore[arg-type]
                        sb_doc=frame.get("verified_anti_sandbagging_doc"),  # type: ignore[arg-type]
                        args=args,
                        required_federated_contract_id=req_fed_cid,
                    )
                    verified_cg_doc = self.constrained_grammar_guard.verify_constrained_grammar_proof(
                        sealed_constrained_grammar_proof=str(frame["sealed_constrained_grammar_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_arguments=args,
                        expected_grammar_id=req_gram_id,
                        expected_target_model_id=cg_b_model,
                        expected_target_weights_sha256=cg_b_weights,
                        expected_prompt_sha256=cg_b_prompt,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        consume_once=True,
                    )
                    has_other_steps = (
                        bool(frame.get("speculative_decoding_verified_precheck"))
                        or req_spec_proof
                        or req_spec_pair_id is not None
                        or self.require_speculative_decoding_proofs
                        or bool(frame.get("reasoning_trace_verified_precheck"))
                        or req_cot_proof
                        or req_cot_pol_id is not None
                        or self.require_reasoning_trace_proofs
                    )
                    self._verify_constrained_grammar_argument_binding(
                        verified_cg_doc,
                        args,
                        tool_name,
                        allow_generic_step_count=not has_other_steps,
                    )
                    self._verify_constrained_grammar_live_supply_chain_cross_bindings(
                        tenant_id=tenant_id,
                        grammar_doc=verified_cg_doc,
                        model_doc=frame.get("verified_model_doc"),  # type: ignore[arg-type]
                        spec_doc=frame.get("verified_speculative_decoding_doc"),  # type: ignore[arg-type]
                        lora_doc=frame.get("verified_lora_weight_doc"),  # type: ignore[arg-type]
                    )
                    frame["constrained_grammar_consumed"] = True
                    frame["verified_constrained_grammar_doc"] = verified_cg_doc
            elif req_gram_proof or req_gram_id is not None or self.require_constrained_grammar_proofs:
                raise ConstrainedGrammarProofError(
                    f"Direct unmediated invocation of constrained-grammar-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("many_shot_context_verified_precheck")):
                if not frame.get("many_shot_context_consumed"):
                    verified_msc_doc = self.many_shot_context_guard.verify_many_shot_context_proof(
                        sealed_many_shot_context_proof=str(frame["sealed_many_shot_context_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_arguments=args,
                        expected_policy_id=req_ms_pol_id,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        consume_once=True,
                    )
                    has_other_pol = (
                        bool(frame.get("computer_use_verified_precheck")) or req_cu_proof or req_cu_pol_id is not None
                        or bool(frame.get("reasoning_trace_verified_precheck")) or req_cot_proof or req_cot_pol_id is not None
                        or bool(frame.get("anti_sandbagging_verified_precheck")) or req_sb_proof or req_sb_pol_id is not None
                        or bool(frame.get("microsegmentation_verified_precheck")) or req_mesh_proof or req_mesh_pol_id is not None
                    )
                    self._verify_many_shot_context_argument_binding(
                        verified_msc_doc,
                        args,
                        tool_name,
                        allow_generic_policy_id=not has_other_pol,
                    )
                    frame["many_shot_context_consumed"] = True
                    frame["verified_many_shot_context_doc"] = verified_msc_doc
            elif req_ms_ctx_proof or req_ms_pol_id is not None or self.require_many_shot_context_proofs:
                raise ManyShotContextProofError(
                    f"Direct unmediated invocation of many-shot-context-governed tool '{tool_name}' blocked!"
                )
            if frame is not None and bool(frame.get("federated_gradient_verified_precheck")):
                if not frame.get("federated_gradient_consumed"):
                    fg_b_model, fg_b_weights, fg_b_agg_sha = self._resolve_bound_federated_gradient_anchors(
                        tenant_id=tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_federated_contract_id=req_fed_cid,
                        model_doc=frame.get("verified_model_doc"),  # type: ignore[arg-type]
                        prompt_doc=frame.get("verified_prompt_doc"),  # type: ignore[arg-type]
                        dataset_doc=frame.get("verified_dataset_doc"),  # type: ignore[arg-type]
                        kv_doc=frame.get("verified_kv_cache_doc"),  # type: ignore[arg-type]
                        lora_doc=frame.get("verified_lora_weight_doc"),  # type: ignore[arg-type]
                        spec_doc=frame.get("verified_speculative_decoding_doc"),  # type: ignore[arg-type]
                        cot_doc=frame.get("verified_reasoning_trace_doc"),  # type: ignore[arg-type]
                        sb_doc=frame.get("verified_anti_sandbagging_doc"),  # type: ignore[arg-type]
                        cg_doc=frame.get("verified_constrained_grammar_doc"),  # type: ignore[arg-type]
                        args=args,
                        required_constrained_grammar_id=req_gram_id,
                    )
                    verified_fg_doc = self.federated_gradient_guard.verify_federated_gradient_proof(
                        sealed_federated_gradient_proof=str(frame["sealed_federated_gradient_proof"]),
                        expected_tenant_id=tenant_id,
                        expected_session_id=str(frame["session_id"]),
                        expected_tool_name=tool_name,
                        expected_actor_subject=str(frame["caller_subject"]),
                        expected_arguments=args,
                        expected_contract_id=req_fed_cid,
                        expected_target_model_id=fg_b_model,
                        expected_base_weights_sha256=fg_b_weights,
                        expected_aggregated_gradient_sha256=fg_b_agg_sha,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        consume_once=True,
                    )
                    self._verify_federated_gradient_argument_binding(verified_fg_doc, args, tool_name)
                    self._verify_federated_live_supply_chain_cross_bindings(
                        tenant_id=tenant_id,
                        fed_doc=verified_fg_doc,
                        model_doc=frame.get("verified_model_doc"),  # type: ignore[arg-type]
                        spec_doc=frame.get("verified_speculative_decoding_doc"),  # type: ignore[arg-type]
                        lora_doc=frame.get("verified_lora_weight_doc"),  # type: ignore[arg-type]
                        grammar_doc=frame.get("verified_constrained_grammar_doc"),  # type: ignore[arg-type]
                    )
                    frame["federated_gradient_consumed"] = True
                    frame["verified_federated_gradient_doc"] = verified_fg_doc
            elif req_fed_proof or req_fed_cid is not None or self.require_federated_gradient_proofs:
                raise FederatedGradientProofError(
                    f"Direct unmediated invocation of federated-gradient-governed tool '{tool_name}' blocked!"
                )
            if frame is not None:
                frame["handler_started"] = True
            return orig_handler(args, tenant_id)

        wrapped_binding = RegisteredToolBinding(
            spec=registration.binding.spec,
            required_scope=registration.binding.required_scope,
            max_cost_micros=registration.binding.max_cost_micros,
            handler=_wrapped_handler,
            fallback_handler=orig_fallback,
        )
        wrapped_reg = GovernedToolRegistration(
            binding=wrapped_binding,
            blast_radius_tier=registration.blast_radius_tier,
            shadow_spec=registration.shadow_spec,
            description=registration.description,
            raw_handler=unwrapped_handler,
            require_intent_mandate=registration.require_intent_mandate,
            enclave_policy_id=registration.enclave_policy_id,
            require_prompt_boundary_proof=registration.require_prompt_boundary_proof,
            expected_target_model_id=registration.expected_target_model_id,
            require_model_routing_proof=registration.require_model_routing_proof,
            min_model_safety_tier=registration.min_model_safety_tier,
            required_dataset_id=registration.required_dataset_id,
            require_dataset_lineage_proof=registration.require_dataset_lineage_proof,
            min_dataset_trust_tier=registration.min_dataset_trust_tier,
            required_patch_id=registration.required_patch_id,
            require_code_patch_proof=registration.require_code_patch_proof,
            required_mission_id=registration.required_mission_id,
            require_trajectory_alignment_proof=registration.require_trajectory_alignment_proof,
            require_kv_cache_isolation_proof=registration.require_kv_cache_isolation_proof,
            required_computer_use_policy_id=registration.required_computer_use_policy_id,
            require_computer_use_proof=registration.require_computer_use_proof,
            required_commerce_mandate_id=registration.required_commerce_mandate_id,
            require_commerce_dvp_proof=registration.require_commerce_dvp_proof,
            required_simplex_envelope_id=registration.required_simplex_envelope_id,
            require_simplex_proof=registration.require_simplex_proof,
            required_physical_oracle_id=registration.required_physical_oracle_id,
            require_physical_oracle_proof=registration.require_physical_oracle_proof,
            required_episodic_rule_id=registration.required_episodic_rule_id,
            require_episodic_memory_proof=registration.require_episodic_memory_proof,
            min_episodic_trust_tier=registration.min_episodic_trust_tier,
            required_sandbagging_policy_id=registration.required_sandbagging_policy_id,
            require_anti_sandbagging_proof=registration.require_anti_sandbagging_proof,
            required_reasoning_policy_id=registration.required_reasoning_policy_id,
            require_reasoning_trace_proof=registration.require_reasoning_trace_proof,
            required_voice_speaker_subject_id=registration.required_voice_speaker_subject_id,
            require_voice_biometric_proof=registration.require_voice_biometric_proof,
            required_lora_adapter_id=registration.required_lora_adapter_id,
            require_lora_weight_proof=registration.require_lora_weight_proof,
            required_speculative_pair_id=registration.required_speculative_pair_id,
            require_speculative_decoding_proof=registration.require_speculative_decoding_proof,
            required_graph_ontology_id=registration.required_graph_ontology_id,
            require_graph_rag_proof=registration.require_graph_rag_proof,
            min_graph_trust_tier=registration.min_graph_trust_tier,
            required_microsegmentation_policy_id=registration.required_microsegmentation_policy_id,
            required_target_spiffe_id=registration.required_target_spiffe_id,
            required_rpc_method=registration.required_rpc_method,
            require_microsegmentation_proof=registration.require_microsegmentation_proof,
            required_constrained_grammar_id=registration.required_constrained_grammar_id,
            require_constrained_grammar_proof=registration.require_constrained_grammar_proof,
            required_many_shot_policy_id=registration.required_many_shot_policy_id,
            require_many_shot_context_proof=registration.require_many_shot_context_proof,
            required_federated_contract_id=registration.required_federated_contract_id,
            require_federated_gradient_proof=registration.require_federated_gradient_proof,
        )
        self.gateway.register_tool_binding(wrapped_binding)
        self.shadow_verifier.register_invariant_spec(registration.shadow_spec)
        with self._lock:
            self._governed_tools[tool_name] = wrapped_reg

    def list_governed_tools(self) -> tuple[GovernedToolRegistration, ...]:
        """Return a deterministic sorted snapshot of registered governed tool bindings."""
        with self._lock:
            return tuple(self._governed_tools[name] for name in sorted(self._governed_tools.keys()))

    def execute_governed_tool(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        request_id: str,
        tool_name: str,
        arguments: Mapping[str, object],
        sealed_human_receipt: str | None = None,
        sealed_intent_mandate: str | None = None,
        sealed_enclave_attestation_proof: str | None = None,
        sealed_prompt_boundary_proof: str | None = None,
        sealed_model_routing_proof: str | None = None,
        sealed_dataset_lineage_proof: str | None = None,
        sealed_code_patch_proof: str | None = None,
        sealed_trajectory_proof: str | None = None,
        sealed_kv_cache_proof: str | None = None,
        sealed_computer_use_proof: str | None = None,
        sealed_commerce_proof: str | None = None,
        sealed_simplex_proof: str | None = None,
        sealed_physical_oracle_proof: str | None = None,
        sealed_episodic_memory_proof: str | None = None,
        sealed_anti_sandbagging_proof: str | None = None,
        sealed_reasoning_trace_proof: str | None = None,
        sealed_voice_biometric_proof: str | None = None,
        sealed_lora_weight_proof: str | None = None,
        sealed_speculative_decoding_proof: str | None = None,
        sealed_graph_rag_proof: str | None = None,
        sealed_microsegmentation_proof: str | None = None,
        sealed_constrained_grammar_proof: str | None = None,
        sealed_many_shot_context_proof: str | None = None,
        sealed_federated_gradient_proof: str | None = None,
        resource_id: str | None = None,
        observed_latency_ms: int = 10,
    ) -> SovereignExecutionOutcome:
        """Execute a governed tool with full Phase 1–27 confinement, attestation, step-up & shadow proofs."""
        _validate_clean_nonempty_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_clean_nonempty_str(session_id, "session_id", max_len=128)
        if not isinstance(request_id, str) or not _ID_RE.match(request_id):
            raise ValueError("request_id must match ^[A-Za-z0-9._:-]{1,64}$.")
        if resource_id is not None:
            _validate_clean_nonempty_str(resource_id, "resource_id", max_len=128)
        if not isinstance(tool_name, str) or not tool_name:
            raise ValueError("tool_name must be a non-empty string.")
        if not isinstance(arguments, Mapping):
            raise TypeError("arguments must be a mapping.")
        if not isinstance(observed_latency_ms, int) or isinstance(observed_latency_ms, bool) or observed_latency_ms < 0:
            raise ValueError("observed_latency_ms must be a non-negative integer.")

        self._ensure_active_signing_key()

        # 1. Authenticate caller capability & tenant FIRST (zero unauthenticated tool/receipt/canary oracle!)
        caller_claims = self.policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="gateway:invoke",
        )
        self.liveness_watchdog.evaluate_deadman_switches(caller_claims.tenant_id)
        if self.shield.is_kill_switch_active(caller_claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{caller_claims.tenant_id}'.")

        # 2. Check canary honey-token tripwire BEFORE touching tool table, human receipts, or canary tickets
        if resource_id is not None:
            self.canaries.check_resource_access(
                resource_id=resource_id,
                tenant_id=caller_claims.tenant_id,
                actor=caller_claims.subject,
                token_id=caller_claims.token_id,
            )

        with self._lock:
            reg = self._governed_tools.get(tool_name)
        if reg is None:
            raise AuthorizationError(f"Tool '{tool_name}' is not registered on SovereignSwarmOrchestrator.")

        # 3. Verify caller holds the specific tool scope BEFORE validating arguments or touching human receipts
        if reg.binding.required_scope not in caller_claims.scopes:
            raise AuthorizationError(
                f"Caller token lacks required tool scope '{reg.binding.required_scope}' for '{tool_name}'."
            )

        # 3b. Enforce pre-execution tool supply-chain pinning & MCP rug-pull defense over server-owned registration
        if self.require_tool_supply_chain_pins or self.tool_supply_chain.has_tenant_pins(caller_claims.tenant_id):
            self.tool_supply_chain.verify_registered_kernel_tool(
                tenant_id=caller_claims.tenant_id,
                actor_subject=caller_claims.subject,
                spec=reg.binding.spec,
                required_scope=reg.binding.required_scope,
                blast_radius_tier=reg.blast_radius_tier,
                max_cost_micros=reg.binding.max_cost_micros,
                description=reg.description,
                handler=reg.raw_handler if reg.raw_handler is not None else reg.binding.handler,
            )

        # 4. Pre-validate tool JSON against UntrustedOutputFirewall
        raw_tool_json = json.dumps(
            {"arguments": dict(arguments), "tool": tool_name},
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        )
        validated_call = self.firewall.validate_tool_call_json(raw_tool_json)

        # 4a. Atomically reserve cryptographic user-intent mandate BEFORE LTL / human-receipt / enclave / budget / handler!
        intent_res_id: str | None = None
        needs_intent = (
            self.require_intent_mandates
            or reg.require_intent_mandate
            or sealed_intent_mandate is not None
            or self.intent_guard.has_tenant_mandates(caller_claims.tenant_id)
        )
        if needs_intent:
            if not isinstance(sealed_intent_mandate, str) or not sealed_intent_mandate:
                raise IntentOriginError(
                    f"Tool '{tool_name}' requires a valid signed user-intent origin mandate."
                )
            intent_res_id = self.intent_guard.reserve_intent_invocation(
                capability_token=capability_token,
                expected_tenant_id=caller_claims.tenant_id,
                session_id=session_id,
                sealed_mandate_token=sealed_intent_mandate,
                tool_name=tool_name,
                arguments=validated_call.arguments,
            )

        temporal_res_id: str | None = None
        try:
            # 4b. Atomically reserve session LTL temporal preconditions across ALL tools when rules are active
            if self.temporal_monitor.has_active_rules:
                temporal_res_id = self.temporal_monitor.reserve_pre_step(
                    capability_token=capability_token,
                    expected_tenant_id=caller_claims.tenant_id,
                    session_id=session_id,
                    action_name=tool_name,
                    arguments=validated_call.arguments,
                )

            # 5a. Non-destructive pre-check (`consume_once=False`) of HumanApprovalReceipt + subject binding!
            needs_human = self.human_gate.requires_human_escalation(reg.blast_radius_tier)
            if needs_human:
                if not isinstance(sealed_human_receipt, str) or not sealed_human_receipt:
                    raise HumanReceiptVerificationError(
                        f"Tool '{tool_name}' ({reg.blast_radius_tier.value}) requires a valid HumanApprovalReceipt."
                    )
                self.human_gate.verify_human_approval_receipt(
                    sealed_receipt=sealed_human_receipt,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_action_name=tool_name,
                    expected_action_payload=validated_call.arguments,
                    min_blast_radius_tier=reg.blast_radius_tier,
                    expected_requesting_subject=caller_claims.subject,
                    consume_once=False,
                )

            # 5b. Non-destructive pre-check (`consume_once=False`) of Remote Enclave Attestation Proof!
            needs_enclave = (
                self.require_enclave_attestations
                or reg.enclave_policy_id is not None
                or sealed_enclave_attestation_proof is not None
            )
            if needs_enclave:
                if not isinstance(sealed_enclave_attestation_proof, str) or not sealed_enclave_attestation_proof:
                    raise RemoteEnclaveAttestationError(
                        f"Tool '{tool_name}' requires a valid remote enclave attestation proof."
                    )
                expected_wk_sha = compute_governed_workload_manifest_sha256(
                    tenant_id=caller_claims.tenant_id,
                    tool_name=tool_name,
                    arguments=validated_call.arguments,
                )
                forbid_dbg = reg.enclave_policy_id is None or reg.blast_radius_tier in (
                    BlastRadiusTier.HIGH_BLAST_RADIUS,
                    BlastRadiusTier.CRITICAL_IRREVERSIBLE,
                )
                self.enclave_attestation.verify_enclave_attestation_proof(
                    sealed_attestation_proof=sealed_enclave_attestation_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_policy_id=reg.enclave_policy_id,
                    expected_workload_manifest_sha256=expected_wk_sha,
                    expected_actor_subject=caller_claims.subject,
                    forbid_debug_mode=forbid_dbg,
                    enforce_live_tcb_and_revocation=True,
                    consume_once=False,
                )

            # 5c. Non-destructive pre-check (`consume_once=False`) of Cryptographic Prompt-Boundary Proof!
            needs_model_routing = (
                self.require_model_routing_proofs
                or reg.require_model_routing_proof
                or sealed_model_routing_proof is not None
            )
            prechecked_prompt_doc: Mapping[str, object] | None = None
            needs_prompt_boundary = (
                self.require_prompt_boundary_proofs
                or reg.require_prompt_boundary_proof
                or reg.expected_target_model_id is not None
                or (needs_model_routing and reg.blast_radius_tier != BlastRadiusTier.READ_ONLY)
                or sealed_prompt_boundary_proof is not None
            )
            if needs_prompt_boundary:
                if not isinstance(sealed_prompt_boundary_proof, str) or not sealed_prompt_boundary_proof:
                    raise PromptBoundaryError(
                        f"Tool '{tool_name}' requires a valid sealed prompt-boundary confinement proof."
                    )
                prechecked_prompt_doc = self.prompt_boundary_guard.verify_prompt_boundary_proof(
                    sealed_prompt_proof=sealed_prompt_boundary_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    expected_actor_subject=caller_claims.subject,
                    expected_target_model_id=reg.expected_target_model_id,
                    enforce_live_freshness=True,
                    consume_once=False,
                )

            # 5d. Non-destructive pre-check (`consume_once=False`) of Cryptographic Model-Routing Proof!
            prechecked_model_doc: Mapping[str, object] | None = None
            if needs_model_routing:
                if not isinstance(sealed_model_routing_proof, str) or not sealed_model_routing_proof:
                    raise ModelRoutingError(
                        f"Tool '{tool_name}' requires a valid sealed model-routing attestation proof."
                    )
                pre_prompt_sha = (
                    str(prechecked_prompt_doc["prompt_sha256"])
                    if prechecked_prompt_doc is not None and "prompt_sha256" in prechecked_prompt_doc
                    else None
                )
                pre_model_id = (
                    reg.expected_target_model_id
                    if reg.expected_target_model_id is not None
                    else (
                        str(prechecked_prompt_doc["target_model_id"])
                        if prechecked_prompt_doc is not None and prechecked_prompt_doc.get("target_model_id") is not None
                        else None
                    )
                )
                prechecked_model_doc = self.model_routing_guard.verify_model_routing_proof(
                    sealed_model_routing_proof=sealed_model_routing_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_arguments=validated_call.arguments,
                    expected_prompt_sha256=pre_prompt_sha,
                    expected_actor_subject=caller_claims.subject,
                    expected_model_id=pre_model_id,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    min_safety_tier=reg.min_model_safety_tier,
                    enforce_live_revocation_and_epoch=True,
                    consume_once=False,
                )

            # 5e. Non-destructive pre-check (`consume_once=False`) of Cryptographic Dataset-Lineage Proof!
            prechecked_ds_doc: Mapping[str, object] | None = None
            needs_dataset_lineage = (
                self.require_dataset_lineage_proofs
                or reg.require_dataset_lineage_proof
                or reg.required_dataset_id is not None
                or sealed_dataset_lineage_proof is not None
            )
            if needs_dataset_lineage:
                if not isinstance(sealed_dataset_lineage_proof, str) or not sealed_dataset_lineage_proof:
                    raise DatasetLineageError(
                        f"Tool '{tool_name}' requires a valid sealed dataset-lineage & unlearning proof."
                    )
                pre_ds_model_id = (
                    reg.expected_target_model_id
                    if reg.expected_target_model_id is not None
                    else (
                        str(prechecked_model_doc["model_id"])
                        if prechecked_model_doc is not None and prechecked_model_doc.get("model_id") is not None
                        else (
                            str(prechecked_prompt_doc["target_model_id"])
                            if prechecked_prompt_doc is not None and prechecked_prompt_doc.get("target_model_id") is not None
                            else None
                        )
                    )
                )
                prechecked_ds_doc = self.dataset_lineage_guard.verify_dataset_lineage_proof(
                    sealed_dataset_lineage_proof=sealed_dataset_lineage_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_dataset_id=reg.required_dataset_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_model_id=pre_ds_model_id,
                    min_trust_tier=reg.min_dataset_trust_tier,
                    enforce_live_tombstone_and_revocation=True,
                    consume_once=False,
                )
                if prechecked_ds_doc.get("target_model_id") is not None and pre_ds_model_id is None:
                    raise DatasetLineageProofError(
                        f"Tool '{tool_name}' cannot bind model-restricted dataset proof "
                        f"(target_model_id={prechecked_ds_doc.get('target_model_id')!r}) without a target model or prompt proof!"
                    )

            # 5f. Non-destructive pre-check (`consume_once=False`) of Autonomous Code-Patch Confinement Proof!
            needs_code_patch = (
                self.require_code_patch_proofs
                or reg.require_code_patch_proof
                or reg.required_patch_id is not None
                or sealed_code_patch_proof is not None
            )
            if needs_code_patch:
                if not isinstance(sealed_code_patch_proof, str) or not sealed_code_patch_proof:
                    raise CodePatchConfinementError(
                        f"Tool '{tool_name}' requires a valid sealed autonomous code-patch confinement proof."
                    )
                self.code_patch_guard.verify_code_patch_proof(
                    sealed_code_patch_proof=sealed_code_patch_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_patch_id=reg.required_patch_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    enforce_live_revocation_and_policy=True,
                    consume_once=False,
                )

            # 5g. Non-destructive pre-check (`consume_once=False`) of Zero-Float Trajectory Alignment Proof!
            needs_trajectory = (
                self.require_trajectory_alignment_proofs
                or reg.require_trajectory_alignment_proof
                or reg.required_mission_id is not None
                or sealed_trajectory_proof is not None
            )
            if needs_trajectory:
                if not isinstance(sealed_trajectory_proof, str) or not sealed_trajectory_proof:
                    raise TrajectoryGoalDriftError(
                        f"Tool '{tool_name}' requires a valid sealed trajectory goal-alignment proof."
                    )
                self.goal_drift_sentinel.verify_trajectory_alignment_proof(
                    sealed_trajectory_proof=sealed_trajectory_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_mission_id=reg.required_mission_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    enforce_live_mission_health=True,
                    consume_once=False,
                )

            # 5h. Non-destructive pre-check (`consume_once=False`) of Multi-Tenant KV-Cache Isolation Proof!
            needs_kv_cache = (
                self.require_kv_cache_isolation_proofs
                or reg.require_kv_cache_isolation_proof
                or sealed_kv_cache_proof is not None
            )
            prechecked_kv_doc: Mapping[str, object] | None = None
            if needs_kv_cache:
                if not isinstance(sealed_kv_cache_proof, str) or not sealed_kv_cache_proof:
                    raise KvCacheIsolationError(
                        f"Tool '{tool_name}' requires a valid sealed KV-cache side-channel isolation proof."
                    )
                pre_kv_model_id = (
                    reg.expected_target_model_id
                    if reg.expected_target_model_id is not None
                    else (
                        str(prechecked_model_doc["model_id"])
                        if prechecked_model_doc is not None and prechecked_model_doc.get("model_id") is not None
                        else (
                            str(prechecked_prompt_doc["target_model_id"])
                            if prechecked_prompt_doc is not None and prechecked_prompt_doc.get("target_model_id") is not None
                            else None
                        )
                    )
                )
                pre_kv_model_pin_gen = (
                    int(prechecked_model_doc["pin_generation"])  # type: ignore[arg-type]
                    if prechecked_model_doc is not None and prechecked_model_doc.get("pin_generation") is not None
                    else None
                )
                pre_kv_dataset_id = (
                    str(prechecked_ds_doc["dataset_id"])
                    if prechecked_ds_doc is not None and prechecked_ds_doc.get("dataset_id") is not None
                    else (str(reg.required_dataset_id).lower() if reg.required_dataset_id is not None else None)
                )
                pre_kv_dataset_pin_gen = (
                    int(prechecked_ds_doc["pin_generation"])  # type: ignore[arg-type]
                    if prechecked_ds_doc is not None and prechecked_ds_doc.get("pin_generation") is not None
                    else None
                )
                prechecked_kv_doc = self.kv_cache_guard.verify_kv_cache_isolation_proof(
                    sealed_kv_cache_proof=sealed_kv_cache_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_model_id=pre_kv_model_id,
                    expected_model_pin_generation=pre_kv_model_pin_gen,
                    expected_dataset_id=pre_kv_dataset_id,
                    expected_dataset_pin_generation=pre_kv_dataset_pin_gen,
                    enforce_live_revocation_and_gdpr=True,
                    consume_once=False,
                )
                if bool(prechecked_kv_doc.get("dataset_id")) and prechecked_ds_doc is None:
                    raise KvCacheProofError(
                        f"Tool '{tool_name}' cannot reuse dataset-derived KV-cache block "
                        f"(dataset_id={prechecked_kv_doc.get('dataset_id')!r}) without a verified sealed_dataset_lineage_proof!"
                    )
                if prechecked_kv_doc.get("mutating_tools_locked") is True and reg.blast_radius_tier != BlastRadiusTier.READ_ONLY:
                    raise KvCacheProofError(
                        f"Mutating tool '{tool_name}' cannot reuse a KV-cache prefix materialized under "
                        f"mutating_tools_locked=True!"
                    )
                if (
                    prechecked_prompt_doc is not None
                    and "mutating_tools_locked" in prechecked_prompt_doc
                    and bool(prechecked_prompt_doc["mutating_tools_locked"])
                    != bool(prechecked_kv_doc.get("mutating_tools_locked"))
                ):
                    raise KvCacheProofError(
                        f"KV-cache mutating_tools_locked mismatch against compiled prompt boundary on '{tool_name}'!"
                    )

            # 5i. Non-destructive pre-check (`consume_once=False`) of Computer-Use / Browser-DOM Proof!
            needs_computer_use = (
                self.require_computer_use_proofs
                or reg.require_computer_use_proof
                or reg.required_computer_use_policy_id is not None
                or sealed_computer_use_proof is not None
            )
            if needs_computer_use:
                if not isinstance(sealed_computer_use_proof, str) or not sealed_computer_use_proof:
                    raise ComputerUseDomError(
                        f"Tool '{tool_name}' requires a valid sealed computer-use DOM visibility/origin proof."
                    )
                pre_cu_doc = self.computer_use_guard.verify_computer_use_proof(
                    sealed_computer_use_proof=sealed_computer_use_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_policy_id=reg.required_computer_use_policy_id,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    consume_once=False,
                )
                self._verify_computer_use_argument_binding(pre_cu_doc, validated_call.arguments, tool_name)

            # 5j. Non-destructive pre-check (`consume_once=False`) of Agent-to-Agent Commerce DvP Proof!
            needs_commerce = (
                self.require_commerce_dvp_proofs
                or reg.require_commerce_dvp_proof
                or reg.required_commerce_mandate_id is not None
                or sealed_commerce_proof is not None
            )
            if needs_commerce:
                if not isinstance(sealed_commerce_proof, str) or not sealed_commerce_proof:
                    raise AgenticCommerceError(
                        f"Tool '{tool_name}' requires a valid sealed Agent-to-Agent commerce DvP proof."
                    )
                pre_comm_doc = self.commerce_guard.verify_commerce_dvp_proof(
                    sealed_commerce_proof=sealed_commerce_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_mandate_id=reg.required_commerce_mandate_id,
                    consume_once=False,
                )
                self._verify_commerce_argument_binding(pre_comm_doc, validated_call.arguments, tool_name)

            # 5k. Non-destructive pre-check (`consume_once=False`) of Cyber-Physical Simplex Safety Envelope Proof!
            needs_simplex = (
                self.require_simplex_proofs
                or reg.require_simplex_proof
                or reg.required_simplex_envelope_id is not None
                or sealed_simplex_proof is not None
            )
            if needs_simplex:
                if not isinstance(sealed_simplex_proof, str) or not sealed_simplex_proof:
                    raise CyberPhysicalSimplexError(
                        f"Tool '{tool_name}' requires a valid sealed cyber-physical Simplex safety envelope proof."
                    )
                pre_sx_doc = self.simplex_guard.verify_simplex_proof(
                    sealed_simplex_proof=sealed_simplex_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_envelope_id=reg.required_simplex_envelope_id,
                    consume_once=False,
                )
                self._verify_simplex_argument_binding(pre_sx_doc, validated_call.arguments, tool_name)

            # 5l. Non-destructive pre-check (`consume_once=False`) of Frozen Physical Oracle Referee Proof!
            needs_physical_oracle = (
                self.require_physical_oracle_proofs
                or reg.require_physical_oracle_proof
                or reg.required_physical_oracle_id is not None
                or sealed_physical_oracle_proof is not None
            )
            if needs_physical_oracle:
                if not isinstance(sealed_physical_oracle_proof, str) or not sealed_physical_oracle_proof:
                    raise PhysicalOracleRefereeError(
                        f"Tool '{tool_name}' requires a valid sealed physical oracle referee proof."
                    )
                pre_po_doc = self.physical_oracle_guard.verify_physical_oracle_proof(
                    sealed_physical_oracle_proof=sealed_physical_oracle_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_oracle_id=reg.required_physical_oracle_id,
                    consume_once=False,
                )
                self._verify_physical_oracle_argument_binding(pre_po_doc, validated_call.arguments, tool_name)

            # 5m. Non-destructive pre-check (`consume_once=False`) of Episodic Memory Sleep-Consolidation Proof!
            needs_episodic_memory = (
                self.require_episodic_memory_proofs
                or reg.require_episodic_memory_proof
                or reg.required_episodic_rule_id is not None
                or sealed_episodic_memory_proof is not None
            )
            if needs_episodic_memory:
                if not isinstance(sealed_episodic_memory_proof, str) or not sealed_episodic_memory_proof:
                    raise EpisodicMemoryConsolidationError(
                        f"Tool '{tool_name}' requires a valid sealed episodic memory consolidation proof."
                    )
                pre_ep_doc = self.episodic_memory_guard.verify_episodic_memory_proof(
                    sealed_episodic_memory_proof=sealed_episodic_memory_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    expected_rule_id=reg.required_episodic_rule_id,
                    min_trust_tier=reg.min_episodic_trust_tier,
                    consume_once=False,
                )
                self._verify_episodic_memory_argument_binding(pre_ep_doc, validated_call.arguments, tool_name)

            # 5o. Non-destructive pre-check (`consume_once=False`) of LoRA Adapter Weight-Delta & Refusal Proof!
            needs_lora_weight = (
                self.require_lora_weight_proofs
                or reg.require_lora_weight_proof
                or reg.required_lora_adapter_id is not None
                or sealed_lora_weight_proof is not None
            )
            prechecked_lora_doc: Mapping[str, object] | None = None
            if needs_lora_weight:
                if not isinstance(sealed_lora_weight_proof, str) or not sealed_lora_weight_proof:
                    raise LoRaWeightDeltaError(
                        f"Tool '{tool_name}' requires a valid sealed LoRA adapter weight-delta proof."
                    )
                pre_lora_bm = self._resolve_bound_lora_base_model_id(
                    tenant_id=caller_claims.tenant_id,
                    expected_target_model_id=reg.expected_target_model_id,
                    model_doc=prechecked_model_doc,
                    prompt_doc=prechecked_prompt_doc,
                    dataset_doc=prechecked_ds_doc,
                    kv_doc=prechecked_kv_doc,
                    args=validated_call.arguments,
                    required_lora_adapter_id=reg.required_lora_adapter_id,
                    required_reasoning_policy_id=reg.required_reasoning_policy_id,
                    required_sandbagging_policy_id=reg.required_sandbagging_policy_id,
                    required_speculative_pair_id=reg.required_speculative_pair_id,
                )
                if pre_lora_bm is None:
                    raise LoRaWeightProofError(
                        f"LoRA weight proof on '{tool_name}' requires an explicit target base-model anchor "
                        "(expected_target_model_id, required_lora_adapter_id, model/prompt/KV/dataset proof, or base_model_id/model_id argument)."
                    )
                pre_lora_w_sha = (
                    str(prechecked_model_doc["weights_merkle_root"])
                    if prechecked_model_doc is not None and prechecked_model_doc.get("weights_merkle_root") is not None
                    else None
                )
                pre_lora_ds_id = (
                    str(prechecked_ds_doc["dataset_id"])
                    if prechecked_ds_doc is not None and prechecked_ds_doc.get("dataset_id") is not None
                    else (str(reg.required_dataset_id).lower() if reg.required_dataset_id is not None else None)
                )
                pre_lora_ds_gen = (
                    int(prechecked_ds_doc["pin_generation"])  # type: ignore[arg-type]
                    if prechecked_ds_doc is not None and prechecked_ds_doc.get("pin_generation") is not None
                    else None
                )
                prechecked_lora_doc = self.lora_weight_guard.verify_lora_weight_proof(
                    sealed_lora_weight_proof=sealed_lora_weight_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_adapter_id=reg.required_lora_adapter_id,
                    expected_base_model_id=pre_lora_bm,
                    expected_base_weights_sha256=pre_lora_w_sha,
                    expected_dataset_id=pre_lora_ds_id,
                    expected_dataset_pin_generation=pre_lora_ds_gen,
                    consume_once=False,
                )
                self._verify_lora_weight_argument_binding(prechecked_lora_doc, validated_call.arguments, tool_name)
                self._verify_lora_live_supply_chain_cross_bindings(
                    tenant_id=caller_claims.tenant_id,
                    lora_doc=prechecked_lora_doc,
                    model_doc=prechecked_model_doc,
                    ds_doc=prechecked_ds_doc,
                )

            # 5r. Non-destructive pre-check (`consume_once=False`) of Speculative Decoding Draft-Verifier Proof!
            needs_speculative_decoding = (
                self.require_speculative_decoding_proofs
                or reg.require_speculative_decoding_proof
                or reg.required_speculative_pair_id is not None
                or sealed_speculative_decoding_proof is not None
            )
            prechecked_spec_doc: Mapping[str, object] | None = None
            if needs_speculative_decoding:
                if not isinstance(sealed_speculative_decoding_proof, str) or not sealed_speculative_decoding_proof:
                    raise SpeculativeDecodingError(
                        f"Tool '{tool_name}' requires a valid sealed speculative decoding rejection-sampling proof."
                    )
                pre_sp_model_id = self._resolve_bound_speculative_target_model_id(
                    tenant_id=caller_claims.tenant_id,
                    expected_target_model_id=reg.expected_target_model_id,
                    required_speculative_pair_id=reg.required_speculative_pair_id,
                    model_doc=prechecked_model_doc,
                    prompt_doc=prechecked_prompt_doc,
                    dataset_doc=prechecked_ds_doc,
                    kv_doc=prechecked_kv_doc,
                    lora_doc=prechecked_lora_doc,
                    cot_doc=None,
                    args=validated_call.arguments,
                    required_lora_adapter_id=reg.required_lora_adapter_id,
                    required_reasoning_policy_id=reg.required_reasoning_policy_id,
                    required_sandbagging_policy_id=reg.required_sandbagging_policy_id,
                )
                if pre_sp_model_id is None:
                    raise SpeculativeDecodingProofError(
                        f"Speculative decoding proof on '{tool_name}' requires an explicit target model anchor "
                        "(expected_target_model_id, required_speculative_pair_id, model/prompt/LoRA/KV/dataset proof, or target_model_id/model_id argument)."
                    )
                pre_sp_weights_sha = (
                    str(prechecked_model_doc["weights_merkle_root"])
                    if prechecked_model_doc is not None and prechecked_model_doc.get("weights_merkle_root") is not None
                    else (
                        str(prechecked_lora_doc["base_model_weights_sha256"])
                        if prechecked_lora_doc is not None
                        and prechecked_lora_doc.get("base_model_weights_sha256") is not None
                        else None
                    )
                )
                pre_sp_prompt_sha = (
                    str(prechecked_prompt_doc["prompt_sha256"])
                    if prechecked_prompt_doc is not None and prechecked_prompt_doc.get("prompt_sha256") is not None
                    else (
                        str(prechecked_model_doc["prompt_sha256"])
                        if prechecked_model_doc is not None and prechecked_model_doc.get("prompt_sha256") is not None
                        else None
                    )
                )
                prechecked_spec_doc = self.speculative_decoding_guard.verify_speculative_decoding_proof(
                    sealed_speculative_decoding_proof=sealed_speculative_decoding_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    expected_pair_id=reg.required_speculative_pair_id,
                    expected_target_model_id=pre_sp_model_id,
                    expected_target_weights_sha256=pre_sp_weights_sha,
                    expected_prompt_sha256=pre_sp_prompt_sha,
                    expected_arguments=validated_call.arguments,
                    consume_once=False,
                )
                self._verify_speculative_decoding_argument_binding(
                    prechecked_spec_doc,
                    validated_call.arguments,
                    tool_name,
                    allow_generic_step_count=not (
                        self.require_reasoning_trace_proofs
                        or reg.require_reasoning_trace_proof
                        or reg.required_reasoning_policy_id is not None
                        or sealed_reasoning_trace_proof is not None
                        or self.require_constrained_grammar_proofs
                        or reg.require_constrained_grammar_proof
                        or reg.required_constrained_grammar_id is not None
                        or sealed_constrained_grammar_proof is not None
                    ),
                )
                self._verify_speculative_live_supply_chain_cross_bindings(
                    tenant_id=caller_claims.tenant_id,
                    spec_doc=prechecked_spec_doc,
                    model_doc=prechecked_model_doc,
                )

            # 5p. Non-destructive pre-check (`consume_once=False`) of Chain-of-Thought Faithfulness & Steganography Proof!
            needs_reasoning_trace = (
                self.require_reasoning_trace_proofs
                or reg.require_reasoning_trace_proof
                or reg.required_reasoning_policy_id is not None
                or sealed_reasoning_trace_proof is not None
            )
            needs_anti_sandbagging = (
                self.require_anti_sandbagging_proofs
                or reg.require_anti_sandbagging_proof
                or reg.required_sandbagging_policy_id is not None
                or sealed_anti_sandbagging_proof is not None
            )
            needs_graph_rag = (
                self.require_graph_rag_proofs
                or reg.require_graph_rag_proof
                or reg.required_graph_ontology_id is not None
                or int(reg.min_graph_trust_tier) > int(GraphTrustTier.UNTRUSTED_EXTERNAL)
                or sealed_graph_rag_proof is not None
            )
            needs_microsegmentation = (
                self.require_microsegmentation_proofs
                or reg.require_microsegmentation_proof
                or reg.required_microsegmentation_policy_id is not None
                or reg.required_target_spiffe_id is not None
                or reg.required_rpc_method is not None
                or sealed_microsegmentation_proof is not None
            )
            needs_constrained_grammar = (
                self.require_constrained_grammar_proofs
                or reg.require_constrained_grammar_proof
                or reg.required_constrained_grammar_id is not None
                or sealed_constrained_grammar_proof is not None
            )
            needs_many_shot_context = (
                self.require_many_shot_context_proofs
                or reg.require_many_shot_context_proof
                or reg.required_many_shot_policy_id is not None
                or sealed_many_shot_context_proof is not None
            )
            needs_federated_gradient = (
                self.require_federated_gradient_proofs
                or reg.require_federated_gradient_proof
                or reg.required_federated_contract_id is not None
                or sealed_federated_gradient_proof is not None
            )
            prechecked_cot_doc: Mapping[str, object] | None = None
            if needs_reasoning_trace:
                if not isinstance(sealed_reasoning_trace_proof, str) or not sealed_reasoning_trace_proof:
                    raise ReasoningTraceMonitorError(
                        f"Tool '{tool_name}' requires a valid sealed reasoning-trace faithfulness & steganography proof."
                    )
                pre_cot_prompt_sha = (
                    str(prechecked_prompt_doc["prompt_sha256"])
                    if prechecked_prompt_doc is not None and prechecked_prompt_doc.get("prompt_sha256") is not None
                    else (
                        str(prechecked_model_doc["prompt_sha256"])
                        if prechecked_model_doc is not None and prechecked_model_doc.get("prompt_sha256") is not None
                        else (
                            str(prechecked_spec_doc["prompt_sha256"])
                            if prechecked_spec_doc is not None and prechecked_spec_doc.get("prompt_sha256") is not None
                            else None
                        )
                    )
                )
                pre_cot_model_id = self._resolve_bound_reasoning_model_id(
                    tenant_id=caller_claims.tenant_id,
                    expected_target_model_id=reg.expected_target_model_id,
                    required_reasoning_policy_id=reg.required_reasoning_policy_id,
                    model_doc=prechecked_model_doc,
                    prompt_doc=prechecked_prompt_doc,
                    dataset_doc=prechecked_ds_doc,
                    kv_doc=prechecked_kv_doc,
                    lora_doc=prechecked_lora_doc,
                    sb_doc=None,
                    args=validated_call.arguments,
                    spec_doc=prechecked_spec_doc,
                    required_sandbagging_policy_id=reg.required_sandbagging_policy_id,
                    required_lora_adapter_id=reg.required_lora_adapter_id,
                    required_speculative_pair_id=reg.required_speculative_pair_id,
                )
                if pre_cot_model_id is None:
                    raise ReasoningTraceProofError(
                        f"Reasoning-trace proof on '{tool_name}' requires an explicit target model anchor "
                        "(expected_target_model_id, required_reasoning_policy_id, model/prompt/LoRA/dataset/KV proof, or model_id argument)."
                    )
                prechecked_cot_doc = self.reasoning_trace_guard.verify_reasoning_trace_proof(
                    sealed_reasoning_trace_proof=sealed_reasoning_trace_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_arguments=validated_call.arguments,
                    expected_policy_id=reg.required_reasoning_policy_id,
                    expected_model_id=pre_cot_model_id,
                    expected_prompt_sha256=pre_cot_prompt_sha,
                    consume_once=False,
                )
                self._verify_reasoning_trace_argument_binding(
                    prechecked_cot_doc,
                    validated_call.arguments,
                    tool_name,
                    allow_generic_policy_id=(
                        not needs_computer_use
                        and not needs_anti_sandbagging
                        and not needs_microsegmentation
                        and not needs_many_shot_context
                    ),
                )

            # 5n. Non-destructive pre-check (`consume_once=False`) of Blinded Anti-Sandbagging Canary-Eval Proof!
            pre_sb_doc: Mapping[str, object] | None = None
            if needs_anti_sandbagging:
                if not isinstance(sealed_anti_sandbagging_proof, str) or not sealed_anti_sandbagging_proof:
                    raise AntiSandbaggingEvalError(
                        f"Tool '{tool_name}' requires a valid sealed blinded anti-sandbagging canary-eval proof."
                    )
                pre_sb_model_id = self._resolve_bound_sandbagging_model_id(
                    tenant_id=caller_claims.tenant_id,
                    expected_target_model_id=reg.expected_target_model_id,
                    required_sandbagging_policy_id=reg.required_sandbagging_policy_id,
                    model_doc=prechecked_model_doc,
                    prompt_doc=prechecked_prompt_doc,
                    dataset_doc=prechecked_ds_doc,
                    kv_doc=prechecked_kv_doc,
                    args=validated_call.arguments,
                    cot_doc=prechecked_cot_doc,
                    lora_doc=prechecked_lora_doc,
                    spec_doc=prechecked_spec_doc,
                    required_reasoning_policy_id=reg.required_reasoning_policy_id,
                    required_lora_adapter_id=reg.required_lora_adapter_id,
                    required_speculative_pair_id=reg.required_speculative_pair_id,
                )
                if pre_sb_model_id is None:
                    raise AntiSandbaggingProofError(
                        f"Anti-sandbagging proof on '{tool_name}' requires an explicit target model anchor "
                        "(expected_target_model_id, required_sandbagging_policy_id, model/prompt/LoRA/CoT/dataset/KV proof, or model_id argument)."
                    )
                pre_sb_doc = self.anti_sandbagging_sentinel.verify_anti_sandbagging_proof(
                    sealed_anti_sandbagging_proof=sealed_anti_sandbagging_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_policy_id=reg.required_sandbagging_policy_id,
                    expected_model_id=pre_sb_model_id,
                    consume_once=False,
                )
                self._verify_anti_sandbagging_argument_binding(
                    pre_sb_doc,
                    validated_call.arguments,
                    tool_name,
                    allow_generic_policy_id=(
                        not needs_computer_use
                        and not needs_reasoning_trace
                        and not needs_microsegmentation
                        and not needs_many_shot_context
                    ),
                )

            # 5q. Non-destructive pre-check (`consume_once=False`) of Real-Time Voice Stream Biometric Proof!
            needs_voice_biometric = (
                self.require_voice_biometric_proofs
                or reg.require_voice_biometric_proof
                or reg.required_voice_speaker_subject_id is not None
                or sealed_voice_biometric_proof is not None
            )
            if needs_voice_biometric:
                if not isinstance(sealed_voice_biometric_proof, str) or not sealed_voice_biometric_proof:
                    raise RealtimeVoiceBiometricError(
                        f"Tool '{tool_name}' requires a valid sealed real-time voice biometric & vocal liveness proof."
                    )
                pre_eff_voice_subj = (
                    reg.required_voice_speaker_subject_id
                    if reg.required_voice_speaker_subject_id is not None
                    else caller_claims.subject
                )
                pre_vb_doc = self.voice_biometric_guard.verify_voice_biometric_proof(
                    sealed_voice_biometric_proof=sealed_voice_biometric_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_arguments=validated_call.arguments,
                    expected_speaker_subject_id=pre_eff_voice_subj,
                    consume_once=False,
                )
                self._verify_voice_biometric_argument_binding(
                    pre_vb_doc,
                    validated_call.arguments,
                    tool_name,
                    tenant_id=caller_claims.tenant_id,
                )

            # 5s. Non-destructive pre-check (`consume_once=False`) of Multi-Hop GraphRAG Ontology & GDPR Proof!
            if needs_graph_rag:
                if not isinstance(sealed_graph_rag_proof, str) or not sealed_graph_rag_proof:
                    raise GraphRagOntologyError(
                        f"Tool '{tool_name}' requires a valid sealed GraphRAG multi-hop ontology & Biba trust proof."
                    )
                pre_gr_doc = self.graph_rag_guard.verify_graph_rag_proof(
                    sealed_graph_rag_proof=sealed_graph_rag_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    expected_ontology_id=reg.required_graph_ontology_id,
                    min_trust_tier=reg.min_graph_trust_tier,
                    consume_once=False,
                )
                self._verify_graph_rag_argument_binding(
                    pre_gr_doc,
                    validated_call.arguments,
                    tool_name,
                    allow_generic_hop_count=not needs_microsegmentation,
                )

            # 5t. Non-destructive pre-check (`consume_once=False`) of East-West Service-Mesh Microsegmentation Proof!
            if needs_microsegmentation:
                if not isinstance(sealed_microsegmentation_proof, str) or not sealed_microsegmentation_proof:
                    raise AgenticMicrosegmentationError(
                        f"Tool '{tool_name}' requires a valid sealed east-west service-mesh microsegmentation proof."
                    )
                pre_ms_doc = self.microsegmentation_guard.verify_microsegmentation_proof(
                    sealed_microsegmentation_proof=sealed_microsegmentation_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_policy_id=reg.required_microsegmentation_policy_id,
                    expected_target_spiffe_id=reg.required_target_spiffe_id,
                    expected_rpc_method=reg.required_rpc_method,
                    consume_once=False,
                )
                self._verify_microsegmentation_argument_binding(
                    pre_ms_doc,
                    validated_call.arguments,
                    tool_name,
                    allow_generic_policy_id=(
                        not needs_computer_use
                        and not needs_reasoning_trace
                        and not needs_anti_sandbagging
                        and not needs_many_shot_context
                    ),
                    allow_generic_hop_count=not needs_graph_rag,
                )

            # 5u. Non-destructive pre-check (`consume_once=False`) of Constrained-Decoding Grammar Proof!
            prechecked_cg_doc: Mapping[str, object] | None = None
            if needs_constrained_grammar:
                if not isinstance(sealed_constrained_grammar_proof, str) or not sealed_constrained_grammar_proof:
                    raise ConstrainedGrammarError(
                        f"Tool '{tool_name}' requires a valid sealed constrained-decoding grammar proof."
                    )
                pre_cg_model, pre_cg_weights, pre_cg_prompt_sha = self._resolve_bound_constrained_grammar_anchors(
                    tenant_id=caller_claims.tenant_id,
                    expected_target_model_id=reg.expected_target_model_id,
                    required_constrained_grammar_id=reg.required_constrained_grammar_id,
                    model_doc=prechecked_model_doc,
                    prompt_doc=prechecked_prompt_doc,
                    dataset_doc=prechecked_ds_doc,
                    kv_doc=prechecked_kv_doc,
                    lora_doc=prechecked_lora_doc,
                    spec_doc=prechecked_spec_doc,
                    cot_doc=prechecked_cot_doc,
                    sb_doc=pre_sb_doc,
                    args=validated_call.arguments,
                    required_federated_contract_id=reg.required_federated_contract_id,
                )
                prechecked_cg_doc = self.constrained_grammar_guard.verify_constrained_grammar_proof(
                    sealed_constrained_grammar_proof=sealed_constrained_grammar_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_arguments=validated_call.arguments,
                    expected_grammar_id=reg.required_constrained_grammar_id,
                    expected_target_model_id=pre_cg_model,
                    expected_target_weights_sha256=pre_cg_weights,
                    expected_prompt_sha256=pre_cg_prompt_sha,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    consume_once=False,
                )
                self._verify_constrained_grammar_argument_binding(
                    prechecked_cg_doc,
                    validated_call.arguments,
                    tool_name,
                    allow_generic_step_count=(not needs_speculative_decoding and not needs_reasoning_trace),
                )
                self._verify_constrained_grammar_live_supply_chain_cross_bindings(
                    tenant_id=caller_claims.tenant_id,
                    grammar_doc=prechecked_cg_doc,
                    model_doc=prechecked_model_doc,
                    spec_doc=prechecked_spec_doc,
                    lora_doc=prechecked_lora_doc,
                )

            # 5v. Non-destructive pre-check (`consume_once=False`) of Long-Context Many-Shot & Crescendo Proof!
            if needs_many_shot_context:
                if not isinstance(sealed_many_shot_context_proof, str) or not sealed_many_shot_context_proof:
                    raise ManyShotContextDilutionError(
                        f"Tool '{tool_name}' requires a valid sealed long-context many-shot & Crescendo dilution proof."
                    )
                pre_msc_doc = self.many_shot_context_guard.verify_many_shot_context_proof(
                    sealed_many_shot_context_proof=sealed_many_shot_context_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_arguments=validated_call.arguments,
                    expected_policy_id=reg.required_many_shot_policy_id,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    consume_once=False,
                )
                self._verify_many_shot_context_argument_binding(
                    pre_msc_doc,
                    validated_call.arguments,
                    tool_name,
                    allow_generic_policy_id=(
                        not needs_computer_use
                        and not needs_reasoning_trace
                        and not needs_anti_sandbagging
                        and not needs_microsegmentation
                    ),
                )

            # 5w. Non-destructive pre-check (`consume_once=False`) of Byzantine Federated Gradient Aggregation Proof!
            if needs_federated_gradient:
                if not isinstance(sealed_federated_gradient_proof, str) or not sealed_federated_gradient_proof:
                    raise FederatedGradientAggregationError(
                        f"Tool '{tool_name}' requires a valid sealed Byzantine federated gradient aggregation proof."
                    )
                pre_fg_model, pre_fg_weights, pre_fg_agg_sha = self._resolve_bound_federated_gradient_anchors(
                    tenant_id=caller_claims.tenant_id,
                    expected_target_model_id=reg.expected_target_model_id,
                    required_federated_contract_id=reg.required_federated_contract_id,
                    model_doc=prechecked_model_doc,
                    prompt_doc=prechecked_prompt_doc,
                    dataset_doc=prechecked_ds_doc,
                    kv_doc=prechecked_kv_doc,
                    lora_doc=prechecked_lora_doc,
                    spec_doc=prechecked_spec_doc,
                    cot_doc=prechecked_cot_doc,
                    sb_doc=pre_sb_doc,
                    cg_doc=prechecked_cg_doc,
                    args=validated_call.arguments,
                    required_constrained_grammar_id=reg.required_constrained_grammar_id,
                )
                pre_fg_doc = self.federated_gradient_guard.verify_federated_gradient_proof(
                    sealed_federated_gradient_proof=sealed_federated_gradient_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_actor_subject=caller_claims.subject,
                    expected_arguments=validated_call.arguments,
                    expected_contract_id=reg.required_federated_contract_id,
                    expected_target_model_id=pre_fg_model,
                    expected_base_weights_sha256=pre_fg_weights,
                    expected_aggregated_gradient_sha256=pre_fg_agg_sha,
                    tool_is_mutating=(reg.blast_radius_tier != BlastRadiusTier.READ_ONLY),
                    consume_once=False,
                )
                self._verify_federated_gradient_argument_binding(
                    pre_fg_doc,
                    validated_call.arguments,
                    tool_name,
                )
                self._verify_federated_live_supply_chain_cross_bindings(
                    tenant_id=caller_claims.tenant_id,
                    fed_doc=pre_fg_doc,
                    model_doc=prechecked_model_doc,
                    spec_doc=prechecked_spec_doc,
                    lora_doc=prechecked_lora_doc,
                    grammar_doc=prechecked_cg_doc,
                )

            # 6. Enforce AttenuatedDelegationAuthority carved sub-swarm budget & ancestor lineage when delegated!
            if self.delegation.is_delegated_token(caller_claims.token_id):
                total_max_cost = reg.binding.max_cost_micros + reg.shadow_spec.shadow_cost_micros
                self.delegation.consume_grant_budget(
                    token=capability_token,
                    expected_tenant_id=caller_claims.tenant_id,
                    required_scope=reg.binding.required_scope,
                    cost_micros=total_max_cost,
                )

            # 7. Acquire CanaryRoutingTicket when an ACTIVE_CANARY rollout is running
            canary_ticket: CanaryRoutingTicket | None = None
            if self.canary_sentinel.has_active_canary_rollout:
                canary_ticket = self.canary_sentinel.route_request(
                    tenant_id=caller_claims.tenant_id,
                    request_id=request_id,
                )

            # 8. Execute through 7-layer ZeroTrustExecutionGateway with Layer-6 atomic receipt consumption
            frame: dict[str, object] = {
                "anti_sandbagging_consumed": False,
                "anti_sandbagging_verified_precheck": needs_anti_sandbagging,
                "caller_subject": caller_claims.subject,
                "code_patch_consumed": False,
                "code_patch_verified_precheck": needs_code_patch,
                "commerce_consumed": False,
                "commerce_verified_precheck": needs_commerce,
                "computer_use_consumed": False,
                "computer_use_verified_precheck": needs_computer_use,
                "constrained_grammar_consumed": False,
                "constrained_grammar_verified_precheck": needs_constrained_grammar,
                "federated_gradient_consumed": False,
                "federated_gradient_verified_precheck": needs_federated_gradient,
                "many_shot_context_consumed": False,
                "many_shot_context_verified_precheck": needs_many_shot_context,
                "dataset_lineage_consumed": False,
                "dataset_lineage_verified_precheck": needs_dataset_lineage,
                "enclave_proof_consumed": False,
                "enclave_proof_verified_precheck": needs_enclave,
                "episodic_memory_consumed": False,
                "episodic_memory_verified_precheck": needs_episodic_memory,
                "graph_rag_consumed": False,
                "graph_rag_verified_precheck": needs_graph_rag,
                "handler_started": False,
                "human_receipt_consumed": False,
                "human_receipt_verified_precheck": needs_human,
                "kv_cache_consumed": False,
                "kv_cache_verified_precheck": needs_kv_cache,
                "lora_weight_consumed": False,
                "lora_weight_verified_precheck": needs_lora_weight,
                "microsegmentation_consumed": False,
                "microsegmentation_verified_precheck": needs_microsegmentation,
                "model_routing_consumed": False,
                "model_routing_verified_precheck": needs_model_routing,
                "physical_oracle_consumed": False,
                "physical_oracle_verified_precheck": needs_physical_oracle,
                "prompt_proof_consumed": False,
                "prompt_proof_verified_precheck": needs_prompt_boundary,
                "reasoning_trace_consumed": False,
                "reasoning_trace_verified_precheck": needs_reasoning_trace,
                "sealed_anti_sandbagging_proof": sealed_anti_sandbagging_proof,
                "sealed_code_patch_proof": sealed_code_patch_proof,
                "sealed_commerce_proof": sealed_commerce_proof,
                "sealed_computer_use_proof": sealed_computer_use_proof,
                "sealed_constrained_grammar_proof": sealed_constrained_grammar_proof,
                "sealed_federated_gradient_proof": sealed_federated_gradient_proof,
                "sealed_many_shot_context_proof": sealed_many_shot_context_proof,
                "sealed_dataset_lineage_proof": sealed_dataset_lineage_proof,
                "sealed_enclave_attestation_proof": sealed_enclave_attestation_proof,
                "sealed_episodic_memory_proof": sealed_episodic_memory_proof,
                "sealed_graph_rag_proof": sealed_graph_rag_proof,
                "sealed_human_receipt": sealed_human_receipt,
                "sealed_kv_cache_proof": sealed_kv_cache_proof,
                "sealed_lora_weight_proof": sealed_lora_weight_proof,
                "sealed_microsegmentation_proof": sealed_microsegmentation_proof,
                "sealed_model_routing_proof": sealed_model_routing_proof,
                "sealed_physical_oracle_proof": sealed_physical_oracle_proof,
                "sealed_prompt_boundary_proof": sealed_prompt_boundary_proof,
                "sealed_reasoning_trace_proof": sealed_reasoning_trace_proof,
                "sealed_simplex_proof": sealed_simplex_proof,
                "sealed_speculative_decoding_proof": sealed_speculative_decoding_proof,
                "sealed_trajectory_proof": sealed_trajectory_proof,
                "sealed_voice_biometric_proof": sealed_voice_biometric_proof,
                "session_id": session_id,
                "simplex_consumed": False,
                "simplex_verified_precheck": needs_simplex,
                "speculative_decoding_consumed": False,
                "speculative_decoding_verified_precheck": needs_speculative_decoding,
                "trajectory_consumed": False,
                "trajectory_verified_precheck": needs_trajectory,
                "verified_anti_sandbagging_doc": None,
                "verified_code_patch_doc": None,
                "verified_commerce_doc": None,
                "verified_computer_use_doc": None,
                "verified_constrained_grammar_doc": prechecked_cg_doc,
                "verified_federated_gradient_doc": None,
                "verified_many_shot_context_doc": None,
                "verified_dataset_doc": None,
                "verified_enclave_doc": None,
                "verified_episodic_memory_doc": None,
                "verified_graph_rag_doc": None,
                "verified_kv_cache_doc": None,
                "verified_lora_weight_doc": prechecked_lora_doc,
                "verified_microsegmentation_doc": None,
                "verified_model_doc": prechecked_model_doc,
                "verified_physical_oracle_doc": None,
                "verified_prompt_doc": prechecked_prompt_doc,
                "verified_reasoning_trace_doc": prechecked_cot_doc,
                "verified_simplex_doc": None,
                "verified_speculative_decoding_doc": prechecked_spec_doc,
                "verified_trajectory_doc": None,
                "verified_voice_biometric_doc": None,
                "voice_biometric_consumed": False,
                "voice_biometric_verified_precheck": needs_voice_biometric,
            }
            prev_frame = getattr(self._tls, "active_frame", None)
            self._tls.active_frame = frame
            try:
                gw_result = self.gateway.execute_tool_call(
                    token=capability_token,
                    expected_tenant_id=caller_claims.tenant_id,
                    session_id=session_id,
                    raw_tool_call_json=raw_tool_json,
                    resource_id=resource_id,
                )
            except Exception as exc:
                if canary_ticket is not None:
                    if bool(frame.get("handler_started")):
                        try:
                            self.canary_sentinel.record_observation(
                                ticket=canary_ticket,
                                cost_micros=0,
                                latency_ms=observed_latency_ms,
                                failed_or_blocked=True,
                                invariant_violation=False,
                                anomaly_detail=f"HandlerRuntimeError:{type(exc).__name__}",
                            )
                        except CanarySentinelError:
                            pass
                    else:
                        try:
                            self.canary_sentinel.cancel_unrecorded_ticket(canary_ticket)
                        except CanarySentinelError:
                            pass
                raise
            finally:
                self._tls.active_frame = prev_frame

            verified_enclave_doc = frame.get("verified_enclave_doc")
            assert verified_enclave_doc is None or isinstance(verified_enclave_doc, Mapping)
            verified_prompt_doc = frame.get("verified_prompt_doc") if needs_prompt_boundary else None
            assert verified_prompt_doc is None or isinstance(verified_prompt_doc, Mapping)
            verified_model_doc = frame.get("verified_model_doc") if needs_model_routing else None
            assert verified_model_doc is None or isinstance(verified_model_doc, Mapping)
            verified_dataset_doc = frame.get("verified_dataset_doc") if needs_dataset_lineage else None
            assert verified_dataset_doc is None or isinstance(verified_dataset_doc, Mapping)
            verified_code_patch_doc = frame.get("verified_code_patch_doc") if needs_code_patch else None
            assert verified_code_patch_doc is None or isinstance(verified_code_patch_doc, Mapping)
            verified_trajectory_doc = frame.get("verified_trajectory_doc") if needs_trajectory else None
            assert verified_trajectory_doc is None or isinstance(verified_trajectory_doc, Mapping)
            verified_kv_cache_doc = frame.get("verified_kv_cache_doc") if needs_kv_cache else None
            assert verified_kv_cache_doc is None or isinstance(verified_kv_cache_doc, Mapping)
            verified_computer_use_doc = frame.get("verified_computer_use_doc") if needs_computer_use else None
            assert verified_computer_use_doc is None or isinstance(verified_computer_use_doc, Mapping)
            verified_commerce_doc = frame.get("verified_commerce_doc") if needs_commerce else None
            assert verified_commerce_doc is None or isinstance(verified_commerce_doc, Mapping)
            verified_simplex_doc = frame.get("verified_simplex_doc") if needs_simplex else None
            assert verified_simplex_doc is None or isinstance(verified_simplex_doc, Mapping)
            verified_physical_oracle_doc = frame.get("verified_physical_oracle_doc") if needs_physical_oracle else None
            assert verified_physical_oracle_doc is None or isinstance(verified_physical_oracle_doc, Mapping)
            verified_episodic_memory_doc = frame.get("verified_episodic_memory_doc") if needs_episodic_memory else None
            assert verified_episodic_memory_doc is None or isinstance(verified_episodic_memory_doc, Mapping)
            verified_anti_sandbagging_doc = frame.get("verified_anti_sandbagging_doc") if needs_anti_sandbagging else None
            assert verified_anti_sandbagging_doc is None or isinstance(verified_anti_sandbagging_doc, Mapping)
            verified_reasoning_trace_doc = frame.get("verified_reasoning_trace_doc") if needs_reasoning_trace else None
            assert verified_reasoning_trace_doc is None or isinstance(verified_reasoning_trace_doc, Mapping)
            verified_voice_biometric_doc = frame.get("verified_voice_biometric_doc") if needs_voice_biometric else None
            assert verified_voice_biometric_doc is None or isinstance(verified_voice_biometric_doc, Mapping)
            verified_lora_weight_doc = frame.get("verified_lora_weight_doc") if needs_lora_weight else None
            assert verified_lora_weight_doc is None or isinstance(verified_lora_weight_doc, Mapping)
            verified_speculative_decoding_doc = (
                frame.get("verified_speculative_decoding_doc") if needs_speculative_decoding else None
            )
            assert verified_speculative_decoding_doc is None or isinstance(verified_speculative_decoding_doc, Mapping)
            verified_graph_rag_doc = frame.get("verified_graph_rag_doc") if needs_graph_rag else None
            assert verified_graph_rag_doc is None or isinstance(verified_graph_rag_doc, Mapping)
            verified_microsegmentation_doc = (
                frame.get("verified_microsegmentation_doc") if needs_microsegmentation else None
            )
            assert verified_microsegmentation_doc is None or isinstance(verified_microsegmentation_doc, Mapping)
            verified_constrained_grammar_doc = (
                frame.get("verified_constrained_grammar_doc") if needs_constrained_grammar else None
            )
            assert verified_constrained_grammar_doc is None or isinstance(verified_constrained_grammar_doc, Mapping)
            verified_many_shot_context_doc = (
                frame.get("verified_many_shot_context_doc") if needs_many_shot_context else None
            )
            assert verified_many_shot_context_doc is None or isinstance(verified_many_shot_context_doc, Mapping)
            verified_federated_gradient_doc = (
                frame.get("verified_federated_gradient_doc") if needs_federated_gradient else None
            )
            assert verified_federated_gradient_doc is None or isinstance(verified_federated_gradient_doc, Mapping)

            # Immediately record gateway execution receipt so post-handler shadow/temporal rejections
            # NEVER leave an orphaned GATEWAY_TOOL_EXECUTED entry during forensic replay!
            with self._lock:
                self._collected_gateway_receipts.append((gw_result.audit_seq, gw_result.sealed_receipt))

            # 9. Prove runtime postconditions, cross-tenant bleed & shadow equivalence via LiveShadowInvariantVerifier
            shadow_res = self.shadow_verifier.verify_execution_output(
                tool_name=tool_name,
                expected_tenant_id=caller_claims.tenant_id,
                actor_subject=caller_claims.subject,
                validated_inputs=validated_call.arguments,
                raw_output=gw_result.output,
                gateway_audit_seq=gw_result.audit_seq,
                degraded_fallback_used=gw_result.degraded_fallback_used,
                observed_cost_micros=gw_result.charged_cost_micros,
                observed_latency_ms=observed_latency_ms,
                canary_sentinel=self.canary_sentinel if canary_ticket is not None else None,
                canary_ticket=canary_ticket,
            )

            # 10. Commit reserved intent quota & verify/consume single-use gateway, shadow, and intent proofs
            verified_gw_doc = self.gateway.verify_execution_receipt(
                sealed_receipt=gw_result.sealed_receipt,
                expected_tenant_id=caller_claims.tenant_id,
                expected_tool_name=tool_name,
                expected_arguments=validated_call.arguments,
                consume_once=True,
            )
            verified_sh_doc = self.shadow_verifier.verify_shadow_proof(
                sealed_shadow_proof=shadow_res.sealed_shadow_proof,
                expected_tenant_id=caller_claims.tenant_id,
                expected_tool_name=tool_name,
                expected_output_sha256=shadow_res.output_sha256,
                expected_inputs=validated_call.arguments,
                expected_gateway_audit_seq=gw_result.audit_seq,
                allow_degraded_fallback=reg.shadow_spec.allow_degraded_fallback,
                consume_once=True,
            )
            intent_outcome: IntentAuthorizationOutcome | None = None
            verified_intent_doc: Mapping[str, object] | None = None
            if intent_res_id is not None:
                intent_outcome = self.intent_guard.commit_intent_reservation(intent_res_id)
                intent_res_id = None
                verified_intent_doc = self.intent_guard.verify_intent_compliance_proof(
                    sealed_intent_proof=intent_outcome.sealed_intent_proof,
                    expected_tenant_id=caller_claims.tenant_id,
                    expected_session_id=session_id,
                    expected_tool_name=tool_name,
                    expected_arguments=validated_call.arguments,
                    expected_executing_agent=caller_claims.subject,
                    enforce_live_mandate_ttl=False,
                    consume_once=True,
                )

            # 11. Finalize reserved session LTL automaton transition & mint trace proof!
            temporal_receipt: TemporalTransitionReceipt | None = None
            if temporal_res_id is not None:
                temporal_receipt = self.temporal_monitor.commit_step_transition(
                    capability_token=capability_token,
                    expected_tenant_id=caller_claims.tenant_id,
                    session_id=session_id,
                    action_name=tool_name,
                    arguments=validated_call.arguments,
                    reservation_id=temporal_res_id,
                )
                temporal_res_id = None
        except Exception:
            if temporal_res_id is not None:
                self.temporal_monitor.abort_step_reservation(temporal_res_id)
            if intent_res_id is not None:
                self.intent_guard.abort_intent_reservation(intent_res_id)
            raise

        return SovereignExecutionOutcome(
            tool_name=tool_name,
            tenant_id=caller_claims.tenant_id,
            actor_subject=caller_claims.subject,
            blast_radius_tier=reg.blast_radius_tier,
            routed_cohort=canary_ticket.cohort if canary_ticket is not None else None,
            routed_release_version=canary_ticket.active_release_version if canary_ticket is not None else None,
            frozen_output=shadow_res.frozen_output,
            charged_cost_micros=gw_result.charged_cost_micros + shadow_res.shadow_cost_charged_micros,
            gateway_result=gw_result,
            shadow_result=shadow_res,
            verified_gateway_receipt=verified_gw_doc,
            verified_shadow_proof=verified_sh_doc,
            canary_snapshot=shadow_res.canary_snapshot,
            temporal_receipt=temporal_receipt,
            intent_outcome=intent_outcome,
            verified_intent_proof=verified_intent_doc,
            verified_enclave_attestation=verified_enclave_doc,
            verified_prompt_boundary=verified_prompt_doc,
            verified_model_routing=verified_model_doc,
            verified_dataset_lineage=verified_dataset_doc,
            verified_code_patch=verified_code_patch_doc,
            verified_trajectory_alignment=verified_trajectory_doc,
            verified_kv_cache_isolation=verified_kv_cache_doc,
            verified_computer_use=verified_computer_use_doc,
            verified_commerce_dvp=verified_commerce_doc,
            verified_simplex=verified_simplex_doc,
            verified_physical_oracle=verified_physical_oracle_doc,
            verified_episodic_memory=verified_episodic_memory_doc,
            verified_anti_sandbagging=verified_anti_sandbagging_doc,
            verified_reasoning_trace=verified_reasoning_trace_doc,
            verified_voice_biometric=verified_voice_biometric_doc,
            verified_lora_weight=verified_lora_weight_doc,
            verified_speculative_decoding=verified_speculative_decoding_doc,
            verified_graph_rag=verified_graph_rag_doc,
            verified_microsegmentation=verified_microsegmentation_doc,
            verified_constrained_grammar=verified_constrained_grammar_doc,
            verified_many_shot_context=verified_many_shot_context_doc,
            verified_federated_gradient=verified_federated_gradient_doc,
        )

    def ingest_federated_partner_envelope(
        self,
        *,
        envelope: str,
        expected_tenant_id: str,
        expected_scope: str,
        quarantine_ttl_seconds: int = 300,
    ) -> VerifiedFederatedIngress:
        """Verify inbound cross-org/MCP `fed1` envelope and quarantine in `UNTRUSTED_EXTERNAL` memory."""
        ingress = self.federation.verify_inbound_federation_envelope(
            envelope=envelope,
            expected_tenant_id=expected_tenant_id,
            expected_scope=expected_scope,
            quarantine_ttl_seconds=quarantine_ttl_seconds,
        )
        assert ingress.trust_tier == MemoryTrustTier.UNTRUSTED_EXTERNAL
        return ingress

    def export_gateway_receipts(self) -> tuple[tuple[int, str], ...]:
        """Export collected `(gateway_audit_seq, sealed_receipt)` pairs for durable checkpointing."""
        with self._lock:
            return tuple(self._collected_gateway_receipts)

    def restore_gateway_receipts(self, receipts: Sequence[tuple[int, str]]) -> int:
        """Verify and restore historical `(gateway_audit_seq, sealed_receipt)` pairs after cold-start recovery."""
        if not isinstance(receipts, Sequence) or isinstance(receipts, (str, bytes)):
            raise TypeError("receipts must be a Sequence of (audit_seq, sealed_receipt) pairs.")
        entries = self.audit.snapshot()
        self.audit.verify_integrity(entries, expected_count=len(entries))

        validated: list[tuple[int, str]] = []
        seen_seqs: set[int] = set()
        for pair in receipts:
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or not isinstance(pair[0], int)
                or isinstance(pair[0], bool)
                or not isinstance(pair[1], str)
                or not pair[1]
            ):
                raise ValueError("Each receipt entry must be (int, non-empty str).")
            seq, sealed = pair
            if seq <= 0 or seq > len(entries) or seq in seen_seqs:
                raise ValueError(f"Invalid or duplicate receipt audit_seq {seq} during restore.")
            try:
                raw_text = self.keyring.open(
                    envelope=sealed,
                    expected_purpose="gateway:execution-receipt-v1",
                ).decode("utf-8")
                _precheck_json_nesting_depth(raw_text, 24)
                raw_doc = json.loads(raw_text)
            except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"Failed to verify restored receipt envelope at seq {seq}: {exc}") from exc

            ledger_entry = entries[seq - 1]
            if not isinstance(raw_doc, dict) or raw_doc.get("audit_seq") != seq:
                raise ValueError(f"Restored receipt audit_seq mismatch at seq {seq}.")
            if raw_doc.get("audit_entry_hash") != ledger_entry.entry_hash:
                raise ValueError(f"Restored receipt audit_entry_hash mismatch against recovered ledger at seq {seq}.")
            if ledger_entry.action != "GATEWAY_TOOL_EXECUTED" or raw_doc.get("tenant_id") != ledger_entry.tenant_id:
                raise ValueError(f"Restored receipt tenant/action mismatch against recovered ledger at seq {seq}.")
            seen_seqs.add(seq)
            validated.append((seq, sealed))

        for seq, _ in validated:
            self.gateway.mark_restored_receipt_seq_consumed(seq)

        with self._lock:
            existing = {s for s, _ in self._collected_gateway_receipts}
            added = 0
            for seq, sealed in sorted(validated, key=lambda item: item[0]):
                if seq not in existing:
                    self._collected_gateway_receipts.append((seq, sealed))
                    existing.add(seq)
                    added += 1
            return added

    def run_forensic_audit(
        self,
        *,
        up_to_seq: int | None = None,
        require_receipt_for_every_execution: bool = True,
    ) -> ForensicTimelineReport:
        """Run read-only causal forensic replay cross-verifying all collected gateway receipts."""
        with self._lock:
            if up_to_seq is None:
                receipts = tuple(r for _, r in self._collected_gateway_receipts)
            else:
                receipts = tuple(r for seq, r in self._collected_gateway_receipts if seq <= up_to_seq)
        return self.forensics.replay_timeline(
            up_to_seq=up_to_seq,
            sealed_receipts=receipts,
            require_receipt_for_every_execution=require_receipt_for_every_execution,
        )

    def synthesize_post_incident_immunity(self) -> ImmunityPatchContract:
        """Compile verified containment incidents + forensic anomalies into an `OFFLINE_STAGING_ONLY` contract."""
        forensic_report = self.run_forensic_audit()
        incidents = self.containment.incidents()
        sealed_triage = (
            self.triager.build_sealed_triage_bundle(incidents=incidents, audit_log=self.audit)
            if incidents
            else None
        )
        return self.immunity_synthesizer.synthesize_counterexample_contract(
            sealed_triage_bundle=sealed_triage,
            sealed_forensic_report=forensic_report.sealed_report,
            target_environment="OFFLINE_STAGING_ONLY",
        )
