"""Verifiable Parallel Speculative Swarm DAG & Two-Phase Saga Compensation Engine.

Prevents partial-execution "zombie state" corruption, parallel sibling data races,
step-up receipt burn, loop-breaker splitting, and speculative side-effect leaks:
1. Compile-Time Topological, Commutativity & Argument-Bound Plan Hashing (`compile_dag`):
   - Rejects cycles (Kahn topological wave decomposition), duplicate/dangling node IDs,
     and graphs exceeding `max_nodes`, `max_waves`, or `max_wave_width`.
   - Deep-freezes and validates `static_arguments` and `speculative_fallbacks`
     against `NaN`/`Infinity`, NUL bytes, and prototype/dunder keys, committing all
     arguments, bindings, fallbacks, resources, and compensation contracts into `plan_sha256`.
   - Enforces wave commutativity (no same-wave write-write or read-write resource conflicts),
     speculative read-only isolation, and mandatory `CompensatingActionContract`s on
     every mutating node.
2. Pre-Flight Admission & Parallel Wave Execution (`execute_dag`):
   - Pre-validates caller scopes, honey-token `resource_id`s, firewall schemas,
     unapproved raw `{{HANDLE` absence, and `consume_once=False` human approval
     prechecks across every wave *before* dispatching wave threads — so a sibling
     admission error never burns a valid single-use `HumanApprovalReceipt`.
   - Shares the caller's `session_id` across gateway executions so `BoundedAgentLoop`
     enforces cumulative `max_steps` and oscillation limits across DAG nodes, while
     minting unique monotonic `request_id`s per execution.
   - Escalates active security violations (`CanaryTripwireError`, `KillSwitchTrippedError`,
     `FirewallBlockedError`, `ShadowVerificationError`, `ConfidentialContextError`,
     `AuthorizationError`, `HumanApprovalError`, or active tenant kill-switch) to
     immediate DAG abort & saga compensation even on `is_speculative=True` branches.
3. Reverse-Topological Saga Compensation & Ledger-Anchored Single-Use Proofs:
   - Awaits all in-flight wave siblings on failure, runs `CompensatingActionContract`s
     in strict reverse order, appends `DAG_EXECUTION_COMMITTED` / `DAG_EXECUTION_COMPENSATED`
     to `TamperEvidentAuditLog`, and verifies `commit_audit_seq` + `audit_head_hash`
     with monotonic watermark anti-replay in `verify_dag_proof`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import itertools
import json
import math
import re
import threading
from types import MappingProxyType
from typing import TYPE_CHECKING, Callable

from src.guards.agentic_goal_drift_sentinel import TrajectoryGoalDriftError
from src.guards.anti_sandbagging_eval_guard import AntiSandbaggingEvalError
from src.guards.cyber_physical_simplex_guard import CyberPhysicalSimplexError
from src.guards.lora_weight_delta_guard import LoRaWeightDeltaError
from src.guards.constrained_grammar_decoder_guard import ConstrainedGrammarError
from src.guards.speculative_decoding_verifier_guard import SpeculativeDecodingError
from src.guards.wallet_shield import KillSwitchTrippedError
from src.runtime.shadow_verifier import ShadowVerificationError
from src.security.agentic_commerce_escrow_guard import AgenticCommerceError
from src.security.agentic_microsegmentation_guard import AgenticMicrosegmentationError
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.autonomous_code_patch_guard import CodePatchConfinementError
from src.security.confidential_context_broker import (
    ConfidentialContextBroker,
    ConfidentialContextError,
    ConfidentialContextViolationError,
)
from src.security.crypto_agility import CryptoAgilityError
from src.security.episodic_memory_sleep_guard import EpisodicMemoryConsolidationError, EpisodicTrustTier
from src.security.federated_gradient_aggregation_guard import FederatedGradientAggregationError
from src.security.graph_rag_ontology_guard import GraphRagOntologyError, GraphTrustTier
from src.security.many_shot_context_dilution_guard import ManyShotContextDilutionError
from src.security.human_approval_gate import BlastRadiusTier, HumanApprovalError
from src.security.kv_cache_isolation_guard import KvCacheIsolationError
from src.security.model_routing_attestation_guard import ModelRoutingError, ModelSafetyTier
from src.security.multimodal_computer_use_guard import ComputerUseDomError
from src.security.physical_oracle_referee_guard import PhysicalOracleRefereeError
from src.security.policy import AuthorizationError
from src.security.prompt_boundary_guard import PromptBoundaryError
from src.security.realtime_voice_biometric_guard import RealtimeVoiceBiometricError
from src.security.reasoning_trace_steganography_guard import ReasoningTraceMonitorError
from src.security.remote_enclave_attestation import (
    RemoteEnclaveAttestationError,
    compute_governed_workload_manifest_sha256,
)
from src.security.training_data_lineage_guard import DatasetLineageError, DatasetTrustTier
from src.telemetry.audit_chain import AuditTamperError, CanaryTripwireError

if TYPE_CHECKING:
    from src.runtime.sovereign_swarm_orchestrator import (
        SovereignExecutionOutcome,
        SovereignSwarmOrchestrator,
    )


_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_ARG_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_HANDLE_ANY_PREFIX_RE = re.compile(r"\{\{\s*handle", re.IGNORECASE)
_FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_TENANT_KEY_ALIASES = frozenset({"tenantid", "tenant_id", "tid", "owner_tenant", "ownertenant"})

_NON_DISCARDABLE_SECURITY_EXCEPTIONS = (
    CanaryTripwireError,
    KillSwitchTrippedError,
    FirewallBlockedError,
    ShadowVerificationError,
    ConfidentialContextError,
    CryptoAgilityError,
    AuthorizationError,
    HumanApprovalError,
    RemoteEnclaveAttestationError,
    PromptBoundaryError,
    ModelRoutingError,
    DatasetLineageError,
    CodePatchConfinementError,
    TrajectoryGoalDriftError,
    KvCacheIsolationError,
    ComputerUseDomError,
    AgenticCommerceError,
    CyberPhysicalSimplexError,
    PhysicalOracleRefereeError,
    EpisodicMemoryConsolidationError,
    AntiSandbaggingEvalError,
    ReasoningTraceMonitorError,
    RealtimeVoiceBiometricError,
    LoRaWeightDeltaError,
    SpeculativeDecodingError,
    GraphRagOntologyError,
    AgenticMicrosegmentationError,
    ConstrainedGrammarError,
    ManyShotContextDilutionError,
    FederatedGradientAggregationError,
)


class DagEngineError(RuntimeError):
    """Base fail-closed error for VerifiableSpeculativeDagEngine."""


class DagValidationError(DagEngineError):
    """Raised when a swarm DAG violates topological, commutativity, or saga rules."""


class DagProofVerificationError(PermissionError):
    """Raised when a sealed DAG execution or compensation proof fails verification."""


class DagCompensationFailureError(DagEngineError):
    """Raised when a saga rollback handler crashes or fails its rollback postcondition."""

    def __init__(
        self,
        message: str,
        *,
        failed_node_id: str,
        failed_compensations: tuple[str, ...],
        compensation_records: tuple["CompensationRecord", ...],
    ) -> None:
        super().__init__(message)
        self.failed_node_id = failed_node_id
        self.failed_compensations = failed_compensations
        self.compensation_records = compensation_records


class DagExecutionAbortedError(DagEngineError):
    """Raised when a committed DAG node fails and reverse-topological saga rollback completes."""

    def __init__(
        self,
        message: str,
        *,
        failed_node_id: str,
        cause: Exception,
        compensation_records: tuple["CompensationRecord", ...],
        sealed_compensation_proof: str,
    ) -> None:
        super().__init__(message)
        self.failed_node_id = failed_node_id
        self.cause = cause
        self.compensation_records = compensation_records
        self.sealed_compensation_proof = sealed_compensation_proof


class DagNodeStatus(str, Enum):
    SUCCEEDED = "SUCCEEDED"
    SPECULATIVE_PROMOTED = "SPECULATIVE_PROMOTED"
    SPECULATIVE_DISCARDED = "SPECULATIVE_DISCARDED"
    COMPENSATED = "COMPENSATED"
    COMPENSATION_FAILED = "COMPENSATION_FAILED"
    FAILED = "FAILED"
    SKIPPED_ABORTED = "SKIPPED_ABORTED"


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _freeze_and_validate_payload(
    value: object,
    *,
    expected_tenant_id: str = "",
    check_tenant_bleed: bool = True,
    forbid_raw_handles: bool = False,
    depth: int = 0,
    max_depth: int = 24,
) -> object:
    if depth > max_depth:
        raise ValueError(f"DAG payload nesting exceeds max_depth={max_depth}.")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float (NaN/Infinity) forbidden in DAG payload.")
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL byte forbidden in DAG string value.")
        value.encode("utf-8")
        if forbid_raw_handles and _HANDLE_ANY_PREFIX_RE.search(value):
            raise ConfidentialContextViolationError(
                "Raw confidential '{{HANDLE' marker passed to node with detokenize_confidential_handles=False."
            )
        return value
    if isinstance(value, Mapping):
        frozen: dict[str, object] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not k or len(k) > 128:
                raise ValueError("Mapping keys must be non-empty strings <= 128 chars.")
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                raise ValueError(f"Forbidden key in DAG payload: {k!r}")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in k):
                raise ValueError("Mapping keys cannot contain ASCII control characters.")
            k.encode("utf-8")
            if forbid_raw_handles and _HANDLE_ANY_PREFIX_RE.search(k):
                raise ConfidentialContextViolationError(
                    "Raw confidential '{{HANDLE' marker smuggled in mapping key."
                )
            norm_k = k.lower().replace("-", "_")
            if check_tenant_bleed and norm_k in _TENANT_KEY_ALIASES and isinstance(v, str):
                if not hmac.compare_digest(v.encode("utf-8"), expected_tenant_id.encode("utf-8")):
                    raise PermissionError(
                        f"Cross-tenant bleed detected in DAG payload field '{k}': '{v}' != '{expected_tenant_id}'."
                    )
            frozen[k] = _freeze_and_validate_payload(
                v,
                expected_tenant_id=expected_tenant_id,
                check_tenant_bleed=check_tenant_bleed,
                forbid_raw_handles=forbid_raw_handles,
                depth=depth + 1,
                max_depth=max_depth,
            )
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(
            _freeze_and_validate_payload(
                item,
                expected_tenant_id=expected_tenant_id,
                check_tenant_bleed=check_tenant_bleed,
                forbid_raw_handles=forbid_raw_handles,
                depth=depth + 1,
                max_depth=max_depth,
            )
            for item in value
        )
    raise TypeError(f"Unsupported value type in DAG payload: {type(value).__name__}")


def _thaw_for_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_for_json(v) for v in value]
    return value


def _payload_contains_handle_marker(value: object) -> bool:
    if isinstance(value, str):
        return bool(_HANDLE_ANY_PREFIX_RE.search(value))
    if isinstance(value, Mapping):
        return any(_payload_contains_handle_marker(k) or _payload_contains_handle_marker(v) for k, v in value.items())
    if isinstance(value, (tuple, list)):
        return any(_payload_contains_handle_marker(item) for item in value)
    return False



@dataclass(frozen=True)
class CompensatingActionContract:
    """Deterministic idempotent rollback handler + postcondition for a mutating DAG node."""

    compensation_name: str
    rollback_handler: Callable[[Mapping[str, object], Mapping[str, object], str], Mapping[str, object]]
    verify_rollback_postcondition: Callable[
        [Mapping[str, object], Mapping[str, object], Mapping[str, object]], bool
    ]

    def __post_init__(self) -> None:
        _validate_id(self.compensation_name, "compensation_name")
        if not callable(self.rollback_handler):
            raise TypeError("rollback_handler must be callable.")
        if not callable(self.verify_rollback_postcondition):
            raise TypeError("verify_rollback_postcondition must be callable.")


@dataclass(frozen=True)
class DagNodeSpec:
    """Declarative specification for one node in a `CompiledSwarmDag`."""

    node_id: str
    tool_name: str
    depends_on: tuple[str, ...] = ()
    static_arguments: Mapping[str, object] = field(default_factory=dict)
    input_bindings: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    speculative_fallbacks: Mapping[str, object] = field(default_factory=dict)
    read_resources: frozenset[str] = frozenset()
    write_resources: frozenset[str] = frozenset()
    is_speculative: bool = False
    promotion_predicate: Callable[[Mapping[str, object]], bool] | None = None
    compensation: CompensatingActionContract | None = None
    detokenize_confidential_handles: bool = False
    sealed_human_receipt: str | None = None
    sealed_enclave_attestation_proof: str | None = None
    sealed_prompt_boundary_proof: str | None = None
    sealed_model_routing_proof: str | None = None
    sealed_dataset_lineage_proof: str | None = None
    sealed_code_patch_proof: str | None = None
    sealed_trajectory_proof: str | None = None
    sealed_kv_cache_proof: str | None = None
    sealed_computer_use_proof: str | None = None
    sealed_commerce_proof: str | None = None
    sealed_simplex_proof: str | None = None
    sealed_physical_oracle_proof: str | None = None
    sealed_episodic_memory_proof: str | None = None
    sealed_anti_sandbagging_proof: str | None = None
    sealed_reasoning_trace_proof: str | None = None
    sealed_voice_biometric_proof: str | None = None
    sealed_lora_weight_proof: str | None = None
    sealed_speculative_decoding_proof: str | None = None
    sealed_graph_rag_proof: str | None = None
    sealed_microsegmentation_proof: str | None = None
    sealed_constrained_grammar_proof: str | None = None
    sealed_many_shot_context_proof: str | None = None
    sealed_federated_gradient_proof: str | None = None
    resource_id: str | None = None

    def __post_init__(self) -> None:
        _validate_id(self.node_id, "node_id")
        _validate_id(self.tool_name, "tool_name")
        if not isinstance(self.is_speculative, bool):
            raise TypeError("is_speculative must be a bool.")
        if not isinstance(self.detokenize_confidential_handles, bool):
            raise TypeError("detokenize_confidential_handles must be a bool.")
        if isinstance(self.depends_on, (list, tuple)):
            deps = tuple(self.depends_on)
        else:
            raise TypeError("depends_on must be a tuple or list of node_id strings.")
        seen_deps: set[str] = set()
        for dep in deps:
            _validate_id(dep, "depends_on entry")
            if dep == self.node_id:
                raise DagValidationError(f"Node '{self.node_id}' cannot depend on itself.")
            if dep in seen_deps:
                raise DagValidationError(f"Duplicate dependency '{dep}' on node '{self.node_id}'.")
            seen_deps.add(dep)
        object.__setattr__(self, "depends_on", deps)

        if not isinstance(self.static_arguments, Mapping):
            raise TypeError("static_arguments must be a mapping.")
        for k in self.static_arguments:
            if not isinstance(k, str) or not _ARG_KEY_RE.match(k) or k in _FORBIDDEN_KEYS or (
                k.startswith("__") and k.endswith("__")
            ):
                raise ValueError(f"Invalid static_arguments key '{k!r}' on node '{self.node_id}'.")
        frozen_static = _freeze_and_validate_payload(
            self.static_arguments,
            check_tenant_bleed=False,
            forbid_raw_handles=not self.detokenize_confidential_handles,
            max_depth=16,
        )
        object.__setattr__(self, "static_arguments", frozen_static)

        if not isinstance(self.input_bindings, Mapping):
            raise TypeError("input_bindings must be a mapping of arg_name -> (upstream_node_id, output_field).")
        clean_bindings: dict[str, tuple[str, str]] = {}
        for arg_k, pair in self.input_bindings.items():
            if not isinstance(arg_k, str) or not _ARG_KEY_RE.match(arg_k) or arg_k in _FORBIDDEN_KEYS or (
                arg_k.startswith("__") and arg_k.endswith("__")
            ):
                raise ValueError(f"Invalid input_bindings key '{arg_k!r}'.")
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or not isinstance(pair[0], str)
                or not isinstance(pair[1], str)
                or not _ID_RE.match(pair[0])
                or not _ARG_KEY_RE.match(pair[1])
            ):
                raise ValueError(
                    f"input_bindings['{arg_k}'] must be (upstream_node_id, upstream_output_field)."
                )
            clean_bindings[arg_k] = pair
        object.__setattr__(self, "input_bindings", MappingProxyType(clean_bindings))

        if not isinstance(self.speculative_fallbacks, Mapping):
            raise TypeError("speculative_fallbacks must be a mapping.")
        for fb_k in self.speculative_fallbacks:
            if not isinstance(fb_k, str) or not _ARG_KEY_RE.match(fb_k) or fb_k in _FORBIDDEN_KEYS or (
                fb_k.startswith("__") and fb_k.endswith("__")
            ):
                raise ValueError(f"Invalid speculative_fallbacks key '{fb_k!r}'.")
        frozen_fallbacks = _freeze_and_validate_payload(
            self.speculative_fallbacks,
            check_tenant_bleed=False,
            forbid_raw_handles=not self.detokenize_confidential_handles,
            max_depth=16,
        )
        object.__setattr__(self, "speculative_fallbacks", frozen_fallbacks)

        for attr_name, raw_set in (("read_resources", self.read_resources), ("write_resources", self.write_resources)):
            if not isinstance(raw_set, (set, frozenset, list, tuple)):
                raise TypeError(f"{attr_name} must be a collection of resource key strings.")
            norm = frozenset(_validate_id(r, f"{attr_name} item") for r in raw_set)
            object.__setattr__(self, attr_name, norm)

        if self.resource_id is not None:
            if not isinstance(self.resource_id, str) or not self.resource_id or len(self.resource_id) > 128:
                raise ValueError("resource_id must be a non-empty string <= 128 chars or None.")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in self.resource_id):
                raise ValueError("resource_id cannot contain ASCII control characters.")
        for s_lbl, s_val in (
            ("sealed_human_receipt", self.sealed_human_receipt),
            ("sealed_enclave_attestation_proof", self.sealed_enclave_attestation_proof),
            ("sealed_prompt_boundary_proof", self.sealed_prompt_boundary_proof),
            ("sealed_model_routing_proof", self.sealed_model_routing_proof),
            ("sealed_dataset_lineage_proof", self.sealed_dataset_lineage_proof),
            ("sealed_code_patch_proof", self.sealed_code_patch_proof),
            ("sealed_trajectory_proof", self.sealed_trajectory_proof),
            ("sealed_kv_cache_proof", self.sealed_kv_cache_proof),
            ("sealed_computer_use_proof", self.sealed_computer_use_proof),
            ("sealed_commerce_proof", self.sealed_commerce_proof),
            ("sealed_simplex_proof", self.sealed_simplex_proof),
            ("sealed_physical_oracle_proof", self.sealed_physical_oracle_proof),
            ("sealed_episodic_memory_proof", self.sealed_episodic_memory_proof),
            ("sealed_anti_sandbagging_proof", self.sealed_anti_sandbagging_proof),
            ("sealed_reasoning_trace_proof", self.sealed_reasoning_trace_proof),
            ("sealed_voice_biometric_proof", self.sealed_voice_biometric_proof),
            ("sealed_lora_weight_proof", self.sealed_lora_weight_proof),
            ("sealed_speculative_decoding_proof", self.sealed_speculative_decoding_proof),
            ("sealed_graph_rag_proof", self.sealed_graph_rag_proof),
            ("sealed_microsegmentation_proof", self.sealed_microsegmentation_proof),
            ("sealed_constrained_grammar_proof", self.sealed_constrained_grammar_proof),
            ("sealed_many_shot_context_proof", self.sealed_many_shot_context_proof),
            ("sealed_federated_gradient_proof", self.sealed_federated_gradient_proof),
        ):
            if s_val is not None and (not isinstance(s_val, str) or not s_val):
                raise ValueError(f"{s_lbl} must be a non-empty string or None.")
        if self.promotion_predicate is not None and not callable(self.promotion_predicate):
            raise TypeError("promotion_predicate must be callable or None.")
        if self.compensation is not None and not isinstance(self.compensation, CompensatingActionContract):
            raise TypeError("compensation must be a CompensatingActionContract or None.")


@dataclass(frozen=True)
class CompiledSwarmDag:
    """Verified, cycle-free, resource-commutativity-checked topological wave plan."""

    dag_id: str
    waves: tuple[tuple[DagNodeSpec, ...], ...]
    nodes_by_id: Mapping[str, DagNodeSpec]
    plan_sha256: str


@dataclass(frozen=True)
class CompensationRecord:
    """Audit record of a single reverse-topological saga rollback step."""

    node_id: str
    tool_name: str
    compensation_name: str
    status: DagNodeStatus
    frozen_rollback_output: Mapping[str, object]
    audit_seq: int


@dataclass(frozen=True)
class DagExecutionOutcome:
    """Cryptographically sealed outcome of a full multi-agent DAG execution."""

    dag_id: str
    plan_sha256: str
    tenant_id: str
    actor_subject: str
    node_statuses: Mapping[str, DagNodeStatus]
    node_outputs: Mapping[str, Mapping[str, object]]
    node_gateway_audit_seqs: Mapping[str, int]
    total_charged_cost_micros: int
    sealed_dag_proof: str


class VerifiableSpeculativeDagEngine:
    """Executes parallel speculative & transactional saga DAGs on `SovereignSwarmOrchestrator`."""

    MAX_CONSUMED_PROOFS = 4_096

    def __init__(
        self,
        *,
        orchestrator: "SovereignSwarmOrchestrator",
        confidential_broker: ConfidentialContextBroker | None = None,
        max_nodes: int = 32,
        max_waves: int = 16,
        max_wave_width: int = 8,
    ) -> None:
        if orchestrator is None or not hasattr(orchestrator, "execute_governed_tool"):
            raise TypeError("orchestrator must be a SovereignSwarmOrchestrator.")
        if confidential_broker is not None and not isinstance(confidential_broker, ConfidentialContextBroker):
            raise TypeError("confidential_broker must be a ConfidentialContextBroker or None.")
        for label, val in (
            ("max_nodes", max_nodes),
            ("max_waves", max_waves),
            ("max_wave_width", max_wave_width),
        ):
            if not isinstance(val, int) or isinstance(val, bool) or val < 1:
                raise ValueError(f"{label} must be a positive integer.")

        self._orch = orchestrator
        self._ctx_broker = confidential_broker
        self._max_nodes = max_nodes
        self._max_waves = max_waves
        self._max_wave_width = max_wave_width
        self._lock = threading.Lock()
        self._exec_counter = itertools.count(1)
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def compile_dag(self, *, dag_id: str, nodes: Sequence[DagNodeSpec]) -> CompiledSwarmDag:
        """Statically verify acyclicity, wave resource commutativity, speculative isolation & saga contracts."""
        _validate_id(dag_id, "dag_id")
        if not isinstance(nodes, Sequence) or isinstance(nodes, (str, bytes)) or len(nodes) == 0:
            raise DagValidationError("nodes must be a non-empty sequence of DagNodeSpec.")
        if len(nodes) > self._max_nodes:
            raise DagValidationError(f"DAG node count {len(nodes)} exceeds max_nodes={self._max_nodes}.")

        governed_map = {reg.binding.spec.name: reg for reg in self._orch.list_governed_tools()}

        nodes_by_id: dict[str, DagNodeSpec] = {}
        seen_envelopes_by_kind: dict[str, set[str]] = {}
        for spec in nodes:
            if not isinstance(spec, DagNodeSpec):
                raise TypeError("All nodes must be DagNodeSpec instances.")
            if spec.node_id in nodes_by_id:
                raise DagValidationError(f"Duplicate node_id '{spec.node_id}' in DAG '{dag_id}'.")
            for env_attr in (
                "sealed_human_receipt",
                "sealed_enclave_attestation_proof",
                "sealed_prompt_boundary_proof",
                "sealed_model_routing_proof",
                "sealed_dataset_lineage_proof",
                "sealed_code_patch_proof",
                "sealed_trajectory_proof",
                "sealed_kv_cache_proof",
                "sealed_computer_use_proof",
                "sealed_commerce_proof",
                "sealed_simplex_proof",
                "sealed_physical_oracle_proof",
                "sealed_episodic_memory_proof",
                "sealed_anti_sandbagging_proof",
                "sealed_reasoning_trace_proof",
                "sealed_voice_biometric_proof",
                "sealed_lora_weight_proof",
                "sealed_speculative_decoding_proof",
                "sealed_graph_rag_proof",
                "sealed_microsegmentation_proof",
                "sealed_constrained_grammar_proof",
                "sealed_many_shot_context_proof",
                "sealed_federated_gradient_proof",
            ):
                env_val = getattr(spec, env_attr)
                if env_val is not None:
                    seen_set = seen_envelopes_by_kind.setdefault(env_attr, set())
                    if env_val in seen_set:
                        raise DagValidationError(
                            f"Duplicate single-use {env_attr} shared across DAG nodes at '{spec.node_id}'."
                        )
                    seen_set.add(env_val)
            nodes_by_id[spec.node_id] = spec

        in_degree: dict[str, int] = {nid: 0 for nid in nodes_by_id}
        children: dict[str, list[str]] = {nid: [] for nid in nodes_by_id}

        for nid, spec in nodes_by_id.items():
            reg = governed_map.get(spec.tool_name)
            if reg is None:
                raise DagValidationError(
                    f"Node '{nid}' references unregistered governed tool '{spec.tool_name}'."
                )

            if spec.is_speculative:
                if reg.blast_radius_tier != BlastRadiusTier.READ_ONLY:
                    raise DagValidationError(
                        f"Speculative node '{nid}' cannot invoke mutating tool '{spec.tool_name}' "
                        f"({reg.blast_radius_tier.value})."
                    )
                if spec.write_resources:
                    raise DagValidationError(
                        f"Speculative node '{nid}' cannot declare write_resources."
                    )
                if spec.detokenize_confidential_handles:
                    raise DagValidationError(
                        f"Speculative node '{nid}' is forbidden from detokenizing confidential handles."
                    )
            else:
                if reg.blast_radius_tier != BlastRadiusTier.READ_ONLY:
                    if spec.compensation is None:
                        raise DagValidationError(
                            f"Mutating node '{nid}' ({reg.blast_radius_tier.value}) MUST register a "
                            f"CompensatingActionContract."
                        )
                    if not spec.write_resources:
                        raise DagValidationError(
                            f"Mutating node '{nid}' ({reg.blast_radius_tier.value}) MUST declare non-empty "
                            f"write_resources for parallel conflict verification."
                        )

            if spec.detokenize_confidential_handles and self._ctx_broker is None:
                raise DagValidationError(
                    f"Node '{nid}' requests detokenize_confidential_handles=True, "
                    f"but no ConfidentialContextBroker is attached."
                )

            for dep in spec.depends_on:
                if dep not in nodes_by_id:
                    raise DagValidationError(f"Node '{nid}' depends on unknown node '{dep}'.")
                in_degree[nid] += 1
                children[dep].append(nid)

            for arg_name, (up_id, _) in spec.input_bindings.items():
                if up_id not in spec.depends_on:
                    raise DagValidationError(
                        f"Node '{nid}' input_binding '{arg_name}' references '{up_id}' not listed in depends_on."
                    )
                if arg_name in spec.static_arguments:
                    raise DagValidationError(
                        f"Node '{nid}' argument '{arg_name}' is defined in both static_arguments and input_bindings."
                    )
                up_node = nodes_by_id[up_id]
                if up_node.is_speculative and not spec.is_speculative:
                    if arg_name not in spec.speculative_fallbacks:
                        raise DagValidationError(
                            f"Committed node '{nid}' binds '{arg_name}' from speculative node '{up_id}' "
                            f"without declaring speculative_fallbacks['{arg_name}']."
                        )

        ready = sorted(nid for nid, deg in in_degree.items() if deg == 0)
        waves: list[tuple[DagNodeSpec, ...]] = []
        visited = 0

        while ready:
            if len(ready) > self._max_wave_width:
                raise DagValidationError(
                    f"DAG wave width {len(ready)} exceeds max_wave_width={self._max_wave_width}."
                )
            wave_specs = tuple(nodes_by_id[nid] for nid in ready)
            for i in range(len(wave_specs)):
                a = wave_specs[i]
                for j in range(i + 1, len(wave_specs)):
                    b = wave_specs[j]
                    ww = a.write_resources & b.write_resources
                    if ww:
                        raise DagValidationError(
                            f"Parallel write-write resource conflict in wave between '{a.node_id}' "
                            f"and '{b.node_id}' on {sorted(ww)}."
                        )
                    rw = (a.write_resources & b.read_resources) | (b.write_resources & a.read_resources)
                    if rw:
                        raise DagValidationError(
                            f"Parallel read-write resource conflict in wave between '{a.node_id}' "
                            f"and '{b.node_id}' on {sorted(rw)}."
                        )

            waves.append(wave_specs)
            if len(waves) > self._max_waves:
                raise DagValidationError(f"DAG depth exceeds max_waves={self._max_waves}.")

            next_ready: list[str] = []
            for nid in ready:
                visited += 1
                for child_id in children[nid]:
                    in_degree[child_id] -= 1
                    if in_degree[child_id] == 0:
                        next_ready.append(child_id)
            ready = sorted(next_ready)

        if visited != len(nodes_by_id):
            raise DagValidationError(f"Cycle detected in swarm DAG '{dag_id}' (visited {visited}/{len(nodes_by_id)}).")

        # Commit ALL semantic node fields (arguments, bindings, fallbacks, resources & compensation) into plan_sha256!
        plan_manifest = {
            "dag_id": dag_id,
            "waves": [
                [
                    {
                        "compensation_name": n.compensation.compensation_name if n.compensation else None,
                        "depends_on": list(n.depends_on),
                        "detokenize": n.detokenize_confidential_handles,
                        **(
                            {"has_enclave_proof": True}
                            if n.sealed_enclave_attestation_proof is not None
                            else {}
                        ),
                        **(
                            {"has_prompt_proof": True}
                            if n.sealed_prompt_boundary_proof is not None
                            else {}
                        ),
                        **(
                            {"has_model_routing_proof": True}
                            if n.sealed_model_routing_proof is not None
                            else {}
                        ),
                        **(
                            {"has_dataset_lineage_proof": True}
                            if n.sealed_dataset_lineage_proof is not None
                            else {}
                        ),
                        **(
                            {"has_code_patch_proof": True}
                            if n.sealed_code_patch_proof is not None
                            else {}
                        ),
                        **(
                            {"has_trajectory_proof": True}
                            if n.sealed_trajectory_proof is not None
                            else {}
                        ),
                        **(
                            {"has_kv_cache_proof": True}
                            if n.sealed_kv_cache_proof is not None
                            else {}
                        ),
                        **(
                            {"has_computer_use_proof": True}
                            if n.sealed_computer_use_proof is not None
                            else {}
                        ),
                        **(
                            {"has_commerce_proof": True}
                            if n.sealed_commerce_proof is not None
                            else {}
                        ),
                        **(
                            {"has_simplex_proof": True}
                            if n.sealed_simplex_proof is not None
                            else {}
                        ),
                        **(
                            {"has_physical_oracle_proof": True}
                            if n.sealed_physical_oracle_proof is not None
                            else {}
                        ),
                        **(
                            {"has_episodic_memory_proof": True}
                            if n.sealed_episodic_memory_proof is not None
                            else {}
                        ),
                        **(
                            {"has_anti_sandbagging_proof": True}
                            if n.sealed_anti_sandbagging_proof is not None
                            else {}
                        ),
                        **(
                            {"has_reasoning_trace_proof": True}
                            if n.sealed_reasoning_trace_proof is not None
                            else {}
                        ),
                        **(
                            {"has_voice_biometric_proof": True}
                            if n.sealed_voice_biometric_proof is not None
                            else {}
                        ),
                        **(
                            {"has_lora_weight_proof": True}
                            if n.sealed_lora_weight_proof is not None
                            else {}
                        ),
                        **(
                            {"has_speculative_decoding_proof": True}
                            if n.sealed_speculative_decoding_proof is not None
                            else {}
                        ),
                        **(
                            {"has_graph_rag_proof": True}
                            if n.sealed_graph_rag_proof is not None
                            else {}
                        ),
                        **(
                            {"has_microsegmentation_proof": True}
                            if n.sealed_microsegmentation_proof is not None
                            else {}
                        ),
                        "has_human_receipt": n.sealed_human_receipt is not None,
                        "input_bindings": {
                            k: [pair[0], pair[1]] for k, pair in sorted(n.input_bindings.items())
                        },
                        "is_speculative": n.is_speculative,
                        "node_id": n.node_id,
                        "read_resources": sorted(n.read_resources),
                        "resource_id": n.resource_id,
                        "speculative_fallbacks": _thaw_for_json(n.speculative_fallbacks),
                        "static_arguments": _thaw_for_json(n.static_arguments),
                        "tool_name": n.tool_name,
                        "write_resources": sorted(n.write_resources),
                    }
                    for n in w
                ]
                for w in waves
            ],
        }
        plan_bytes = json.dumps(
            plan_manifest,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
        plan_sha256 = hashlib.sha256(plan_bytes).hexdigest()

        return CompiledSwarmDag(
            dag_id=dag_id,
            waves=tuple(waves),
            nodes_by_id=MappingProxyType(nodes_by_id),
            plan_sha256=plan_sha256,
        )

    def _resolve_node_arguments(
        self,
        *,
        node: DagNodeSpec,
        expected_tenant_id: str,
        node_statuses: Mapping[str, DagNodeStatus],
        node_outputs: Mapping[str, Mapping[str, object]],
    ) -> Mapping[str, object]:
        resolved: dict[str, object] = dict(_thaw_for_json(node.static_arguments))  # type: ignore[arg-type]
        for arg_name, (up_id, out_field) in node.input_bindings.items():
            up_status = node_statuses.get(up_id)
            if up_status == DagNodeStatus.SPECULATIVE_DISCARDED:
                if arg_name in node.speculative_fallbacks:
                    resolved[arg_name] = _thaw_for_json(node.speculative_fallbacks[arg_name])
                    continue
                raise DagEngineError(
                    f"Speculative node '{up_id}' was discarded and node '{node.node_id}' has no fallback for '{arg_name}'."
                )
            up_out = node_outputs.get(up_id)
            if up_out is None or out_field not in up_out:
                raise DagEngineError(
                    f"Upstream node '{up_id}' output missing required bound field '{out_field}' for '{node.node_id}'."
                )
            resolved[arg_name] = _thaw_for_json(up_out[out_field])

        frozen_resolved = _freeze_and_validate_payload(
            resolved,
            expected_tenant_id=expected_tenant_id,
            check_tenant_bleed=True,
            forbid_raw_handles=not node.detokenize_confidential_handles,
        )
        assert isinstance(frozen_resolved, Mapping)
        return frozen_resolved

    def _run_reverse_compensations(
        self,
        *,
        dag_id: str,
        tenant_id: str,
        actor_subject: str,
        session_id: str,
        failed_node_id: str,
        committed_stack: Sequence[tuple[DagNodeSpec, Mapping[str, object], Mapping[str, object]]],
    ) -> tuple[tuple[CompensationRecord, ...], tuple[str, ...]]:
        records: list[CompensationRecord] = []
        failed_comp_nodes: list[str] = []

        for node_spec, redacted_inputs, frozen_out in reversed(committed_stack):
            contract = node_spec.compensation
            assert contract is not None
            try:
                raw_rb = contract.rollback_handler(redacted_inputs, frozen_out, tenant_id)
                if not isinstance(raw_rb, Mapping):
                    raise TypeError("rollback_handler must return a Mapping.")
                scrubbed_rb = (
                    self._ctx_broker.scrub_sink_output(
                        expected_tenant_id=tenant_id,
                        session_id=session_id,
                        raw_output=raw_rb,
                    )
                    if self._ctx_broker is not None
                    else raw_rb
                )
                frozen_rb = _freeze_and_validate_payload(
                    scrubbed_rb,
                    expected_tenant_id=tenant_id,
                    check_tenant_bleed=True,
                )
                assert isinstance(frozen_rb, Mapping)
                ok = contract.verify_rollback_postcondition(redacted_inputs, frozen_out, frozen_rb)
                if not isinstance(ok, bool) or ok is not True:
                    raise RuntimeError(
                        f"Compensation postcondition returned {ok!r} for '{contract.compensation_name}'."
                    )
            except Exception as rb_exc:
                failed_comp_nodes.append(node_spec.node_id)
                entry = self._orch.audit.append(
                    tenant_id=tenant_id,
                    actor=actor_subject,
                    action="DAG_COMPENSATION_INCOMPLETE_CRITICAL",
                    details={
                        "compensation_name": contract.compensation_name,
                        "dag_id": dag_id,
                        "error_type": type(rb_exc).__name__,
                        "failed_trigger_node": failed_node_id,
                        "node_id": node_spec.node_id,
                        "tool_name": node_spec.tool_name,
                    },
                )
                self._orch.containment.record_tenant_anomaly(
                    tenant_id=tenant_id,
                    reason=f"DagCompensationFailed:{node_spec.node_id}:{type(rb_exc).__name__}",
                )
                records.append(
                    CompensationRecord(
                        node_id=node_spec.node_id,
                        tool_name=node_spec.tool_name,
                        compensation_name=contract.compensation_name,
                        status=DagNodeStatus.COMPENSATION_FAILED,
                        frozen_rollback_output=MappingProxyType({"error_type": type(rb_exc).__name__}),
                        audit_seq=entry.seq,
                    )
                )
            else:
                entry = self._orch.audit.append(
                    tenant_id=tenant_id,
                    actor=actor_subject,
                    action="DAG_NODE_COMPENSATED",
                    details={
                        "compensation_name": contract.compensation_name,
                        "dag_id": dag_id,
                        "failed_trigger_node": failed_node_id,
                        "node_id": node_spec.node_id,
                        "tool_name": node_spec.tool_name,
                    },
                )
                records.append(
                    CompensationRecord(
                        node_id=node_spec.node_id,
                        tool_name=node_spec.tool_name,
                        compensation_name=contract.compensation_name,
                        status=DagNodeStatus.COMPENSATED,
                        frozen_rollback_output=frozen_rb,
                        audit_seq=entry.seq,
                    )
                )

        return tuple(records), tuple(failed_comp_nodes)

    def _preflight_wave_node(
        self,
        *,
        node: DagNodeSpec,
        redacted_args: Mapping[str, object],
        capability_token: str,
        speculative_capability_token: str | None,
        tenant_id: str,
        caller_subject: str,
        caller_token_id: str,
        session_id: str,
        governed_map: Mapping[str, object],
        seen_proof_seqs: set[tuple[str, int]],
    ) -> Mapping[str, object]:
        """Pre-flight scopes, canary resources, handle detokenization, firewall schema & non-consuming receipts."""
        if node.resource_id is not None:
            self._orch.canaries.check_resource_access(
                resource_id=node.resource_id,
                tenant_id=tenant_id,
                actor=caller_subject,
                token_id=caller_token_id,
            )

        reg = governed_map.get(node.tool_name)
        if reg is None:
            raise AuthorizationError(f"Unregistered governed tool '{node.tool_name}'.")

        exec_args: Mapping[str, object] = redacted_args
        if node.detokenize_confidential_handles:
            assert self._ctx_broker is not None
            exec_args = self._ctx_broker.detokenize_for_approved_sink(
                capability_token=capability_token,
                expected_tenant_id=tenant_id,
                session_id=session_id,
                target_sink_tool=node.tool_name,
                arguments=redacted_args,
            )

        raw_tool_json = json.dumps(
            {"arguments": dict(_thaw_for_json(exec_args)), "tool": node.tool_name},  # type: ignore[arg-type]
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        )
        validated_call = self._orch.firewall.validate_tool_call_json(raw_tool_json)

        tier = getattr(reg, "blast_radius_tier")
        if self._orch.human_gate.requires_human_escalation(tier):
            if not isinstance(node.sealed_human_receipt, str) or not node.sealed_human_receipt:
                raise HumanApprovalError(
                    f"Node '{node.node_id}' ({tier.value}) requires a valid HumanApprovalReceipt."
                )
            h_doc = self._orch.human_gate.verify_human_approval_receipt(
                sealed_receipt=node.sealed_human_receipt,
                expected_tenant_id=tenant_id,
                expected_action_name=node.tool_name,
                expected_action_payload=validated_call.arguments,
                min_blast_radius_tier=tier,
                expected_requesting_subject=caller_subject,
                consume_once=False,
            )
            h_key = ("human", int(h_doc["audit_seq"]))  # type: ignore[arg-type]
            if h_key in seen_proof_seqs:
                raise HumanApprovalError(
                    f"Duplicate single-use HumanApprovalReceipt (audit_seq={h_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(h_key)

        enc_pol_id = getattr(reg, "enclave_policy_id", None)
        needs_enclave = (
            bool(getattr(self._orch, "require_enclave_attestations", False))
            or enc_pol_id is not None
            or node.sealed_enclave_attestation_proof is not None
        )
        if needs_enclave:
            if not isinstance(node.sealed_enclave_attestation_proof, str) or not node.sealed_enclave_attestation_proof:
                raise RemoteEnclaveAttestationError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid remote enclave attestation proof."
                )
            expected_wk_sha = compute_governed_workload_manifest_sha256(
                tenant_id=tenant_id,
                tool_name=node.tool_name,
                arguments=validated_call.arguments,
            )
            forbid_dbg = enc_pol_id is None or tier in (
                BlastRadiusTier.HIGH_BLAST_RADIUS,
                BlastRadiusTier.CRITICAL_IRREVERSIBLE,
            )
            e_doc = self._orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=node.sealed_enclave_attestation_proof,
                expected_tenant_id=tenant_id,
                expected_policy_id=enc_pol_id,
                expected_workload_manifest_sha256=expected_wk_sha,
                expected_actor_subject=caller_subject,
                forbid_debug_mode=forbid_dbg,
                enforce_live_tcb_and_revocation=True,
                consume_once=False,
            )
            e_key = ("enclave", int(e_doc["audit_seq"]))  # type: ignore[arg-type]
            if e_key in seen_proof_seqs:
                raise RemoteEnclaveAttestationError(
                    f"Duplicate single-use EnclaveAttestationProof (audit_seq={e_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(e_key)

        expected_model_id = getattr(reg, "expected_target_model_id", None)
        req_model_proof = bool(getattr(reg, "require_model_routing_proof", False))
        min_safety_tier = getattr(reg, "min_model_safety_tier", ModelSafetyTier.STANDARD_ALIGNED)
        needs_model_routing = (
            bool(getattr(self._orch, "require_model_routing_proofs", False))
            or req_model_proof
            or node.sealed_model_routing_proof is not None
        )
        needs_prompt_boundary = (
            bool(getattr(self._orch, "require_prompt_boundary_proofs", False))
            or bool(getattr(reg, "require_prompt_boundary_proof", False))
            or expected_model_id is not None
            or (needs_model_routing and tier != BlastRadiusTier.READ_ONLY)
            or node.sealed_prompt_boundary_proof is not None
        )
        p_doc: Mapping[str, object] | None = None
        if needs_prompt_boundary:
            if not isinstance(node.sealed_prompt_boundary_proof, str) or not node.sealed_prompt_boundary_proof:
                raise PromptBoundaryError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed prompt-boundary proof."
                )
            p_doc = self._orch.prompt_boundary_guard.verify_prompt_boundary_proof(
                sealed_prompt_proof=node.sealed_prompt_boundary_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                expected_actor_subject=caller_subject,
                expected_target_model_id=expected_model_id,
                enforce_live_freshness=True,
                consume_once=False,
            )
            p_key = ("prompt", int(p_doc["audit_seq"]))  # type: ignore[arg-type]
            if p_key in seen_proof_seqs:
                raise PromptBoundaryError(
                    f"Duplicate single-use PromptBoundaryProof (audit_seq={p_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(p_key)

        m_doc: Mapping[str, object] | None = None
        if needs_model_routing:
            if not isinstance(node.sealed_model_routing_proof, str) or not node.sealed_model_routing_proof:
                raise ModelRoutingError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed model-routing proof."
                )
            bound_prompt_sha = (
                str(p_doc["prompt_sha256"])
                if isinstance(p_doc, Mapping) and "prompt_sha256" in p_doc
                else None
            )
            bound_model_id = (
                expected_model_id
                if expected_model_id is not None
                else (
                    str(p_doc["target_model_id"])
                    if isinstance(p_doc, Mapping) and p_doc.get("target_model_id") is not None
                    else None
                )
            )
            m_doc = self._orch.model_routing_guard.verify_model_routing_proof(
                sealed_model_routing_proof=node.sealed_model_routing_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_arguments=validated_call.arguments,
                expected_prompt_sha256=bound_prompt_sha,
                expected_actor_subject=caller_subject,
                expected_model_id=bound_model_id,
                tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                min_safety_tier=min_safety_tier,
                enforce_live_revocation_and_epoch=True,
                consume_once=False,
            )
            m_key = ("model_routing", int(m_doc["audit_seq"]))  # type: ignore[arg-type]
            if m_key in seen_proof_seqs:
                raise ModelRoutingError(
                    f"Duplicate single-use ModelRoutingProof (audit_seq={m_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(m_key)

        req_dataset_id = getattr(reg, "required_dataset_id", None)
        req_dataset_proof = bool(getattr(reg, "require_dataset_lineage_proof", False))
        min_ds_trust_tier = getattr(reg, "min_dataset_trust_tier", DatasetTrustTier.VERIFIED_FIRST_PARTY)
        needs_dataset_lineage = (
            bool(getattr(self._orch, "require_dataset_lineage_proofs", False))
            or req_dataset_proof
            or req_dataset_id is not None
            or node.sealed_dataset_lineage_proof is not None
        )
        ds_doc: Mapping[str, object] | None = None
        if needs_dataset_lineage:
            if not isinstance(node.sealed_dataset_lineage_proof, str) or not node.sealed_dataset_lineage_proof:
                raise DatasetLineageError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed dataset-lineage proof."
                )
            bound_ds_model_id = (
                expected_model_id
                if expected_model_id is not None
                else (
                    str(m_doc["model_id"])
                    if isinstance(m_doc, Mapping) and m_doc.get("model_id") is not None
                    else (
                        str(p_doc["target_model_id"])
                        if isinstance(p_doc, Mapping) and p_doc.get("target_model_id") is not None
                        else None
                    )
                )
            )
            ds_doc = self._orch.dataset_lineage_guard.verify_dataset_lineage_proof(
                sealed_dataset_lineage_proof=node.sealed_dataset_lineage_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_dataset_id=req_dataset_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_model_id=bound_ds_model_id,
                min_trust_tier=min_ds_trust_tier,
                enforce_live_tombstone_and_revocation=True,
                consume_once=False,
            )
            if ds_doc.get("target_model_id") is not None and bound_ds_model_id is None:
                raise DatasetLineageError(
                    f"Node '{node.node_id}' ('{node.tool_name}') cannot bind model-restricted dataset proof "
                    f"(target_model_id={ds_doc.get('target_model_id')!r}) without a target model or prompt proof!"
                )
            ds_key = ("dataset_lineage", int(ds_doc["audit_seq"]))  # type: ignore[arg-type]
            if ds_key in seen_proof_seqs:
                raise DatasetLineageError(
                    f"Duplicate single-use DatasetLineageProof (audit_seq={ds_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(ds_key)

        req_patch_id = getattr(reg, "required_patch_id", None)
        req_patch_proof = bool(getattr(reg, "require_code_patch_proof", False))
        needs_code_patch = (
            bool(getattr(self._orch, "require_code_patch_proofs", False))
            or req_patch_proof
            or req_patch_id is not None
            or node.sealed_code_patch_proof is not None
        )
        if needs_code_patch:
            if not isinstance(node.sealed_code_patch_proof, str) or not node.sealed_code_patch_proof:
                raise CodePatchConfinementError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed code-patch proof."
                )
            cp_doc = self._orch.code_patch_guard.verify_code_patch_proof(
                sealed_code_patch_proof=node.sealed_code_patch_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_patch_id=req_patch_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                enforce_live_revocation_and_policy=True,
                consume_once=False,
            )
            cp_key = ("code_patch", int(cp_doc["audit_seq"]))  # type: ignore[arg-type]
            if cp_key in seen_proof_seqs:
                raise CodePatchConfinementError(
                    f"Duplicate single-use CodePatchProof (audit_seq={cp_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(cp_key)

        req_mission_id = getattr(reg, "required_mission_id", None)
        req_traj_proof = bool(getattr(reg, "require_trajectory_alignment_proof", False))
        needs_trajectory = (
            bool(getattr(self._orch, "require_trajectory_alignment_proofs", False))
            or req_traj_proof
            or req_mission_id is not None
            or node.sealed_trajectory_proof is not None
        )
        if needs_trajectory:
            if not isinstance(node.sealed_trajectory_proof, str) or not node.sealed_trajectory_proof:
                raise TrajectoryGoalDriftError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed trajectory proof."
                )
            tr_doc = self._orch.goal_drift_sentinel.verify_trajectory_alignment_proof(
                sealed_trajectory_proof=node.sealed_trajectory_proof,
                expected_tenant_id=tenant_id,
                expected_mission_id=req_mission_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                enforce_live_mission_health=True,
                consume_once=False,
            )
            tr_key = ("trajectory", int(tr_doc["audit_seq"]))  # type: ignore[arg-type]
            if tr_key in seen_proof_seqs:
                raise TrajectoryGoalDriftError(
                    f"Duplicate single-use TrajectoryAlignmentProof (audit_seq={tr_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(tr_key)

        req_kv_proof = bool(getattr(reg, "require_kv_cache_isolation_proof", False))
        needs_kv_cache = (
            bool(getattr(self._orch, "require_kv_cache_isolation_proofs", False))
            or req_kv_proof
            or node.sealed_kv_cache_proof is not None
        )
        kv_doc: Mapping[str, object] | None = None
        if needs_kv_cache:
            if not isinstance(node.sealed_kv_cache_proof, str) or not node.sealed_kv_cache_proof:
                raise KvCacheIsolationError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed KV-cache isolation proof."
                )
            bound_kv_model_id = (
                expected_model_id
                if expected_model_id is not None
                else (
                    str(m_doc["model_id"])
                    if isinstance(m_doc, Mapping) and m_doc.get("model_id") is not None
                    else (
                        str(p_doc["target_model_id"])
                        if isinstance(p_doc, Mapping) and p_doc.get("target_model_id") is not None
                        else None
                    )
                )
            )
            bound_kv_model_pin_gen = (
                int(m_doc["pin_generation"])  # type: ignore[arg-type]
                if isinstance(m_doc, Mapping) and m_doc.get("pin_generation") is not None
                else None
            )
            bound_kv_dataset_id = (
                str(ds_doc["dataset_id"])
                if isinstance(ds_doc, Mapping) and ds_doc.get("dataset_id") is not None
                else (str(req_dataset_id).lower() if req_dataset_id is not None else None)
            )
            bound_kv_dataset_pin_gen = (
                int(ds_doc["pin_generation"])  # type: ignore[arg-type]
                if isinstance(ds_doc, Mapping) and ds_doc.get("pin_generation") is not None
                else None
            )
            kv_doc = self._orch.kv_cache_guard.verify_kv_cache_isolation_proof(
                sealed_kv_cache_proof=node.sealed_kv_cache_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_model_id=bound_kv_model_id,
                expected_model_pin_generation=bound_kv_model_pin_gen,
                expected_dataset_id=bound_kv_dataset_id,
                expected_dataset_pin_generation=bound_kv_dataset_pin_gen,
                enforce_live_revocation_and_gdpr=True,
                consume_once=False,
            )
            if bool(kv_doc.get("dataset_id")) and not isinstance(ds_doc, Mapping):
                raise KvCacheIsolationError(
                    f"DAG node '{node.node_id}' cannot reuse dataset-derived KV-cache block "
                    f"(dataset_id={kv_doc.get('dataset_id')!r}) without a verified sealed_dataset_lineage_proof!"
                )
            if kv_doc.get("mutating_tools_locked") is True and tier != BlastRadiusTier.READ_ONLY:
                raise KvCacheIsolationError(
                    f"Mutating DAG node '{node.node_id}' cannot reuse a mutating_tools_locked=True KV-cache prefix!"
                )
            if (
                isinstance(p_doc, Mapping)
                and "mutating_tools_locked" in p_doc
                and bool(p_doc["mutating_tools_locked"]) != bool(kv_doc.get("mutating_tools_locked"))
            ):
                raise KvCacheIsolationError(
                    f"KV-cache mutating_tools_locked mismatch against prompt boundary on DAG node '{node.node_id}'!"
                )
            kv_key = ("kv_cache", int(kv_doc["audit_seq"]))  # type: ignore[arg-type]
            if kv_key in seen_proof_seqs:
                raise KvCacheIsolationError(
                    f"Duplicate single-use KvCacheIsolationProof (audit_seq={kv_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(kv_key)

        req_cu_pol_id = getattr(reg, "required_computer_use_policy_id", None)
        req_cu_proof = bool(getattr(reg, "require_computer_use_proof", False))
        needs_computer_use = (
            bool(getattr(self._orch, "require_computer_use_proofs", False))
            or req_cu_proof
            or req_cu_pol_id is not None
            or node.sealed_computer_use_proof is not None
        )
        if needs_computer_use:
            if not isinstance(node.sealed_computer_use_proof, str) or not node.sealed_computer_use_proof:
                raise ComputerUseDomError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed computer-use DOM proof."
                )
            cu_doc = self._orch.computer_use_guard.verify_computer_use_proof(
                sealed_computer_use_proof=node.sealed_computer_use_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_policy_id=req_cu_pol_id,
                tool_is_mutating=(getattr(getattr(reg, "blast_radius_tier", None), "value", "") != "READ_ONLY"),
                consume_once=False,
            )
            self._orch._verify_computer_use_argument_binding(cu_doc, validated_call.arguments, node.tool_name)
            cu_key = ("computer_use", int(cu_doc["audit_seq"]))  # type: ignore[arg-type]
            if cu_key in seen_proof_seqs:
                raise ComputerUseDomError(
                    f"Duplicate single-use ComputerUseProof (audit_seq={cu_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(cu_key)

        req_comm_mandate_id = getattr(reg, "required_commerce_mandate_id", None)
        req_comm_proof = bool(getattr(reg, "require_commerce_dvp_proof", False))
        needs_commerce = (
            bool(getattr(self._orch, "require_commerce_dvp_proofs", False))
            or req_comm_proof
            or req_comm_mandate_id is not None
            or node.sealed_commerce_proof is not None
        )
        if needs_commerce:
            if not isinstance(node.sealed_commerce_proof, str) or not node.sealed_commerce_proof:
                raise AgenticCommerceError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed commerce DvP proof."
                )
            comm_doc = self._orch.commerce_guard.verify_commerce_dvp_proof(
                sealed_commerce_proof=node.sealed_commerce_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_mandate_id=req_comm_mandate_id,
                consume_once=False,
            )
            self._orch._verify_commerce_argument_binding(comm_doc, validated_call.arguments, node.tool_name)
            comm_key = ("commerce", int(comm_doc["audit_seq"]))  # type: ignore[arg-type]
            if comm_key in seen_proof_seqs:
                raise AgenticCommerceError(
                    f"Duplicate single-use CommerceDvpProof (audit_seq={comm_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(comm_key)

        req_sx_env_id = getattr(reg, "required_simplex_envelope_id", None)
        req_sx_proof = bool(getattr(reg, "require_simplex_proof", False))
        needs_simplex = (
            bool(getattr(self._orch, "require_simplex_proofs", False))
            or req_sx_proof
            or req_sx_env_id is not None
            or node.sealed_simplex_proof is not None
        )
        if needs_simplex:
            if not isinstance(node.sealed_simplex_proof, str) or not node.sealed_simplex_proof:
                raise CyberPhysicalSimplexError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed Simplex safety proof."
                )
            sx_doc = self._orch.simplex_guard.verify_simplex_proof(
                sealed_simplex_proof=node.sealed_simplex_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_envelope_id=req_sx_env_id,
                consume_once=False,
            )
            self._orch._verify_simplex_argument_binding(sx_doc, validated_call.arguments, node.tool_name)
            sx_key = ("simplex", int(sx_doc["audit_seq"]))  # type: ignore[arg-type]
            if sx_key in seen_proof_seqs:
                raise CyberPhysicalSimplexError(
                    f"Duplicate single-use SimplexProof (audit_seq={sx_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(sx_key)

        req_po_id = getattr(reg, "required_physical_oracle_id", None)
        req_po_proof = bool(getattr(reg, "require_physical_oracle_proof", False))
        needs_physical_oracle = (
            bool(getattr(self._orch, "require_physical_oracle_proofs", False))
            or req_po_proof
            or req_po_id is not None
            or node.sealed_physical_oracle_proof is not None
        )
        if needs_physical_oracle:
            if not isinstance(node.sealed_physical_oracle_proof, str) or not node.sealed_physical_oracle_proof:
                raise PhysicalOracleRefereeError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed physical oracle referee proof."
                )
            po_doc = self._orch.physical_oracle_guard.verify_physical_oracle_proof(
                sealed_physical_oracle_proof=node.sealed_physical_oracle_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_oracle_id=req_po_id,
                consume_once=False,
            )
            self._orch._verify_physical_oracle_argument_binding(po_doc, validated_call.arguments, node.tool_name)
            po_key = ("physical_oracle", int(po_doc["audit_seq"]))  # type: ignore[arg-type]
            if po_key in seen_proof_seqs:
                raise PhysicalOracleRefereeError(
                    f"Duplicate single-use PhysicalOracleProof (audit_seq={po_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(po_key)

        req_ep_rule_id = getattr(reg, "required_episodic_rule_id", None)
        req_ep_proof = bool(getattr(reg, "require_episodic_memory_proof", False))
        min_ep_tier = getattr(reg, "min_episodic_trust_tier", EpisodicTrustTier.AUTHENTICATED_USER)
        needs_episodic_memory = (
            bool(getattr(self._orch, "require_episodic_memory_proofs", False))
            or req_ep_proof
            or req_ep_rule_id is not None
            or node.sealed_episodic_memory_proof is not None
        )
        if needs_episodic_memory:
            if not isinstance(node.sealed_episodic_memory_proof, str) or not node.sealed_episodic_memory_proof:
                raise EpisodicMemoryConsolidationError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed episodic memory proof."
                )
            ep_doc = self._orch.episodic_memory_guard.verify_episodic_memory_proof(
                sealed_episodic_memory_proof=node.sealed_episodic_memory_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                expected_rule_id=req_ep_rule_id,
                min_trust_tier=min_ep_tier,
                consume_once=False,
            )
            self._orch._verify_episodic_memory_argument_binding(ep_doc, validated_call.arguments, node.tool_name)
            ep_key = ("episodic_memory", int(ep_doc["audit_seq"]))  # type: ignore[arg-type]
            if ep_key in seen_proof_seqs:
                raise EpisodicMemoryConsolidationError(
                    f"Duplicate single-use EpisodicMemoryProof (audit_seq={ep_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(ep_key)

        req_lora_id = getattr(reg, "required_lora_adapter_id", None)
        req_lora_proof = bool(getattr(reg, "require_lora_weight_proof", False))
        req_spec_pair_id = getattr(reg, "required_speculative_pair_id", None)
        req_spec_proof = bool(getattr(reg, "require_speculative_decoding_proof", False))
        req_cot_pol_id = getattr(reg, "required_reasoning_policy_id", None)
        req_cot_proof = bool(getattr(reg, "require_reasoning_trace_proof", False))
        req_sb_pol_id = getattr(reg, "required_sandbagging_policy_id", None)
        req_sb_proof = bool(getattr(reg, "require_anti_sandbagging_proof", False))
        req_graph_ont_id = getattr(reg, "required_graph_ontology_id", None)
        req_graph_proof = bool(getattr(reg, "require_graph_rag_proof", False))
        min_graph_tier = getattr(reg, "min_graph_trust_tier", GraphTrustTier.UNTRUSTED_EXTERNAL)
        req_gram_id = getattr(reg, "required_constrained_grammar_id", None)
        req_gram_proof = bool(getattr(reg, "require_constrained_grammar_proof", False))
        req_ms_pol_id = getattr(reg, "required_many_shot_policy_id", None)
        req_ms_ctx_proof = bool(getattr(reg, "require_many_shot_context_proof", False))
        req_fed_cid = getattr(reg, "required_federated_contract_id", None)
        req_fed_proof = bool(getattr(reg, "require_federated_gradient_proof", False))
        req_mesh_pol_id = getattr(reg, "required_microsegmentation_policy_id", None)
        req_mesh_target_spiffe = getattr(reg, "required_target_spiffe_id", None)
        req_mesh_rpc = getattr(reg, "required_rpc_method", None)
        req_mesh_proof = bool(getattr(reg, "require_microsegmentation_proof", False))

        needs_lora_weight = (
            bool(getattr(self._orch, "require_lora_weight_proofs", False))
            or req_lora_proof
            or req_lora_id is not None
            or node.sealed_lora_weight_proof is not None
        )
        lora_doc: Mapping[str, object] | None = None
        if needs_lora_weight:
            if not isinstance(node.sealed_lora_weight_proof, str) or not node.sealed_lora_weight_proof:
                raise LoRaWeightDeltaError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed LoRA weight-delta proof."
                )
            bound_lora_bm = self._orch._resolve_bound_lora_base_model_id(
                tenant_id=tenant_id,
                expected_target_model_id=expected_model_id,
                model_doc=m_doc,
                prompt_doc=p_doc,
                dataset_doc=ds_doc,
                kv_doc=kv_doc,
                args=validated_call.arguments,
                required_lora_adapter_id=req_lora_id,
                required_reasoning_policy_id=req_cot_pol_id,
                required_sandbagging_policy_id=req_sb_pol_id,
                required_speculative_pair_id=req_spec_pair_id,
            )
            if bound_lora_bm is None:
                raise LoRaWeightDeltaError(
                    f"Node '{node.node_id}' ('{node.tool_name}') LoRA weight proof requires an explicit target base-model anchor."
                )
            bound_lora_w_sha = (
                str(m_doc["weights_merkle_root"])
                if isinstance(m_doc, Mapping) and m_doc.get("weights_merkle_root") is not None
                else None
            )
            bound_lora_ds_id = (
                str(ds_doc["dataset_id"])
                if isinstance(ds_doc, Mapping) and ds_doc.get("dataset_id") is not None
                else (str(req_dataset_id).lower() if req_dataset_id is not None else None)
            )
            bound_lora_ds_gen = (
                int(ds_doc["pin_generation"])  # type: ignore[arg-type]
                if isinstance(ds_doc, Mapping) and ds_doc.get("pin_generation") is not None
                else None
            )
            lora_doc = self._orch.lora_weight_guard.verify_lora_weight_proof(
                sealed_lora_weight_proof=node.sealed_lora_weight_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_adapter_id=req_lora_id,
                expected_base_model_id=bound_lora_bm,
                expected_base_weights_sha256=bound_lora_w_sha,
                expected_dataset_id=bound_lora_ds_id,
                expected_dataset_pin_generation=bound_lora_ds_gen,
                consume_once=False,
            )
            self._orch._verify_lora_weight_argument_binding(lora_doc, validated_call.arguments, node.tool_name)
            self._orch._verify_lora_live_supply_chain_cross_bindings(
                tenant_id=tenant_id,
                lora_doc=lora_doc,
                model_doc=m_doc,
                ds_doc=ds_doc,
            )
            lw_key = ("lora_weight", int(lora_doc["audit_seq"]))  # type: ignore[arg-type]
            if lw_key in seen_proof_seqs:
                raise LoRaWeightDeltaError(
                    f"Duplicate single-use LoRaWeightProof (audit_seq={lw_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(lw_key)

        needs_speculative_decoding = (
            bool(getattr(self._orch, "require_speculative_decoding_proofs", False))
            or req_spec_proof
            or req_spec_pair_id is not None
            or node.sealed_speculative_decoding_proof is not None
        )
        spec_doc: Mapping[str, object] | None = None
        if needs_speculative_decoding:
            if (
                not isinstance(node.sealed_speculative_decoding_proof, str)
                or not node.sealed_speculative_decoding_proof
            ):
                raise SpeculativeDecodingError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed speculative decoding proof."
                )
            bound_sp_model = self._orch._resolve_bound_speculative_target_model_id(
                tenant_id=tenant_id,
                expected_target_model_id=expected_model_id,
                required_speculative_pair_id=req_spec_pair_id,
                model_doc=m_doc,
                prompt_doc=p_doc,
                dataset_doc=ds_doc,
                kv_doc=kv_doc,
                lora_doc=lora_doc,
                cot_doc=None,
                args=validated_call.arguments,
                required_lora_adapter_id=req_lora_id,
                required_reasoning_policy_id=req_cot_pol_id,
                required_sandbagging_policy_id=req_sb_pol_id,
            )
            if bound_sp_model is None:
                raise SpeculativeDecodingError(
                    f"Node '{node.node_id}' ('{node.tool_name}') speculative decoding proof requires an explicit target model anchor."
                )
            bound_sp_weights_sha = (
                str(m_doc["weights_merkle_root"])
                if isinstance(m_doc, Mapping) and m_doc.get("weights_merkle_root") is not None
                else (
                    str(lora_doc["base_model_weights_sha256"])
                    if isinstance(lora_doc, Mapping) and lora_doc.get("base_model_weights_sha256") is not None
                    else None
                )
            )
            bound_sp_prompt_sha = (
                str(p_doc["prompt_sha256"])
                if isinstance(p_doc, Mapping) and p_doc.get("prompt_sha256") is not None
                else (
                    str(m_doc["prompt_sha256"])
                    if isinstance(m_doc, Mapping) and m_doc.get("prompt_sha256") is not None
                    else None
                )
            )
            spec_doc = self._orch.speculative_decoding_guard.verify_speculative_decoding_proof(
                sealed_speculative_decoding_proof=node.sealed_speculative_decoding_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                expected_pair_id=req_spec_pair_id,
                expected_target_model_id=bound_sp_model,
                expected_target_weights_sha256=bound_sp_weights_sha,
                expected_prompt_sha256=bound_sp_prompt_sha,
                expected_arguments=validated_call.arguments,
                consume_once=False,
            )
            self._orch._verify_speculative_decoding_argument_binding(
                spec_doc,
                validated_call.arguments,
                node.tool_name,
                allow_generic_step_count=not (
                    bool(getattr(self._orch, "require_reasoning_trace_proofs", False))
                    or req_cot_proof
                    or req_cot_pol_id is not None
                    or node.sealed_reasoning_trace_proof is not None
                    or bool(getattr(self._orch, "require_constrained_grammar_proofs", False))
                    or req_gram_proof
                    or req_gram_id is not None
                    or node.sealed_constrained_grammar_proof is not None
                ),
            )
            self._orch._verify_speculative_live_supply_chain_cross_bindings(
                tenant_id=tenant_id,
                spec_doc=spec_doc,
                model_doc=m_doc,
            )
            sp_key = ("speculative_decoding", int(spec_doc["audit_seq"]))  # type: ignore[arg-type]
            if sp_key in seen_proof_seqs:
                raise SpeculativeDecodingError(
                    f"Duplicate single-use SpeculativeDecodingProof (audit_seq={sp_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(sp_key)

        needs_reasoning_trace = (
            bool(getattr(self._orch, "require_reasoning_trace_proofs", False))
            or req_cot_proof
            or req_cot_pol_id is not None
            or node.sealed_reasoning_trace_proof is not None
        )
        needs_anti_sandbagging = (
            bool(getattr(self._orch, "require_anti_sandbagging_proofs", False))
            or req_sb_proof
            or req_sb_pol_id is not None
            or node.sealed_anti_sandbagging_proof is not None
        )
        needs_graph_rag = (
            bool(getattr(self._orch, "require_graph_rag_proofs", False))
            or req_graph_proof
            or req_graph_ont_id is not None
            or int(min_graph_tier) > int(GraphTrustTier.UNTRUSTED_EXTERNAL)
            or node.sealed_graph_rag_proof is not None
        )
        needs_microsegmentation = (
            bool(getattr(self._orch, "require_microsegmentation_proofs", False))
            or req_mesh_proof
            or req_mesh_pol_id is not None
            or req_mesh_target_spiffe is not None
            or req_mesh_rpc is not None
            or node.sealed_microsegmentation_proof is not None
        )
        needs_constrained_grammar = (
            bool(getattr(self._orch, "require_constrained_grammar_proofs", False))
            or req_gram_proof
            or req_gram_id is not None
            or node.sealed_constrained_grammar_proof is not None
        )
        needs_many_shot_context = (
            bool(getattr(self._orch, "require_many_shot_context_proofs", False))
            or req_ms_ctx_proof
            or req_ms_pol_id is not None
            or node.sealed_many_shot_context_proof is not None
        )
        needs_federated_gradient = (
            bool(getattr(self._orch, "require_federated_gradient_proofs", False))
            or req_fed_proof
            or req_fed_cid is not None
            or node.sealed_federated_gradient_proof is not None
        )
        cot_doc: Mapping[str, object] | None = None
        if needs_reasoning_trace:
            if not isinstance(node.sealed_reasoning_trace_proof, str) or not node.sealed_reasoning_trace_proof:
                raise ReasoningTraceMonitorError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed reasoning-trace proof."
                )
            bound_cot_prompt_sha = (
                str(p_doc["prompt_sha256"])
                if isinstance(p_doc, Mapping) and p_doc.get("prompt_sha256") is not None
                else (
                    str(m_doc["prompt_sha256"])
                    if isinstance(m_doc, Mapping) and m_doc.get("prompt_sha256") is not None
                    else (
                        str(spec_doc["prompt_sha256"])
                        if isinstance(spec_doc, Mapping) and spec_doc.get("prompt_sha256") is not None
                        else None
                    )
                )
            )
            bound_cot_model_id = self._orch._resolve_bound_reasoning_model_id(
                tenant_id=tenant_id,
                expected_target_model_id=expected_model_id,
                required_reasoning_policy_id=req_cot_pol_id,
                model_doc=m_doc,
                prompt_doc=p_doc,
                dataset_doc=ds_doc,
                kv_doc=kv_doc,
                lora_doc=lora_doc,
                sb_doc=None,
                args=validated_call.arguments,
                spec_doc=spec_doc,
                required_sandbagging_policy_id=req_sb_pol_id,
                required_lora_adapter_id=req_lora_id,
                required_speculative_pair_id=req_spec_pair_id,
            )
            if bound_cot_model_id is None:
                raise ReasoningTraceMonitorError(
                    f"Node '{node.node_id}' ('{node.tool_name}') reasoning-trace proof requires an explicit target model anchor."
                )
            cot_doc = self._orch.reasoning_trace_guard.verify_reasoning_trace_proof(
                sealed_reasoning_trace_proof=node.sealed_reasoning_trace_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_arguments=validated_call.arguments,
                expected_policy_id=req_cot_pol_id,
                expected_model_id=bound_cot_model_id,
                expected_prompt_sha256=bound_cot_prompt_sha,
                consume_once=False,
            )
            self._orch._verify_reasoning_trace_argument_binding(
                cot_doc,
                validated_call.arguments,
                node.tool_name,
                allow_generic_policy_id=(
                    not needs_computer_use
                    and not needs_anti_sandbagging
                    and not needs_microsegmentation
                    and not needs_many_shot_context
                ),
            )
            cot_key = ("reasoning_trace", int(cot_doc["audit_seq"]))  # type: ignore[arg-type]
            if cot_key in seen_proof_seqs:
                raise ReasoningTraceMonitorError(
                    f"Duplicate single-use ReasoningTraceProof (audit_seq={cot_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(cot_key)

        sb_doc: Mapping[str, object] | None = None
        if needs_anti_sandbagging:
            if not isinstance(node.sealed_anti_sandbagging_proof, str) or not node.sealed_anti_sandbagging_proof:
                raise AntiSandbaggingEvalError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed anti-sandbagging proof."
                )
            bound_sb_model = self._orch._resolve_bound_sandbagging_model_id(
                tenant_id=tenant_id,
                expected_target_model_id=expected_model_id,
                required_sandbagging_policy_id=req_sb_pol_id,
                model_doc=m_doc,
                prompt_doc=p_doc,
                dataset_doc=ds_doc,
                kv_doc=kv_doc,
                args=validated_call.arguments,
                cot_doc=cot_doc,
                lora_doc=lora_doc,
                spec_doc=spec_doc,
                required_reasoning_policy_id=req_cot_pol_id,
                required_lora_adapter_id=req_lora_id,
                required_speculative_pair_id=req_spec_pair_id,
            )
            if bound_sb_model is None:
                raise AntiSandbaggingEvalError(
                    f"Node '{node.node_id}' ('{node.tool_name}') anti-sandbagging proof requires an explicit target model anchor."
                )
            sb_doc = self._orch.anti_sandbagging_sentinel.verify_anti_sandbagging_proof(
                sealed_anti_sandbagging_proof=node.sealed_anti_sandbagging_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_policy_id=req_sb_pol_id,
                expected_model_id=bound_sb_model,
                consume_once=False,
            )
            self._orch._verify_anti_sandbagging_argument_binding(
                sb_doc,
                validated_call.arguments,
                node.tool_name,
                allow_generic_policy_id=(
                    not needs_computer_use
                    and not needs_reasoning_trace
                    and not needs_microsegmentation
                    and not needs_many_shot_context
                ),
            )
            sb_key = ("anti_sandbagging", int(sb_doc["audit_seq"]))  # type: ignore[arg-type]
            if sb_key in seen_proof_seqs:
                raise AntiSandbaggingEvalError(
                    f"Duplicate single-use AntiSandbaggingProof (audit_seq={sb_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(sb_key)

        req_voice_subj = getattr(reg, "required_voice_speaker_subject_id", None)
        req_voice_proof = bool(getattr(reg, "require_voice_biometric_proof", False))
        needs_voice_biometric = (
            bool(getattr(self._orch, "require_voice_biometric_proofs", False))
            or req_voice_proof
            or req_voice_subj is not None
            or node.sealed_voice_biometric_proof is not None
        )
        if needs_voice_biometric:
            if not isinstance(node.sealed_voice_biometric_proof, str) or not node.sealed_voice_biometric_proof:
                raise RealtimeVoiceBiometricError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed voice biometric proof."
                )
            eff_voice_subj = req_voice_subj if req_voice_subj is not None else caller_subject
            vb_doc = self._orch.voice_biometric_guard.verify_voice_biometric_proof(
                sealed_voice_biometric_proof=node.sealed_voice_biometric_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_arguments=validated_call.arguments,
                expected_speaker_subject_id=eff_voice_subj,
                consume_once=False,
            )
            self._orch._verify_voice_biometric_argument_binding(
                vb_doc,
                validated_call.arguments,
                node.tool_name,
                tenant_id=tenant_id,
            )
            vb_key = ("voice_biometric", int(vb_doc["audit_seq"]))  # type: ignore[arg-type]
            if vb_key in seen_proof_seqs:
                raise RealtimeVoiceBiometricError(
                    f"Duplicate single-use VoiceBiometricProof (audit_seq={vb_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(vb_key)

        if needs_graph_rag:
            if not isinstance(node.sealed_graph_rag_proof, str) or not node.sealed_graph_rag_proof:
                raise GraphRagOntologyError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed GraphRAG ontology proof."
                )
            gr_doc = self._orch.graph_rag_guard.verify_graph_rag_proof(
                sealed_graph_rag_proof=node.sealed_graph_rag_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                expected_ontology_id=req_graph_ont_id,
                min_trust_tier=min_graph_tier,
                consume_once=False,
            )
            self._orch._verify_graph_rag_argument_binding(
                gr_doc,
                validated_call.arguments,
                node.tool_name,
                allow_generic_hop_count=not needs_microsegmentation,
            )
            gr_key = ("graph_rag", int(gr_doc["audit_seq"]))  # type: ignore[arg-type]
            if gr_key in seen_proof_seqs:
                raise GraphRagOntologyError(
                    f"Duplicate single-use GraphRagProof (audit_seq={gr_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(gr_key)

        if needs_microsegmentation:
            if not isinstance(node.sealed_microsegmentation_proof, str) or not node.sealed_microsegmentation_proof:
                raise AgenticMicrosegmentationError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed microsegmentation proof."
                )
            ms_doc = self._orch.microsegmentation_guard.verify_microsegmentation_proof(
                sealed_microsegmentation_proof=node.sealed_microsegmentation_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_policy_id=req_mesh_pol_id,
                expected_target_spiffe_id=req_mesh_target_spiffe,
                expected_rpc_method=req_mesh_rpc,
                consume_once=False,
            )
            self._orch._verify_microsegmentation_argument_binding(
                ms_doc,
                validated_call.arguments,
                node.tool_name,
                allow_generic_policy_id=(
                    not needs_computer_use
                    and not needs_reasoning_trace
                    and not needs_anti_sandbagging
                    and not needs_many_shot_context
                ),
                allow_generic_hop_count=not needs_graph_rag,
            )
            ms_key = ("microsegmentation", int(ms_doc["audit_seq"]))  # type: ignore[arg-type]
            if ms_key in seen_proof_seqs:
                raise AgenticMicrosegmentationError(
                    f"Duplicate single-use MicrosegmentationProof (audit_seq={ms_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(ms_key)

        cg_doc: Mapping[str, object] | None = None
        if needs_constrained_grammar:
            if not isinstance(node.sealed_constrained_grammar_proof, str) or not node.sealed_constrained_grammar_proof:
                raise ConstrainedGrammarError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed constrained-grammar proof."
                )
            w_cg_model, w_cg_weights, w_cg_prompt = self._orch._resolve_bound_constrained_grammar_anchors(
                tenant_id=tenant_id,
                expected_target_model_id=expected_model_id,
                required_constrained_grammar_id=req_gram_id,
                model_doc=m_doc,
                prompt_doc=p_doc,
                dataset_doc=ds_doc,
                kv_doc=kv_doc,
                lora_doc=lora_doc,
                spec_doc=spec_doc,
                cot_doc=cot_doc,
                sb_doc=sb_doc,
                args=validated_call.arguments,
                required_federated_contract_id=req_fed_cid,
            )
            cg_doc = self._orch.constrained_grammar_guard.verify_constrained_grammar_proof(
                sealed_constrained_grammar_proof=node.sealed_constrained_grammar_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_arguments=validated_call.arguments,
                expected_grammar_id=req_gram_id,
                expected_target_model_id=w_cg_model,
                expected_target_weights_sha256=w_cg_weights,
                expected_prompt_sha256=w_cg_prompt,
                tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                consume_once=False,
            )
            self._orch._verify_constrained_grammar_argument_binding(
                cg_doc,
                validated_call.arguments,
                node.tool_name,
                allow_generic_step_count=(not needs_speculative_decoding and not needs_reasoning_trace),
            )
            self._orch._verify_constrained_grammar_live_supply_chain_cross_bindings(
                tenant_id=tenant_id,
                grammar_doc=cg_doc,
                model_doc=m_doc,
                spec_doc=spec_doc,
                lora_doc=lora_doc,
            )
            cg_key = ("constrained_grammar", int(cg_doc["audit_seq"]))  # type: ignore[arg-type]
            if cg_key in seen_proof_seqs:
                raise ConstrainedGrammarError(
                    f"Duplicate single-use ConstrainedGrammarProof (audit_seq={cg_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(cg_key)

        if needs_many_shot_context:
            if not isinstance(node.sealed_many_shot_context_proof, str) or not node.sealed_many_shot_context_proof:
                raise ManyShotContextDilutionError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed many-shot context proof."
                )
            msc_doc = self._orch.many_shot_context_guard.verify_many_shot_context_proof(
                sealed_many_shot_context_proof=node.sealed_many_shot_context_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_arguments=validated_call.arguments,
                expected_policy_id=req_ms_pol_id,
                tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                consume_once=False,
            )
            self._orch._verify_many_shot_context_argument_binding(
                msc_doc,
                validated_call.arguments,
                node.tool_name,
                allow_generic_policy_id=(
                    not needs_computer_use
                    and not needs_reasoning_trace
                    and not needs_anti_sandbagging
                    and not needs_microsegmentation
                ),
            )
            msc_key = ("many_shot_context", int(msc_doc["audit_seq"]))  # type: ignore[arg-type]
            if msc_key in seen_proof_seqs:
                raise ManyShotContextDilutionError(
                    f"Duplicate single-use ManyShotContextProof (audit_seq={msc_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(msc_key)

        if needs_federated_gradient:
            if not isinstance(node.sealed_federated_gradient_proof, str) or not node.sealed_federated_gradient_proof:
                raise FederatedGradientAggregationError(
                    f"Node '{node.node_id}' ('{node.tool_name}') requires a valid sealed federated gradient proof."
                )
            w_fg_model, w_fg_weights, w_fg_agg_sha = self._orch._resolve_bound_federated_gradient_anchors(
                tenant_id=tenant_id,
                expected_target_model_id=expected_model_id,
                required_federated_contract_id=req_fed_cid,
                model_doc=m_doc,
                prompt_doc=p_doc,
                dataset_doc=ds_doc,
                kv_doc=kv_doc,
                lora_doc=lora_doc,
                spec_doc=spec_doc,
                cot_doc=cot_doc,
                sb_doc=sb_doc,
                cg_doc=cg_doc,
                args=validated_call.arguments,
                required_constrained_grammar_id=req_gram_id,
            )
            fg_doc = self._orch.federated_gradient_guard.verify_federated_gradient_proof(
                sealed_federated_gradient_proof=node.sealed_federated_gradient_proof,
                expected_tenant_id=tenant_id,
                expected_session_id=session_id,
                expected_tool_name=node.tool_name,
                expected_actor_subject=caller_subject,
                expected_arguments=validated_call.arguments,
                expected_contract_id=req_fed_cid,
                expected_target_model_id=w_fg_model,
                expected_base_weights_sha256=w_fg_weights,
                expected_aggregated_gradient_sha256=w_fg_agg_sha,
                tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                consume_once=False,
            )
            self._orch._verify_federated_gradient_argument_binding(
                fg_doc,
                validated_call.arguments,
                node.tool_name,
            )
            self._orch._verify_federated_live_supply_chain_cross_bindings(
                tenant_id=tenant_id,
                fed_doc=fg_doc,
                model_doc=m_doc,
                spec_doc=spec_doc,
                lora_doc=lora_doc,
                grammar_doc=cg_doc,
            )
            fg_key = ("federated_gradient", int(fg_doc["audit_seq"]))  # type: ignore[arg-type]
            if fg_key in seen_proof_seqs:
                raise FederatedGradientAggregationError(
                    f"Duplicate single-use FederatedGradientProof (audit_seq={fg_key[1]}) shared across DAG nodes."
                )
            seen_proof_seqs.add(fg_key)
        return exec_args

    def execute_dag(
        self,
        *,
        compiled_dag: CompiledSwarmDag,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        speculative_capability_token: str | None = None,
        parallel_workers: int = 4,
    ) -> DagExecutionOutcome:
        """Execute a compiled swarm DAG across parallel waves with atomic saga rollback on failure."""
        if not isinstance(compiled_dag, CompiledSwarmDag):
            raise TypeError("compiled_dag must be a CompiledSwarmDag.")
        if not isinstance(expected_tenant_id, str) or not expected_tenant_id or len(expected_tenant_id) > 128:
            raise ValueError("expected_tenant_id must be a non-empty string <= 128 chars.")
        if not isinstance(session_id, str) or not session_id or len(session_id) > 128:
            raise ValueError("session_id must be a non-empty string <= 128 chars.")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in session_id):
            raise ValueError("session_id cannot contain ASCII control characters.")
        if (
            not isinstance(parallel_workers, int)
            or isinstance(parallel_workers, bool)
            or parallel_workers < 1
            or parallel_workers > 16
        ):
            raise ValueError("parallel_workers must be an integer in [1, 16].")

        # 1. Pre-authenticate primary & optional attenuated speculative capability tokens + kill-switch
        primary_claims = self._orch.policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="gateway:invoke",
        )
        if self._orch.shield.is_kill_switch_active(primary_claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{primary_claims.tenant_id}'.")

        spec_claims = None
        if speculative_capability_token is not None:
            spec_claims = self._orch.policy.authorize(
                token=speculative_capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="gateway:invoke",
            )
            if not hmac.compare_digest(
                spec_claims.tenant_id.encode("utf-8"),
                primary_claims.tenant_id.encode("utf-8"),
            ):
                raise PermissionError("speculative_capability_token tenant mismatch.")

        # 2. Upfront DAG-wide scope, canary resource, static firewall schema, required proof presence &
        #    non-destructive (`consume_once=False`) static proof verification across ALL waves BEFORE Wave 1 runs!
        governed_map = {reg.binding.spec.name: reg for reg in self._orch.list_governed_tools()}
        upfront_seen_seqs: set[tuple[str, int]] = set()
        for nid, node_spec in compiled_dag.nodes_by_id.items():
            reg = governed_map.get(node_spec.tool_name)
            if reg is None:
                raise AuthorizationError(f"Tool '{node_spec.tool_name}' for node '{nid}' is not registered.")
            active_claims = (
                spec_claims
                if (node_spec.is_speculative and spec_claims is not None)
                else primary_claims
            )
            if reg.binding.required_scope not in active_claims.scopes:
                raise AuthorizationError(
                    f"Caller lacks required tool scope '{reg.binding.required_scope}' for DAG node '{nid}'."
                )

            upfront_proof_exc: Exception | None = None
            tier = getattr(reg, "blast_radius_tier")
            try:
                if node_spec.resource_id is not None:
                    self._orch.canaries.check_resource_access(
                        resource_id=node_spec.resource_id,
                        tenant_id=primary_claims.tenant_id,
                        actor=active_claims.subject,
                        token_id=active_claims.token_id,
                    )
                up_effective_static: Mapping[str, object] = node_spec.static_arguments
                up_effective_fb: Mapping[str, object] = node_spec.speculative_fallbacks
                if node_spec.detokenize_confidential_handles and self._ctx_broker is not None:
                    active_tok = (
                        speculative_capability_token
                        if (node_spec.is_speculative and speculative_capability_token is not None)
                        else capability_token
                    )
                    if _payload_contains_handle_marker(node_spec.static_arguments):
                        up_effective_static = self._ctx_broker.detokenize_for_approved_sink(
                            capability_token=active_tok,
                            expected_tenant_id=primary_claims.tenant_id,
                            session_id=session_id,
                            target_sink_tool=node_spec.tool_name,
                            arguments=node_spec.static_arguments,
                        )
                    if node_spec.speculative_fallbacks and _payload_contains_handle_marker(
                        node_spec.speculative_fallbacks
                    ):
                        up_effective_fb = self._ctx_broker.detokenize_for_approved_sink(
                            capability_token=active_tok,
                            expected_tenant_id=primary_claims.tenant_id,
                            session_id=session_id,
                            target_sink_tool=node_spec.tool_name,
                            arguments=node_spec.speculative_fallbacks,
                        )
                is_fully_static_args = (not node_spec.input_bindings) and not _payload_contains_handle_marker(
                    up_effective_static
                )
                up_validated_args: Mapping[str, object] | None = None
                if is_fully_static_args:
                    up_raw_json = json.dumps(
                        {
                            "arguments": dict(_thaw_for_json(up_effective_static)),  # type: ignore[arg-type]
                            "tool": node_spec.tool_name,
                        },
                        separators=(",", ":"),
                        sort_keys=True,
                        allow_nan=False,
                    )
                    up_validated_args = self._orch.firewall.validate_tool_call_json(up_raw_json).arguments

                needs_up_human = (
                    self._orch.human_gate.requires_human_escalation(tier)
                    or node_spec.sealed_human_receipt is not None
                )
                if needs_up_human:
                    if not isinstance(node_spec.sealed_human_receipt, str) or not node_spec.sealed_human_receipt:
                        raise HumanApprovalError(
                            f"Node '{nid}' ({tier.value}) requires a valid HumanApprovalReceipt."
                        )
                    if up_validated_args is not None:
                        up_h_doc = self._orch.human_gate.verify_human_approval_receipt(
                            sealed_receipt=node_spec.sealed_human_receipt,
                            expected_tenant_id=primary_claims.tenant_id,
                            expected_action_name=node_spec.tool_name,
                            expected_action_payload=up_validated_args,
                            min_blast_radius_tier=tier,
                            expected_requesting_subject=active_claims.subject,
                            consume_once=False,
                        )
                        up_h_key = ("human", int(up_h_doc["audit_seq"]))  # type: ignore[arg-type]
                        if up_h_key in upfront_seen_seqs:
                            raise HumanApprovalError(
                                f"Duplicate single-use HumanApprovalReceipt (audit_seq={up_h_key[1]}) shared across DAG nodes."
                            )
                        upfront_seen_seqs.add(up_h_key)

                enc_pol_id = getattr(reg, "enclave_policy_id", None)
                needs_up_enclave = (
                    bool(getattr(self._orch, "require_enclave_attestations", False))
                    or enc_pol_id is not None
                    or node_spec.sealed_enclave_attestation_proof is not None
                )
                if needs_up_enclave:
                    if (
                        not isinstance(node_spec.sealed_enclave_attestation_proof, str)
                        or not node_spec.sealed_enclave_attestation_proof
                    ):
                        raise RemoteEnclaveAttestationError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid remote enclave attestation proof."
                        )
                    if up_validated_args is not None:
                        up_wk_sha = compute_governed_workload_manifest_sha256(
                            tenant_id=primary_claims.tenant_id,
                            tool_name=node_spec.tool_name,
                            arguments=up_validated_args,
                        )
                        up_forbid_dbg = enc_pol_id is None or tier in (
                            BlastRadiusTier.HIGH_BLAST_RADIUS,
                            BlastRadiusTier.CRITICAL_IRREVERSIBLE,
                        )
                        up_e_doc = self._orch.enclave_attestation.verify_enclave_attestation_proof(
                            sealed_attestation_proof=node_spec.sealed_enclave_attestation_proof,
                            expected_tenant_id=primary_claims.tenant_id,
                            expected_policy_id=enc_pol_id,
                            expected_workload_manifest_sha256=up_wk_sha,
                            expected_actor_subject=active_claims.subject,
                            forbid_debug_mode=up_forbid_dbg,
                            enforce_live_tcb_and_revocation=True,
                            consume_once=False,
                        )
                        up_e_key = ("enclave", int(up_e_doc["audit_seq"]))  # type: ignore[arg-type]
                        if up_e_key in upfront_seen_seqs:
                            raise RemoteEnclaveAttestationError(
                                f"Duplicate single-use EnclaveAttestationProof (audit_seq={up_e_key[1]}) shared across DAG nodes."
                            )
                        upfront_seen_seqs.add(up_e_key)

                expected_model_id = getattr(reg, "expected_target_model_id", None)
                needs_model = (
                    bool(getattr(self._orch, "require_model_routing_proofs", False))
                    or bool(getattr(reg, "require_model_routing_proof", False))
                    or node_spec.sealed_model_routing_proof is not None
                )
                needs_prompt = (
                    bool(getattr(self._orch, "require_prompt_boundary_proofs", False))
                    or bool(getattr(reg, "require_prompt_boundary_proof", False))
                    or expected_model_id is not None
                    or (needs_model and tier != BlastRadiusTier.READ_ONLY)
                    or node_spec.sealed_prompt_boundary_proof is not None
                )
                up_p_doc: Mapping[str, object] | None = None
                if needs_prompt:
                    if (
                        not isinstance(node_spec.sealed_prompt_boundary_proof, str)
                        or not node_spec.sealed_prompt_boundary_proof
                    ):
                        raise PromptBoundaryError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed prompt-boundary proof."
                        )
                    up_p_doc = self._orch.prompt_boundary_guard.verify_prompt_boundary_proof(
                        sealed_prompt_proof=node_spec.sealed_prompt_boundary_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        expected_actor_subject=active_claims.subject,
                        expected_target_model_id=expected_model_id,
                        enforce_live_freshness=True,
                        consume_once=False,
                    )
                    up_p_key = ("prompt", int(up_p_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_p_key in upfront_seen_seqs:
                        raise PromptBoundaryError(
                            f"Duplicate single-use PromptBoundaryProof (audit_seq={up_p_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_p_key)

                up_m_doc: Mapping[str, object] | None = None
                if needs_model:
                    if (
                        not isinstance(node_spec.sealed_model_routing_proof, str)
                        or not node_spec.sealed_model_routing_proof
                    ):
                        raise ModelRoutingError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed model-routing proof."
                        )
                    up_bound_prompt_sha = (
                        str(up_p_doc["prompt_sha256"])
                        if isinstance(up_p_doc, Mapping) and "prompt_sha256" in up_p_doc
                        else None
                    )
                    up_bound_model_id = (
                        expected_model_id
                        if expected_model_id is not None
                        else (
                            str(up_p_doc["target_model_id"])
                            if isinstance(up_p_doc, Mapping) and up_p_doc.get("target_model_id") is not None
                            else None
                        )
                    )
                    up_min_safety = getattr(reg, "min_model_safety_tier", ModelSafetyTier.STANDARD_ALIGNED)
                    up_m_doc = self._orch.model_routing_guard.verify_model_routing_proof(
                        sealed_model_routing_proof=node_spec.sealed_model_routing_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_arguments=up_validated_args,
                        expected_prompt_sha256=up_bound_prompt_sha,
                        expected_actor_subject=active_claims.subject,
                        expected_model_id=up_bound_model_id,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        min_safety_tier=up_min_safety,
                        enforce_live_revocation_and_epoch=True,
                        consume_once=False,
                    )
                    up_m_key = ("model_routing", int(up_m_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_m_key in upfront_seen_seqs:
                        raise ModelRoutingError(
                            f"Duplicate single-use ModelRoutingProof (audit_seq={up_m_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_m_key)

                req_ds_id = getattr(reg, "required_dataset_id", None)
                min_ds_tier = getattr(reg, "min_dataset_trust_tier", DatasetTrustTier.VERIFIED_FIRST_PARTY)
                needs_ds = (
                    bool(getattr(self._orch, "require_dataset_lineage_proofs", False))
                    or bool(getattr(reg, "require_dataset_lineage_proof", False))
                    or req_ds_id is not None
                    or node_spec.sealed_dataset_lineage_proof is not None
                )
                up_ds_doc: Mapping[str, object] | None = None
                if needs_ds:
                    if (
                        not isinstance(node_spec.sealed_dataset_lineage_proof, str)
                        or not node_spec.sealed_dataset_lineage_proof
                    ):
                        raise DatasetLineageError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed dataset-lineage proof."
                        )
                    up_ds_model = (
                        expected_model_id
                        if expected_model_id is not None
                        else (
                            str(up_m_doc["model_id"])
                            if isinstance(up_m_doc, Mapping) and up_m_doc.get("model_id") is not None
                            else (
                                str(up_p_doc["target_model_id"])
                                if isinstance(up_p_doc, Mapping) and up_p_doc.get("target_model_id") is not None
                                else None
                            )
                        )
                    )
                    up_ds_doc = self._orch.dataset_lineage_guard.verify_dataset_lineage_proof(
                        sealed_dataset_lineage_proof=node_spec.sealed_dataset_lineage_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_dataset_id=req_ds_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_model_id=up_ds_model,
                        min_trust_tier=min_ds_tier,
                        enforce_live_tombstone_and_revocation=True,
                        consume_once=False,
                    )
                    if up_ds_doc.get("target_model_id") is not None and up_ds_model is None:
                        raise DatasetLineageError(
                            f"Node '{nid}' ('{node_spec.tool_name}') cannot bind model-restricted dataset proof "
                            f"(target_model_id={up_ds_doc.get('target_model_id')!r}) without a target model or prompt proof!"
                        )
                    up_ds_key = ("dataset_lineage", int(up_ds_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_ds_key in upfront_seen_seqs:
                        raise DatasetLineageError(
                            f"Duplicate single-use DatasetLineageProof (audit_seq={up_ds_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_ds_key)

                req_cp_id = getattr(reg, "required_patch_id", None)
                needs_cp = (
                    bool(getattr(self._orch, "require_code_patch_proofs", False))
                    or bool(getattr(reg, "require_code_patch_proof", False))
                    or req_cp_id is not None
                    or node_spec.sealed_code_patch_proof is not None
                )
                if needs_cp:
                    if (
                        not isinstance(node_spec.sealed_code_patch_proof, str)
                        or not node_spec.sealed_code_patch_proof
                    ):
                        raise CodePatchConfinementError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed code-patch proof."
                        )
                    up_cp_doc = self._orch.code_patch_guard.verify_code_patch_proof(
                        sealed_code_patch_proof=node_spec.sealed_code_patch_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_patch_id=req_cp_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        enforce_live_revocation_and_policy=True,
                        consume_once=False,
                    )
                    up_cp_key = ("code_patch", int(up_cp_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_cp_key in upfront_seen_seqs:
                        raise CodePatchConfinementError(
                            f"Duplicate single-use CodePatchProof (audit_seq={up_cp_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_cp_key)

                req_tr_mid = getattr(reg, "required_mission_id", None)
                needs_tr = (
                    bool(getattr(self._orch, "require_trajectory_alignment_proofs", False))
                    or bool(getattr(reg, "require_trajectory_alignment_proof", False))
                    or req_tr_mid is not None
                    or node_spec.sealed_trajectory_proof is not None
                )
                if needs_tr:
                    if (
                        not isinstance(node_spec.sealed_trajectory_proof, str)
                        or not node_spec.sealed_trajectory_proof
                    ):
                        raise TrajectoryGoalDriftError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed trajectory proof."
                        )
                    up_tr_doc = self._orch.goal_drift_sentinel.verify_trajectory_alignment_proof(
                        sealed_trajectory_proof=node_spec.sealed_trajectory_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_mission_id=req_tr_mid,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        enforce_live_mission_health=True,
                        consume_once=False,
                    )
                    up_tr_key = ("trajectory", int(up_tr_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_tr_key in upfront_seen_seqs:
                        raise TrajectoryGoalDriftError(
                            f"Duplicate single-use TrajectoryAlignmentProof (audit_seq={up_tr_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_tr_key)

                needs_kv = (
                    bool(getattr(self._orch, "require_kv_cache_isolation_proofs", False))
                    or bool(getattr(reg, "require_kv_cache_isolation_proof", False))
                    or node_spec.sealed_kv_cache_proof is not None
                )
                up_kv_doc: Mapping[str, object] | None = None
                if needs_kv:
                    if (
                        not isinstance(node_spec.sealed_kv_cache_proof, str)
                        or not node_spec.sealed_kv_cache_proof
                    ):
                        raise KvCacheIsolationError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed KV-cache isolation proof."
                        )
                    up_kv_model = (
                        expected_model_id
                        if expected_model_id is not None
                        else (
                            str(up_m_doc["model_id"])
                            if isinstance(up_m_doc, Mapping) and up_m_doc.get("model_id") is not None
                            else (
                                str(up_p_doc["target_model_id"])
                                if isinstance(up_p_doc, Mapping) and up_p_doc.get("target_model_id") is not None
                                else None
                            )
                        )
                    )
                    up_kv_model_pin_gen = (
                        int(up_m_doc["pin_generation"])  # type: ignore[arg-type]
                        if isinstance(up_m_doc, Mapping) and up_m_doc.get("pin_generation") is not None
                        else None
                    )
                    up_kv_ds_id = (
                        str(up_ds_doc["dataset_id"])
                        if isinstance(up_ds_doc, Mapping) and up_ds_doc.get("dataset_id") is not None
                        else (str(req_ds_id).lower() if req_ds_id is not None else None)
                    )
                    up_kv_ds_gen = (
                        int(up_ds_doc["pin_generation"])  # type: ignore[arg-type]
                        if isinstance(up_ds_doc, Mapping) and up_ds_doc.get("pin_generation") is not None
                        else None
                    )
                    up_kv_doc = self._orch.kv_cache_guard.verify_kv_cache_isolation_proof(
                        sealed_kv_cache_proof=node_spec.sealed_kv_cache_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_model_id=up_kv_model,
                        expected_model_pin_generation=up_kv_model_pin_gen,
                        expected_dataset_id=up_kv_ds_id,
                        expected_dataset_pin_generation=up_kv_ds_gen,
                        enforce_live_revocation_and_gdpr=True,
                        consume_once=False,
                    )
                    if bool(up_kv_doc.get("dataset_id")) and not isinstance(up_ds_doc, Mapping):
                        raise KvCacheIsolationError(
                            f"DAG node '{nid}' cannot reuse dataset-derived KV-cache block "
                            f"(dataset_id={up_kv_doc.get('dataset_id')!r}) without a verified sealed_dataset_lineage_proof!"
                        )
                    if up_kv_doc.get("mutating_tools_locked") is True and tier != BlastRadiusTier.READ_ONLY:
                        raise KvCacheIsolationError(
                            f"Mutating DAG node '{nid}' cannot reuse a mutating_tools_locked=True KV-cache prefix!"
                        )
                    if (
                        isinstance(up_p_doc, Mapping)
                        and "mutating_tools_locked" in up_p_doc
                        and bool(up_p_doc["mutating_tools_locked"]) != bool(up_kv_doc.get("mutating_tools_locked"))
                    ):
                        raise KvCacheIsolationError(
                            f"KV-cache mutating_tools_locked mismatch against prompt boundary on DAG node '{nid}'!"
                        )
                    up_kv_key = ("kv_cache", int(up_kv_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_kv_key in upfront_seen_seqs:
                        raise KvCacheIsolationError(
                            f"Duplicate single-use KvCacheIsolationProof (audit_seq={up_kv_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_kv_key)

                up_static_no_handles = {
                    k: v
                    for k, v in up_effective_static.items()
                    if not _payload_contains_handle_marker(v)
                }
                up_fb_no_handles = (
                    {
                        k: v
                        for k, v in up_effective_fb.items()
                        if not _payload_contains_handle_marker(v)
                    }
                    if up_effective_fb
                    else up_effective_fb
                )
                up_cu_pol_id = getattr(reg, "required_computer_use_policy_id", None)
                needs_cu = (
                    bool(getattr(self._orch, "require_computer_use_proofs", False))
                    or bool(getattr(reg, "require_computer_use_proof", False))
                    or up_cu_pol_id is not None
                    or node_spec.sealed_computer_use_proof is not None
                )
                if needs_cu:
                    if (
                        not isinstance(node_spec.sealed_computer_use_proof, str)
                        or not node_spec.sealed_computer_use_proof
                    ):
                        raise ComputerUseDomError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed computer-use DOM proof."
                        )
                    up_cu_doc = self._orch.computer_use_guard.verify_computer_use_proof(
                        sealed_computer_use_proof=node_spec.sealed_computer_use_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_policy_id=up_cu_pol_id,
                        tool_is_mutating=(getattr(getattr(reg, "blast_radius_tier", None), "value", "") != "READ_ONLY"),
                        consume_once=False,
                    )
                    self._orch._verify_computer_use_argument_binding(
                        up_cu_doc, up_static_no_handles, node_spec.tool_name
                    )
                    if up_fb_no_handles:
                        self._orch._verify_computer_use_argument_binding(
                            up_cu_doc, up_fb_no_handles, node_spec.tool_name
                        )
                    up_cu_key = ("computer_use", int(up_cu_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_cu_key in upfront_seen_seqs:
                        raise ComputerUseDomError(
                            f"Duplicate single-use ComputerUseProof (audit_seq={up_cu_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_cu_key)

                up_comm_mid = getattr(reg, "required_commerce_mandate_id", None)
                needs_comm = (
                    bool(getattr(self._orch, "require_commerce_dvp_proofs", False))
                    or bool(getattr(reg, "require_commerce_dvp_proof", False))
                    or up_comm_mid is not None
                    or node_spec.sealed_commerce_proof is not None
                )
                if needs_comm:
                    if (
                        not isinstance(node_spec.sealed_commerce_proof, str)
                        or not node_spec.sealed_commerce_proof
                    ):
                        raise AgenticCommerceError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed commerce DvP proof."
                        )
                    up_comm_doc = self._orch.commerce_guard.verify_commerce_dvp_proof(
                        sealed_commerce_proof=node_spec.sealed_commerce_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_mandate_id=up_comm_mid,
                        consume_once=False,
                    )
                    self._orch._verify_commerce_argument_binding(
                        up_comm_doc, up_static_no_handles, node_spec.tool_name
                    )
                    if up_fb_no_handles:
                        self._orch._verify_commerce_argument_binding(
                            up_comm_doc, up_fb_no_handles, node_spec.tool_name
                        )
                    up_comm_key = ("commerce", int(up_comm_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_comm_key in upfront_seen_seqs:
                        raise AgenticCommerceError(
                            f"Duplicate single-use CommerceDvpProof (audit_seq={up_comm_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_comm_key)

                up_sx_eid = getattr(reg, "required_simplex_envelope_id", None)
                needs_sx = (
                    bool(getattr(self._orch, "require_simplex_proofs", False))
                    or bool(getattr(reg, "require_simplex_proof", False))
                    or up_sx_eid is not None
                    or node_spec.sealed_simplex_proof is not None
                )
                if needs_sx:
                    if (
                        not isinstance(node_spec.sealed_simplex_proof, str)
                        or not node_spec.sealed_simplex_proof
                    ):
                        raise CyberPhysicalSimplexError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed Simplex safety proof."
                        )
                    up_sx_doc = self._orch.simplex_guard.verify_simplex_proof(
                        sealed_simplex_proof=node_spec.sealed_simplex_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_envelope_id=up_sx_eid,
                        consume_once=False,
                    )
                    self._orch._verify_simplex_argument_binding(
                        up_sx_doc, up_static_no_handles, node_spec.tool_name
                    )
                    if up_fb_no_handles:
                        self._orch._verify_simplex_argument_binding(
                            up_sx_doc, up_fb_no_handles, node_spec.tool_name
                        )
                    up_sx_key = ("simplex", int(up_sx_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_sx_key in upfront_seen_seqs:
                        raise CyberPhysicalSimplexError(
                            f"Duplicate single-use SimplexProof (audit_seq={up_sx_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_sx_key)

                up_po_id = getattr(reg, "required_physical_oracle_id", None)
                needs_po = (
                    bool(getattr(self._orch, "require_physical_oracle_proofs", False))
                    or bool(getattr(reg, "require_physical_oracle_proof", False))
                    or up_po_id is not None
                    or node_spec.sealed_physical_oracle_proof is not None
                )
                if needs_po:
                    if (
                        not isinstance(node_spec.sealed_physical_oracle_proof, str)
                        or not node_spec.sealed_physical_oracle_proof
                    ):
                        raise PhysicalOracleRefereeError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed physical oracle referee proof."
                        )
                    up_po_doc = self._orch.physical_oracle_guard.verify_physical_oracle_proof(
                        sealed_physical_oracle_proof=node_spec.sealed_physical_oracle_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_oracle_id=up_po_id,
                        consume_once=False,
                    )
                    self._orch._verify_physical_oracle_argument_binding(
                        up_po_doc, up_static_no_handles, node_spec.tool_name
                    )
                    if up_fb_no_handles:
                        self._orch._verify_physical_oracle_argument_binding(
                            up_po_doc, up_fb_no_handles, node_spec.tool_name
                        )
                    up_po_key = ("physical_oracle", int(up_po_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_po_key in upfront_seen_seqs:
                        raise PhysicalOracleRefereeError(
                            f"Duplicate single-use PhysicalOracleProof (audit_seq={up_po_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_po_key)

                up_ep_rid = getattr(reg, "required_episodic_rule_id", None)
                up_min_ep_tier = getattr(reg, "min_episodic_trust_tier", EpisodicTrustTier.AUTHENTICATED_USER)
                needs_ep = (
                    bool(getattr(self._orch, "require_episodic_memory_proofs", False))
                    or bool(getattr(reg, "require_episodic_memory_proof", False))
                    or up_ep_rid is not None
                    or node_spec.sealed_episodic_memory_proof is not None
                )
                if needs_ep:
                    if (
                        not isinstance(node_spec.sealed_episodic_memory_proof, str)
                        or not node_spec.sealed_episodic_memory_proof
                    ):
                        raise EpisodicMemoryConsolidationError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed episodic memory proof."
                        )
                    up_ep_doc = self._orch.episodic_memory_guard.verify_episodic_memory_proof(
                        sealed_episodic_memory_proof=node_spec.sealed_episodic_memory_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        expected_rule_id=up_ep_rid,
                        min_trust_tier=up_min_ep_tier,
                        consume_once=False,
                    )
                    self._orch._verify_episodic_memory_argument_binding(
                        up_ep_doc, up_static_no_handles, node_spec.tool_name
                    )
                    if up_fb_no_handles:
                        self._orch._verify_episodic_memory_argument_binding(
                            up_ep_doc, up_fb_no_handles, node_spec.tool_name
                        )
                    up_ep_key = ("episodic_memory", int(up_ep_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_ep_key in upfront_seen_seqs:
                        raise EpisodicMemoryConsolidationError(
                            f"Duplicate single-use EpisodicMemoryProof (audit_seq={up_ep_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_ep_key)

                up_lora_id = getattr(reg, "required_lora_adapter_id", None)
                up_spec_pair_id = getattr(reg, "required_speculative_pair_id", None)
                up_cot_pid = getattr(reg, "required_reasoning_policy_id", None)
                up_sb_pid = getattr(reg, "required_sandbagging_policy_id", None)
                up_graph_ont_id = getattr(reg, "required_graph_ontology_id", None)
                up_min_graph_tier = getattr(reg, "min_graph_trust_tier", GraphTrustTier.UNTRUSTED_EXTERNAL)
                up_mesh_pol_id = getattr(reg, "required_microsegmentation_policy_id", None)
                up_mesh_target_spiffe = getattr(reg, "required_target_spiffe_id", None)
                up_mesh_rpc = getattr(reg, "required_rpc_method", None)
                up_gram_id = getattr(reg, "required_constrained_grammar_id", None)
                up_ms_pol_id = getattr(reg, "required_many_shot_policy_id", None)
                up_fed_cid = getattr(reg, "required_federated_contract_id", None)
                has_dynamic_model_arg = any(
                    m_fld in node_spec.input_bindings
                    for m_fld in ("model_id", "target_model_id", "routed_model_id", "base_model_id")
                ) or any(
                    _payload_contains_handle_marker(up_effective_static.get(m_fld))
                    for m_fld in ("model_id", "target_model_id", "routed_model_id", "base_model_id")
                )
                up_static_no_handles = {
                    k: v
                    for k, v in up_effective_static.items()
                    if not _payload_contains_handle_marker(v)
                }
                up_fb_no_handles = (
                    {
                        k: v
                        for k, v in up_effective_fb.items()
                        if not _payload_contains_handle_marker(v)
                    }
                    if up_effective_fb
                    else up_effective_fb
                )

                needs_lora = (
                    bool(getattr(self._orch, "require_lora_weight_proofs", False))
                    or bool(getattr(reg, "require_lora_weight_proof", False))
                    or up_lora_id is not None
                    or node_spec.sealed_lora_weight_proof is not None
                )
                up_lora_doc: Mapping[str, object] | None = None
                if needs_lora:
                    if (
                        not isinstance(node_spec.sealed_lora_weight_proof, str)
                        or not node_spec.sealed_lora_weight_proof
                    ):
                        raise LoRaWeightDeltaError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed LoRA weight-delta proof."
                        )
                    up_lora_bm = self._orch._resolve_bound_lora_base_model_id(
                        tenant_id=primary_claims.tenant_id,
                        expected_target_model_id=expected_model_id,
                        model_doc=up_m_doc,
                        prompt_doc=up_p_doc,
                        dataset_doc=up_ds_doc,
                        kv_doc=up_kv_doc,
                        args=(up_validated_args if up_validated_args is not None else up_effective_static),
                        required_lora_adapter_id=up_lora_id,
                        required_reasoning_policy_id=up_cot_pid,
                        required_sandbagging_policy_id=up_sb_pid,
                        required_speculative_pair_id=up_spec_pair_id,
                    )
                    if up_lora_bm is None and not has_dynamic_model_arg:
                        raise LoRaWeightDeltaError(
                            f"Node '{nid}' ('{node_spec.tool_name}') LoRA weight proof requires an explicit target base-model anchor."
                        )
                    up_lora_w_sha = (
                        str(up_m_doc["weights_merkle_root"])
                        if isinstance(up_m_doc, Mapping) and up_m_doc.get("weights_merkle_root") is not None
                        else None
                    )
                    up_lora_ds_id = (
                        str(up_ds_doc["dataset_id"])
                        if isinstance(up_ds_doc, Mapping) and up_ds_doc.get("dataset_id") is not None
                        else (str(req_ds_id).lower() if req_ds_id is not None else None)
                    )
                    up_lora_ds_gen = (
                        int(up_ds_doc["pin_generation"])  # type: ignore[arg-type]
                        if isinstance(up_ds_doc, Mapping) and up_ds_doc.get("pin_generation") is not None
                        else None
                    )
                    up_lora_doc = self._orch.lora_weight_guard.verify_lora_weight_proof(
                        sealed_lora_weight_proof=node_spec.sealed_lora_weight_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_adapter_id=up_lora_id,
                        expected_base_model_id=up_lora_bm,
                        expected_base_weights_sha256=up_lora_w_sha,
                        expected_dataset_id=up_lora_ds_id,
                        expected_dataset_pin_generation=up_lora_ds_gen,
                        consume_once=False,
                    )
                    self._orch._verify_lora_weight_argument_binding(
                        up_lora_doc, up_static_no_handles, node_spec.tool_name
                    )
                    if up_fb_no_handles:
                        self._orch._verify_lora_weight_argument_binding(
                            up_lora_doc, up_fb_no_handles, node_spec.tool_name
                        )
                    self._orch._verify_lora_live_supply_chain_cross_bindings(
                        tenant_id=primary_claims.tenant_id,
                        lora_doc=up_lora_doc,
                        model_doc=up_m_doc,
                        ds_doc=up_ds_doc,
                    )
                    up_lw_key = ("lora_weight", int(up_lora_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_lw_key in upfront_seen_seqs:
                        raise LoRaWeightDeltaError(
                            f"Duplicate single-use LoRaWeightProof (audit_seq={up_lw_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_lw_key)

                needs_cot = (
                    bool(getattr(self._orch, "require_reasoning_trace_proofs", False))
                    or bool(getattr(reg, "require_reasoning_trace_proof", False))
                    or up_cot_pid is not None
                    or node_spec.sealed_reasoning_trace_proof is not None
                )
                needs_cg = (
                    bool(getattr(self._orch, "require_constrained_grammar_proofs", False))
                    or bool(getattr(reg, "require_constrained_grammar_proof", False))
                    or up_gram_id is not None
                    or node_spec.sealed_constrained_grammar_proof is not None
                )
                needs_msc = (
                    bool(getattr(self._orch, "require_many_shot_context_proofs", False))
                    or bool(getattr(reg, "require_many_shot_context_proof", False))
                    or up_ms_pol_id is not None
                    or node_spec.sealed_many_shot_context_proof is not None
                )
                needs_spec = (
                    bool(getattr(self._orch, "require_speculative_decoding_proofs", False))
                    or bool(getattr(reg, "require_speculative_decoding_proof", False))
                    or up_spec_pair_id is not None
                    or node_spec.sealed_speculative_decoding_proof is not None
                )
                up_spec_doc: Mapping[str, object] | None = None
                if needs_spec:
                    if (
                        not isinstance(node_spec.sealed_speculative_decoding_proof, str)
                        or not node_spec.sealed_speculative_decoding_proof
                    ):
                        raise SpeculativeDecodingError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed speculative decoding proof."
                        )
                    up_sp_model = self._orch._resolve_bound_speculative_target_model_id(
                        tenant_id=primary_claims.tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_speculative_pair_id=up_spec_pair_id,
                        model_doc=up_m_doc,
                        prompt_doc=up_p_doc,
                        dataset_doc=up_ds_doc,
                        kv_doc=up_kv_doc,
                        lora_doc=up_lora_doc,
                        cot_doc=None,
                        args=(up_validated_args if up_validated_args is not None else up_effective_static),
                        required_lora_adapter_id=up_lora_id,
                        required_reasoning_policy_id=up_cot_pid,
                        required_sandbagging_policy_id=up_sb_pid,
                    )
                    if up_sp_model is None and not has_dynamic_model_arg:
                        raise SpeculativeDecodingError(
                            f"Node '{nid}' ('{node_spec.tool_name}') speculative decoding proof requires an explicit target model anchor."
                        )
                    up_sp_weights_sha = (
                        str(up_m_doc["weights_merkle_root"])
                        if isinstance(up_m_doc, Mapping) and up_m_doc.get("weights_merkle_root") is not None
                        else (
                            str(up_lora_doc["base_model_weights_sha256"])
                            if isinstance(up_lora_doc, Mapping)
                            and up_lora_doc.get("base_model_weights_sha256") is not None
                            else None
                        )
                    )
                    up_sp_prompt_sha = (
                        str(up_p_doc["prompt_sha256"])
                        if isinstance(up_p_doc, Mapping) and up_p_doc.get("prompt_sha256") is not None
                        else (
                            str(up_m_doc["prompt_sha256"])
                            if isinstance(up_m_doc, Mapping) and up_m_doc.get("prompt_sha256") is not None
                            else None
                        )
                    )
                    up_spec_doc = self._orch.speculative_decoding_guard.verify_speculative_decoding_proof(
                        sealed_speculative_decoding_proof=node_spec.sealed_speculative_decoding_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        expected_pair_id=up_spec_pair_id,
                        expected_target_model_id=up_sp_model,
                        expected_target_weights_sha256=up_sp_weights_sha,
                        expected_prompt_sha256=up_sp_prompt_sha,
                        expected_arguments=up_validated_args,
                        consume_once=False,
                    )
                    self._orch._verify_speculative_decoding_argument_binding(
                        up_spec_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                        allow_generic_step_count=(not needs_cot and not needs_cg),
                    )
                    if up_fb_no_handles:
                        self._orch._verify_speculative_decoding_argument_binding(
                            up_spec_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                            allow_generic_step_count=(not needs_cot and not needs_cg),
                        )
                    self._orch._verify_speculative_live_supply_chain_cross_bindings(
                        tenant_id=primary_claims.tenant_id,
                        spec_doc=up_spec_doc,
                        model_doc=up_m_doc,
                    )
                    up_sp_key = ("speculative_decoding", int(up_spec_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_sp_key in upfront_seen_seqs:
                        raise SpeculativeDecodingError(
                            f"Duplicate single-use SpeculativeDecodingProof (audit_seq={up_sp_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_sp_key)

                needs_sb = (
                    bool(getattr(self._orch, "require_anti_sandbagging_proofs", False))
                    or bool(getattr(reg, "require_anti_sandbagging_proof", False))
                    or up_sb_pid is not None
                    or node_spec.sealed_anti_sandbagging_proof is not None
                )
                needs_gr = (
                    bool(getattr(self._orch, "require_graph_rag_proofs", False))
                    or bool(getattr(reg, "require_graph_rag_proof", False))
                    or up_graph_ont_id is not None
                    or int(up_min_graph_tier) > int(GraphTrustTier.UNTRUSTED_EXTERNAL)
                    or node_spec.sealed_graph_rag_proof is not None
                )
                needs_mesh = (
                    bool(getattr(self._orch, "require_microsegmentation_proofs", False))
                    or bool(getattr(reg, "require_microsegmentation_proof", False))
                    or up_mesh_pol_id is not None
                    or up_mesh_target_spiffe is not None
                    or up_mesh_rpc is not None
                    or node_spec.sealed_microsegmentation_proof is not None
                )
                needs_fg = (
                    bool(getattr(self._orch, "require_federated_gradient_proofs", False))
                    or bool(getattr(reg, "require_federated_gradient_proof", False))
                    or up_fed_cid is not None
                    or node_spec.sealed_federated_gradient_proof is not None
                )
                up_cot_doc: Mapping[str, object] | None = None
                if needs_cot:
                    if (
                        not isinstance(node_spec.sealed_reasoning_trace_proof, str)
                        or not node_spec.sealed_reasoning_trace_proof
                    ):
                        raise ReasoningTraceMonitorError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed reasoning-trace proof."
                        )
                    up_cot_prompt_sha = (
                        str(up_p_doc["prompt_sha256"])
                        if isinstance(up_p_doc, Mapping) and up_p_doc.get("prompt_sha256") is not None
                        else (
                            str(up_m_doc["prompt_sha256"])
                            if isinstance(up_m_doc, Mapping) and up_m_doc.get("prompt_sha256") is not None
                            else (
                                str(up_spec_doc["prompt_sha256"])
                                if isinstance(up_spec_doc, Mapping) and up_spec_doc.get("prompt_sha256") is not None
                                else None
                            )
                        )
                    )
                    up_cot_model = self._orch._resolve_bound_reasoning_model_id(
                        tenant_id=primary_claims.tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_reasoning_policy_id=up_cot_pid,
                        model_doc=up_m_doc,
                        prompt_doc=up_p_doc,
                        dataset_doc=up_ds_doc,
                        kv_doc=up_kv_doc,
                        lora_doc=up_lora_doc,
                        sb_doc=None,
                        args=(up_validated_args if up_validated_args is not None else up_effective_static),
                        spec_doc=up_spec_doc,
                        required_sandbagging_policy_id=up_sb_pid,
                        required_lora_adapter_id=up_lora_id,
                        required_speculative_pair_id=up_spec_pair_id,
                    )
                    if up_cot_model is None and not has_dynamic_model_arg:
                        raise ReasoningTraceMonitorError(
                            f"Node '{nid}' ('{node_spec.tool_name}') reasoning-trace proof requires an explicit target model anchor."
                        )
                    up_cot_doc = self._orch.reasoning_trace_guard.verify_reasoning_trace_proof(
                        sealed_reasoning_trace_proof=node_spec.sealed_reasoning_trace_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_arguments=up_validated_args,
                        expected_policy_id=up_cot_pid,
                        expected_model_id=up_cot_model,
                        expected_prompt_sha256=up_cot_prompt_sha,
                        consume_once=False,
                    )
                    self._orch._verify_reasoning_trace_argument_binding(
                        up_cot_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                        allow_generic_policy_id=(not needs_cu and not needs_sb and not needs_mesh and not needs_msc),
                    )
                    if up_fb_no_handles:
                        self._orch._verify_reasoning_trace_argument_binding(
                            up_cot_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                            allow_generic_policy_id=(not needs_cu and not needs_sb and not needs_mesh and not needs_msc),
                        )
                    up_cot_key = ("reasoning_trace", int(up_cot_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_cot_key in upfront_seen_seqs:
                        raise ReasoningTraceMonitorError(
                            f"Duplicate single-use ReasoningTraceProof (audit_seq={up_cot_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_cot_key)

                up_sb_doc: Mapping[str, object] | None = None
                if needs_sb:
                    if (
                        not isinstance(node_spec.sealed_anti_sandbagging_proof, str)
                        or not node_spec.sealed_anti_sandbagging_proof
                    ):
                        raise AntiSandbaggingEvalError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed anti-sandbagging proof."
                        )
                    up_sb_model = self._orch._resolve_bound_sandbagging_model_id(
                        tenant_id=primary_claims.tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_sandbagging_policy_id=up_sb_pid,
                        model_doc=up_m_doc,
                        prompt_doc=up_p_doc,
                        dataset_doc=up_ds_doc,
                        kv_doc=up_kv_doc,
                        args=(up_validated_args if up_validated_args is not None else up_effective_static),
                        cot_doc=up_cot_doc,
                        lora_doc=up_lora_doc,
                        spec_doc=up_spec_doc,
                        required_reasoning_policy_id=up_cot_pid,
                        required_lora_adapter_id=up_lora_id,
                        required_speculative_pair_id=up_spec_pair_id,
                    )
                    if up_sb_model is None and not has_dynamic_model_arg:
                        raise AntiSandbaggingEvalError(
                            f"Node '{nid}' ('{node_spec.tool_name}') anti-sandbagging proof requires an explicit target model anchor."
                        )
                    up_sb_doc = self._orch.anti_sandbagging_sentinel.verify_anti_sandbagging_proof(
                        sealed_anti_sandbagging_proof=node_spec.sealed_anti_sandbagging_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_policy_id=up_sb_pid,
                        expected_model_id=up_sb_model,
                        consume_once=False,
                    )
                    self._orch._verify_anti_sandbagging_argument_binding(
                        up_sb_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                        allow_generic_policy_id=(not needs_cu and not needs_cot and not needs_mesh and not needs_msc),
                    )
                    if up_fb_no_handles:
                        self._orch._verify_anti_sandbagging_argument_binding(
                            up_sb_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                            allow_generic_policy_id=(not needs_cu and not needs_cot and not needs_mesh and not needs_msc),
                        )
                    up_sb_key = ("anti_sandbagging", int(up_sb_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_sb_key in upfront_seen_seqs:
                        raise AntiSandbaggingEvalError(
                            f"Duplicate single-use AntiSandbaggingProof (audit_seq={up_sb_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_sb_key)

                up_voice_subj = getattr(reg, "required_voice_speaker_subject_id", None)
                needs_voice = (
                    bool(getattr(self._orch, "require_voice_biometric_proofs", False))
                    or bool(getattr(reg, "require_voice_biometric_proof", False))
                    or up_voice_subj is not None
                    or node_spec.sealed_voice_biometric_proof is not None
                )
                if needs_voice:
                    if (
                        not isinstance(node_spec.sealed_voice_biometric_proof, str)
                        or not node_spec.sealed_voice_biometric_proof
                    ):
                        raise RealtimeVoiceBiometricError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed voice biometric proof."
                        )
                    up_eff_voice_subj = up_voice_subj if up_voice_subj is not None else active_claims.subject
                    up_vb_doc = self._orch.voice_biometric_guard.verify_voice_biometric_proof(
                        sealed_voice_biometric_proof=node_spec.sealed_voice_biometric_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_arguments=up_validated_args,
                        expected_speaker_subject_id=up_eff_voice_subj,
                        consume_once=False,
                    )
                    self._orch._verify_voice_biometric_argument_binding(
                        up_vb_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                        tenant_id=primary_claims.tenant_id,
                    )
                    if up_fb_no_handles:
                        self._orch._verify_voice_biometric_argument_binding(
                            up_vb_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                            tenant_id=primary_claims.tenant_id,
                        )
                    up_vb_key = ("voice_biometric", int(up_vb_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_vb_key in upfront_seen_seqs:
                        raise RealtimeVoiceBiometricError(
                            f"Duplicate single-use VoiceBiometricProof (audit_seq={up_vb_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_vb_key)

                if needs_gr:
                    if (
                        not isinstance(node_spec.sealed_graph_rag_proof, str)
                        or not node_spec.sealed_graph_rag_proof
                    ):
                        raise GraphRagOntologyError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed GraphRAG ontology proof."
                        )
                    up_gr_doc = self._orch.graph_rag_guard.verify_graph_rag_proof(
                        sealed_graph_rag_proof=node_spec.sealed_graph_rag_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        expected_ontology_id=up_graph_ont_id,
                        min_trust_tier=up_min_graph_tier,
                        consume_once=False,
                    )
                    self._orch._verify_graph_rag_argument_binding(
                        up_gr_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                        allow_generic_hop_count=not needs_mesh,
                    )
                    if up_fb_no_handles:
                        self._orch._verify_graph_rag_argument_binding(
                            up_gr_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                            allow_generic_hop_count=not needs_mesh,
                        )
                    up_gr_key = ("graph_rag", int(up_gr_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_gr_key in upfront_seen_seqs:
                        raise GraphRagOntologyError(
                            f"Duplicate single-use GraphRagProof (audit_seq={up_gr_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_gr_key)

                if needs_mesh:
                    if (
                        not isinstance(node_spec.sealed_microsegmentation_proof, str)
                        or not node_spec.sealed_microsegmentation_proof
                    ):
                        raise AgenticMicrosegmentationError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed microsegmentation proof."
                        )
                    up_ms_doc = self._orch.microsegmentation_guard.verify_microsegmentation_proof(
                        sealed_microsegmentation_proof=node_spec.sealed_microsegmentation_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_policy_id=up_mesh_pol_id,
                        expected_target_spiffe_id=up_mesh_target_spiffe,
                        expected_rpc_method=up_mesh_rpc,
                        consume_once=False,
                    )
                    self._orch._verify_microsegmentation_argument_binding(
                        up_ms_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                        allow_generic_policy_id=(not needs_cu and not needs_cot and not needs_sb and not needs_msc),
                        allow_generic_hop_count=not needs_gr,
                    )
                    if up_fb_no_handles:
                        self._orch._verify_microsegmentation_argument_binding(
                            up_ms_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                            allow_generic_policy_id=(not needs_cu and not needs_cot and not needs_sb and not needs_msc),
                            allow_generic_hop_count=not needs_gr,
                        )
                    up_ms_key = ("microsegmentation", int(up_ms_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_ms_key in upfront_seen_seqs:
                        raise AgenticMicrosegmentationError(
                            f"Duplicate single-use MicrosegmentationProof (audit_seq={up_ms_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_ms_key)

                up_cg_doc: Mapping[str, object] | None = None
                if needs_cg:
                    if (
                        not isinstance(node_spec.sealed_constrained_grammar_proof, str)
                        or not node_spec.sealed_constrained_grammar_proof
                    ):
                        raise ConstrainedGrammarError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed constrained-grammar proof."
                        )
                    up_cg_model, up_cg_weights, up_cg_prompt = self._orch._resolve_bound_constrained_grammar_anchors(
                        tenant_id=primary_claims.tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_constrained_grammar_id=up_gram_id,
                        model_doc=up_m_doc,
                        prompt_doc=up_p_doc,
                        dataset_doc=up_ds_doc,
                        kv_doc=up_kv_doc,
                        lora_doc=up_lora_doc,
                        spec_doc=up_spec_doc,
                        cot_doc=up_cot_doc,
                        sb_doc=up_sb_doc,
                        args=(up_validated_args if up_validated_args is not None else up_static_no_handles),
                        required_federated_contract_id=up_fed_cid,
                    )
                    up_cg_doc = self._orch.constrained_grammar_guard.verify_constrained_grammar_proof(
                        sealed_constrained_grammar_proof=node_spec.sealed_constrained_grammar_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_arguments=up_validated_args,
                        expected_grammar_id=up_gram_id,
                        expected_target_model_id=up_cg_model,
                        expected_target_weights_sha256=up_cg_weights,
                        expected_prompt_sha256=up_cg_prompt,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        consume_once=False,
                    )
                    self._orch._verify_constrained_grammar_argument_binding(
                        up_cg_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                        allow_generic_step_count=(not needs_spec and not needs_cot),
                    )
                    if up_fb_no_handles:
                        self._orch._verify_constrained_grammar_argument_binding(
                            up_cg_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                            allow_generic_step_count=(not needs_spec and not needs_cot),
                        )
                    self._orch._verify_constrained_grammar_live_supply_chain_cross_bindings(
                        tenant_id=primary_claims.tenant_id,
                        grammar_doc=up_cg_doc,
                        model_doc=up_m_doc,
                        spec_doc=up_spec_doc,
                        lora_doc=up_lora_doc,
                    )
                    up_cg_key = ("constrained_grammar", int(up_cg_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_cg_key in upfront_seen_seqs:
                        raise ConstrainedGrammarError(
                            f"Duplicate single-use ConstrainedGrammarProof (audit_seq={up_cg_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_cg_key)

                if needs_msc:
                    if (
                        not isinstance(node_spec.sealed_many_shot_context_proof, str)
                        or not node_spec.sealed_many_shot_context_proof
                    ):
                        raise ManyShotContextDilutionError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed many-shot context proof."
                        )
                    up_msc_doc = self._orch.many_shot_context_guard.verify_many_shot_context_proof(
                        sealed_many_shot_context_proof=node_spec.sealed_many_shot_context_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_arguments=up_validated_args,
                        expected_policy_id=up_ms_pol_id,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        consume_once=False,
                    )
                    self._orch._verify_many_shot_context_argument_binding(
                        up_msc_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                        allow_generic_policy_id=(not needs_cu and not needs_cot and not needs_sb and not needs_mesh),
                    )
                    if up_fb_no_handles:
                        self._orch._verify_many_shot_context_argument_binding(
                            up_msc_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                            allow_generic_policy_id=(not needs_cu and not needs_cot and not needs_sb and not needs_mesh),
                        )
                    up_msc_key = ("many_shot_context", int(up_msc_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_msc_key in upfront_seen_seqs:
                        raise ManyShotContextDilutionError(
                            f"Duplicate single-use ManyShotContextProof (audit_seq={up_msc_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_msc_key)

                if needs_fg:
                    if (
                        not isinstance(node_spec.sealed_federated_gradient_proof, str)
                        or not node_spec.sealed_federated_gradient_proof
                    ):
                        raise FederatedGradientAggregationError(
                            f"Node '{nid}' ('{node_spec.tool_name}') requires a valid sealed federated gradient proof."
                        )
                    up_fg_model, up_fg_weights, up_fg_agg_sha = self._orch._resolve_bound_federated_gradient_anchors(
                        tenant_id=primary_claims.tenant_id,
                        expected_target_model_id=expected_model_id,
                        required_federated_contract_id=up_fed_cid,
                        model_doc=up_m_doc,
                        prompt_doc=up_p_doc,
                        dataset_doc=up_ds_doc,
                        kv_doc=up_kv_doc,
                        lora_doc=up_lora_doc,
                        spec_doc=up_spec_doc,
                        cot_doc=up_cot_doc,
                        sb_doc=up_sb_doc,
                        cg_doc=up_cg_doc,
                        args=(up_validated_args if up_validated_args is not None else up_static_no_handles),
                        required_constrained_grammar_id=up_gram_id,
                    )
                    up_fg_doc = self._orch.federated_gradient_guard.verify_federated_gradient_proof(
                        sealed_federated_gradient_proof=node_spec.sealed_federated_gradient_proof,
                        expected_tenant_id=primary_claims.tenant_id,
                        expected_session_id=session_id,
                        expected_tool_name=node_spec.tool_name,
                        expected_actor_subject=active_claims.subject,
                        expected_arguments=up_validated_args,
                        expected_contract_id=up_fed_cid,
                        expected_target_model_id=up_fg_model,
                        expected_base_weights_sha256=up_fg_weights,
                        expected_aggregated_gradient_sha256=up_fg_agg_sha,
                        tool_is_mutating=(tier != BlastRadiusTier.READ_ONLY),
                        consume_once=False,
                    )
                    self._orch._verify_federated_gradient_argument_binding(
                        up_fg_doc,
                        up_static_no_handles,
                        node_spec.tool_name,
                    )
                    if up_fb_no_handles:
                        self._orch._verify_federated_gradient_argument_binding(
                            up_fg_doc,
                            up_fb_no_handles,
                            node_spec.tool_name,
                        )
                    self._orch._verify_federated_live_supply_chain_cross_bindings(
                        tenant_id=primary_claims.tenant_id,
                        fed_doc=up_fg_doc,
                        model_doc=up_m_doc,
                        spec_doc=up_spec_doc,
                        lora_doc=up_lora_doc,
                        grammar_doc=up_cg_doc,
                    )
                    up_fg_key = ("federated_gradient", int(up_fg_doc["audit_seq"]))  # type: ignore[arg-type]
                    if up_fg_key in upfront_seen_seqs:
                        raise FederatedGradientAggregationError(
                            f"Duplicate single-use FederatedGradientProof (audit_seq={up_fg_key[1]}) shared across DAG nodes."
                        )
                    upfront_seen_seqs.add(up_fg_key)
            except _NON_DISCARDABLE_SECURITY_EXCEPTIONS as exc:
                upfront_proof_exc = exc

            if upfront_proof_exc is not None:
                comp_audit_entry = self._orch.audit.append(
                    tenant_id=primary_claims.tenant_id,
                    actor=primary_claims.subject,
                    action="DAG_EXECUTION_COMPENSATED",
                    details={
                        "compensated_nodes": [],
                        "dag_id": compiled_dag.dag_id,
                        "failed_node_id": nid,
                        "plan_sha256": compiled_dag.plan_sha256,
                    },
                )
                comp_doc = {
                    "actor_subject": primary_claims.subject,
                    "audit_head_hash": comp_audit_entry.entry_hash,
                    "commit_audit_seq": comp_audit_entry.seq,
                    "compensated_nodes": [],
                    "dag_id": compiled_dag.dag_id,
                    "failed_node_id": nid,
                    "plan_sha256": compiled_dag.plan_sha256,
                    "tenant_id": primary_claims.tenant_id,
                }
                sealed_comp = self._orch.keyring.seal(
                    payload=json.dumps(comp_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                    purpose="dag:compensation-proof-v1",
                )
                raise DagExecutionAbortedError(
                    f"DAG '{compiled_dag.dag_id}' aborted upfront at '{nid}' before Wave 1 execution.",
                    failed_node_id=nid,
                    cause=upfront_proof_exc,
                    compensation_records=(),
                    sealed_compensation_proof=sealed_comp,
                ) from upfront_proof_exc

        exec_seq = next(self._exec_counter)
        node_statuses: dict[str, DagNodeStatus] = {}
        node_outputs: dict[str, Mapping[str, object]] = {}
        node_audit_seqs: dict[str, int] = {}
        committed_stack: list[tuple[DagNodeSpec, Mapping[str, object], Mapping[str, object]]] = []
        seen_proof_seqs: set[tuple[str, int]] = set()
        total_cost_micros = 0

        def _invoke_single_node(
            node: DagNodeSpec,
            exec_args: Mapping[str, object],
        ) -> tuple["SovereignExecutionOutcome", Mapping[str, object]]:
            token_to_use = (
                speculative_capability_token
                if (node.is_speculative and speculative_capability_token is not None)
                else capability_token
            )
            req_hash = hashlib.sha256(
                f"{compiled_dag.dag_id}:{exec_seq}:{session_id}:{node.node_id}".encode("utf-8")
            ).hexdigest()[:16]
            req_id = f"dag-{exec_seq}-{node.node_id[:24]}-{req_hash}"

            # Pass the caller's session_id directly so BoundedAgentLoop enforces cumulative step/oscillation caps!
            outcome = self._orch.execute_governed_tool(
                capability_token=token_to_use,
                expected_tenant_id=primary_claims.tenant_id,
                session_id=session_id,
                request_id=req_id,
                tool_name=node.tool_name,
                arguments=exec_args,
                sealed_human_receipt=node.sealed_human_receipt,
                sealed_enclave_attestation_proof=node.sealed_enclave_attestation_proof,
                sealed_prompt_boundary_proof=node.sealed_prompt_boundary_proof,
                sealed_model_routing_proof=node.sealed_model_routing_proof,
                sealed_dataset_lineage_proof=node.sealed_dataset_lineage_proof,
                sealed_code_patch_proof=node.sealed_code_patch_proof,
                sealed_trajectory_proof=node.sealed_trajectory_proof,
                sealed_kv_cache_proof=node.sealed_kv_cache_proof,
                sealed_computer_use_proof=node.sealed_computer_use_proof,
                sealed_commerce_proof=node.sealed_commerce_proof,
                sealed_simplex_proof=node.sealed_simplex_proof,
                sealed_physical_oracle_proof=node.sealed_physical_oracle_proof,
                sealed_episodic_memory_proof=node.sealed_episodic_memory_proof,
                sealed_anti_sandbagging_proof=node.sealed_anti_sandbagging_proof,
                sealed_reasoning_trace_proof=node.sealed_reasoning_trace_proof,
                sealed_voice_biometric_proof=node.sealed_voice_biometric_proof,
                sealed_lora_weight_proof=node.sealed_lora_weight_proof,
                sealed_speculative_decoding_proof=node.sealed_speculative_decoding_proof,
                sealed_graph_rag_proof=node.sealed_graph_rag_proof,
                sealed_microsegmentation_proof=node.sealed_microsegmentation_proof,
                sealed_constrained_grammar_proof=node.sealed_constrained_grammar_proof,
                sealed_many_shot_context_proof=node.sealed_many_shot_context_proof,
                sealed_federated_gradient_proof=node.sealed_federated_gradient_proof,
                resource_id=node.resource_id,
            )
            clean_output = outcome.frozen_output
            if self._ctx_broker is not None:
                scrubbed = self._ctx_broker.scrub_sink_output(
                    expected_tenant_id=primary_claims.tenant_id,
                    session_id=session_id,
                    raw_output=clean_output,
                )
                assert isinstance(scrubbed, Mapping)
                clean_output = scrubbed
            return outcome, clean_output

        for wave in compiled_dag.waves:
            # Complete pre-flight validation of EVERY node in this wave BEFORE dispatching any wave threads
            # (prevents wave sibling schema/handle/human-precheck failures from burning a sibling's HumanApprovalReceipt!)
            prepared_wave: list[tuple[DagNodeSpec, Mapping[str, object], Mapping[str, object]]] = []
            wave_abort_node: str | None = None
            wave_abort_exc: Exception | None = None

            for node in wave:
                if node.is_speculative:
                    # Only auto-discard if a discarded upstream dependency is unbacked by speculative_fallbacks
                    unbacked_discard = False
                    for dep in node.depends_on:
                        if node_statuses.get(dep) == DagNodeStatus.SPECULATIVE_DISCARDED:
                            bound_from_dep = [
                                arg_k for arg_k, (up_id, _) in node.input_bindings.items() if up_id == dep
                            ]
                            if not bound_from_dep or any(
                                arg_k not in node.speculative_fallbacks for arg_k in bound_from_dep
                            ):
                                unbacked_discard = True
                                break
                    if unbacked_discard:
                        node_statuses[node.node_id] = DagNodeStatus.SPECULATIVE_DISCARDED
                        continue

                effective_claims = (
                    spec_claims
                    if (node.is_speculative and spec_claims is not None)
                    else primary_claims
                )
                try:
                    redacted_args = self._resolve_node_arguments(
                        node=node,
                        expected_tenant_id=primary_claims.tenant_id,
                        node_statuses=node_statuses,
                        node_outputs=node_outputs,
                    )
                    exec_args = self._preflight_wave_node(
                        node=node,
                        redacted_args=redacted_args,
                        capability_token=capability_token,
                        speculative_capability_token=speculative_capability_token,
                        tenant_id=primary_claims.tenant_id,
                        caller_subject=effective_claims.subject,
                        caller_token_id=effective_claims.token_id,
                        session_id=session_id,
                        governed_map=governed_map,
                        seen_proof_seqs=seen_proof_seqs,
                    )
                    prepared_wave.append((node, redacted_args, exec_args))
                except Exception as prep_exc:
                    is_security_tripwire = isinstance(prep_exc, _NON_DISCARDABLE_SECURITY_EXCEPTIONS) or (
                        self._orch.shield.is_kill_switch_active(primary_claims.tenant_id)
                    )
                    if node.is_speculative and not is_security_tripwire:
                        node_statuses[node.node_id] = DagNodeStatus.SPECULATIVE_DISCARDED
                    else:
                        node_statuses[node.node_id] = DagNodeStatus.FAILED
                        wave_abort_node = node.node_id
                        wave_abort_exc = prep_exc
                        break

            if wave_abort_exc is None and prepared_wave:
                raw_results: dict[str, tuple[object, Exception | None]] = {}
                if len(prepared_wave) == 1:
                    single_node, _, single_exec_args = prepared_wave[0]
                    try:
                        res_pair = _invoke_single_node(single_node, single_exec_args)
                        raw_results[single_node.node_id] = (res_pair, None)
                    except Exception as exc:
                        raw_results[single_node.node_id] = (None, exc)
                else:
                    workers = min(parallel_workers, len(prepared_wave))
                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        fut_map = {
                            node.node_id: pool.submit(_invoke_single_node, node, e_args)
                            for node, _, e_args in prepared_wave
                        }
                        for nid, fut in fut_map.items():
                            try:
                                raw_results[nid] = (fut.result(), None)
                            except Exception as exc:
                                raw_results[nid] = (None, exc)

                kill_switch_now = self._orch.shield.is_kill_switch_active(primary_claims.tenant_id)

                for node, r_args, _ in prepared_wave:
                    pair_obj, err = raw_results[node.node_id]
                    if err is not None:
                        is_security_tripwire = (
                            kill_switch_now
                            or self._orch.shield.is_kill_switch_active(primary_claims.tenant_id)
                            or isinstance(err, _NON_DISCARDABLE_SECURITY_EXCEPTIONS)
                        )
                        if node.is_speculative and not is_security_tripwire:
                            node_statuses[node.node_id] = DagNodeStatus.SPECULATIVE_DISCARDED
                            self._orch.audit.append(
                                tenant_id=primary_claims.tenant_id,
                                actor=primary_claims.subject,
                                action="DAG_SPECULATIVE_BRANCH_DISCARDED",
                                details={
                                    "dag_id": compiled_dag.dag_id,
                                    "node_id": node.node_id,
                                    "reason": type(err).__name__,
                                },
                            )
                            continue

                        node_statuses[node.node_id] = DagNodeStatus.FAILED
                        if wave_abort_exc is None:
                            wave_abort_node = node.node_id
                            wave_abort_exc = err
                        continue

                    assert isinstance(pair_obj, tuple) and len(pair_obj) == 2
                    outcome, clean_output = pair_obj
                    total_cost_micros += outcome.charged_cost_micros
                    node_audit_seqs[node.node_id] = outcome.gateway_result.audit_seq

                    if node.is_speculative:
                        promoted = True
                        if node.promotion_predicate is not None:
                            try:
                                pred_res = node.promotion_predicate(clean_output)
                                promoted = isinstance(pred_res, bool) and pred_res is True
                            except Exception:
                                promoted = False
                        if promoted:
                            node_statuses[node.node_id] = DagNodeStatus.SPECULATIVE_PROMOTED
                            node_outputs[node.node_id] = clean_output
                        else:
                            node_statuses[node.node_id] = DagNodeStatus.SPECULATIVE_DISCARDED
                    else:
                        node_statuses[node.node_id] = DagNodeStatus.SUCCEEDED
                        node_outputs[node.node_id] = clean_output
                        if outcome.blast_radius_tier != BlastRadiusTier.READ_ONLY:
                            committed_stack.append((node, r_args, clean_output))

                # Post-wave tenant kill-switch invariant check
                if wave_abort_exc is None and self._orch.shield.is_kill_switch_active(primary_claims.tenant_id):
                    wave_abort_node = prepared_wave[-1][0].node_id
                    wave_abort_exc = KillSwitchTrippedError(
                        f"Tenant '{primary_claims.tenant_id}' kill-switch tripped during DAG wave execution."
                    )

            if wave_abort_exc is not None:
                assert wave_abort_node is not None
                for nid in compiled_dag.nodes_by_id:
                    if nid not in node_statuses:
                        node_statuses[nid] = DagNodeStatus.SKIPPED_ABORTED

                comp_records, failed_comps = self._run_reverse_compensations(
                    dag_id=compiled_dag.dag_id,
                    tenant_id=primary_claims.tenant_id,
                    actor_subject=primary_claims.subject,
                    session_id=session_id,
                    failed_node_id=wave_abort_node,
                    committed_stack=committed_stack,
                )
                for rec in comp_records:
                    node_statuses[rec.node_id] = rec.status

                if failed_comps:
                    raise DagCompensationFailureError(
                        f"DAG '{compiled_dag.dag_id}' failed at '{wave_abort_node}' AND saga compensation "
                        f"failed on {list(failed_comps)}!",
                        failed_node_id=wave_abort_node,
                        failed_compensations=failed_comps,
                        compensation_records=comp_records,
                    ) from wave_abort_exc

                comp_audit_entry = self._orch.audit.append(
                    tenant_id=primary_claims.tenant_id,
                    actor=primary_claims.subject,
                    action="DAG_EXECUTION_COMPENSATED",
                    details={
                        "compensated_nodes": [r.node_id for r in comp_records],
                        "dag_id": compiled_dag.dag_id,
                        "failed_node_id": wave_abort_node,
                        "plan_sha256": compiled_dag.plan_sha256,
                    },
                )
                comp_doc = {
                    "actor_subject": primary_claims.subject,
                    "audit_head_hash": comp_audit_entry.entry_hash,
                    "commit_audit_seq": comp_audit_entry.seq,
                    "compensated_nodes": [r.node_id for r in comp_records],
                    "dag_id": compiled_dag.dag_id,
                    "failed_node_id": wave_abort_node,
                    "plan_sha256": compiled_dag.plan_sha256,
                    "tenant_id": primary_claims.tenant_id,
                }
                sealed_comp = self._orch.keyring.seal(
                    payload=json.dumps(comp_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                    purpose="dag:compensation-proof-v1",
                )
                raise DagExecutionAbortedError(
                    f"DAG '{compiled_dag.dag_id}' aborted at '{wave_abort_node}'; "
                    f"compensated {len(comp_records)} mutating node(s) in reverse topological order.",
                    failed_node_id=wave_abort_node,
                    cause=wave_abort_exc,
                    compensation_records=comp_records,
                    sealed_compensation_proof=sealed_comp,
                ) from wave_abort_exc

        commit_entry = self._orch.audit.append(
            tenant_id=primary_claims.tenant_id,
            actor=primary_claims.subject,
            action="DAG_EXECUTION_COMMITTED",
            details={
                "dag_id": compiled_dag.dag_id,
                "node_count": len(compiled_dag.nodes_by_id),
                "plan_sha256": compiled_dag.plan_sha256,
                "total_charged_cost_micros": total_cost_micros,
            },
        )
        proof_doc = {
            "actor_subject": primary_claims.subject,
            "audit_head_hash": commit_entry.entry_hash,
            "commit_audit_seq": commit_entry.seq,
            "dag_id": compiled_dag.dag_id,
            "node_gateway_audit_seqs": dict(sorted(node_audit_seqs.items())),
            "node_statuses": {k: v.value for k, v in sorted(node_statuses.items())},
            "plan_sha256": compiled_dag.plan_sha256,
            "tenant_id": primary_claims.tenant_id,
            "total_charged_cost_micros": total_cost_micros,
        }
        sealed_proof = self._orch.keyring.seal(
            payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose="dag:execution-proof-v1",
        )
        return DagExecutionOutcome(
            dag_id=compiled_dag.dag_id,
            plan_sha256=compiled_dag.plan_sha256,
            tenant_id=primary_claims.tenant_id,
            actor_subject=primary_claims.subject,
            node_statuses=MappingProxyType(node_statuses),
            node_outputs=MappingProxyType(node_outputs),
            node_gateway_audit_seqs=MappingProxyType(node_audit_seqs),
            total_charged_cost_micros=total_cost_micros,
            sealed_dag_proof=sealed_proof,
        )

    def verify_dag_proof(
        self,
        *,
        sealed_proof: str,
        expected_dag_id: str,
        expected_tenant_id: str,
        expected_plan_sha256: str | None = None,
        expected_purpose: str = "dag:execution-proof-v1",
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, kill-switch & single-use watermark for a sealed DAG proof."""
        if not isinstance(sealed_proof, str) or not sealed_proof:
            raise DagProofVerificationError("sealed_proof must be a non-empty string.")
        _validate_id(expected_dag_id, "expected_dag_id")
        if not isinstance(expected_tenant_id, str) or not expected_tenant_id:
            raise ValueError("expected_tenant_id must be a non-empty string.")
        if expected_purpose not in ("dag:execution-proof-v1", "dag:compensation-proof-v1"):
            raise ValueError("Unsupported expected_purpose for DAG proof.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")

        if self._orch.shield.is_kill_switch_active(expected_tenant_id):
            raise DagProofVerificationError(
                f"Cannot accept DAG proof while kill-switch is active for tenant '{expected_tenant_id}'."
            )

        try:
            raw = self._orch.keyring.open(envelope=sealed_proof, expected_purpose=expected_purpose)
            decoded_text = raw.decode("utf-8")
            _precheck_json_nesting_depth(decoded_text, 24)
            doc = json.loads(decoded_text)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DagProofVerificationError(f"DAG proof envelope verification failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise DagProofVerificationError("Decoded DAG proof is not a JSON object.")

        if not hmac.compare_digest(str(doc.get("dag_id", "")).encode("utf-8"), expected_dag_id.encode("utf-8")):
            raise DagProofVerificationError("DAG proof dag_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("tenant_id", "")).encode("utf-8"),
            expected_tenant_id.encode("utf-8"),
        ):
            raise DagProofVerificationError("DAG proof tenant_id mismatch.")
        if expected_plan_sha256 is not None and not hmac.compare_digest(
            str(doc.get("plan_sha256", "")).encode("ascii"),
            expected_plan_sha256.encode("ascii"),
        ):
            raise DagProofVerificationError("DAG proof plan_sha256 mismatch.")

        commit_seq = doc.get("commit_audit_seq")
        audit_head = doc.get("audit_head_hash")
        if (
            not isinstance(commit_seq, int)
            or isinstance(commit_seq, bool)
            or commit_seq <= 0
            or not isinstance(audit_head, str)
            or len(audit_head) != 64
        ):
            raise DagProofVerificationError("DAG proof missing valid commit_audit_seq or audit_head_hash.")

        # Cross-verify against live TamperEvidentAuditLog so truncated/unanchored ledgers fail closed!
        entries = self._orch.audit.snapshot()
        try:
            self._orch.audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise DagProofVerificationError(f"Audit log integrity check failed during DAG proof check: {exc}") from exc

        if commit_seq > len(entries):
            raise DagProofVerificationError(
                f"DAG proof commit_audit_seq={commit_seq} exceeds current audit ledger length {len(entries)}."
            )
        anchored_entry = entries[commit_seq - 1]
        if not hmac.compare_digest(anchored_entry.entry_hash.encode("ascii"), audit_head.encode("ascii")):
            raise DagProofVerificationError("DAG proof audit_head_hash does not match audit ledger at commit_audit_seq.")

        expected_action = (
            "DAG_EXECUTION_COMMITTED"
            if expected_purpose == "dag:execution-proof-v1"
            else "DAG_EXECUTION_COMPENSATED"
        )
        if anchored_entry.action != expected_action:
            raise DagProofVerificationError("DAG proof commit_audit_seq points to unexpected audit action.")

        with self._lock:
            if commit_seq <= self._evicted_proof_seq_watermark or commit_seq in self._consumed_proof_seqs:
                raise DagProofVerificationError(
                    f"Replay detected: sealed DAG proof at commit_audit_seq={commit_seq} was already consumed."
                )
            if consume_once:
                self._consumed_proof_seqs.add(commit_seq)
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
