"""Live Deterministic Shadow-Invariant, Cross-Tenant Bleed & Differential Verifier.

Intercepts and proves runtime handler/model outputs *after* tool execution and
*before* any response reaches the agent context or external caller:
1. Fail-Closed Contract Enforcement, Recursive Thawing & Deep Output Freezing:
   requires an explicit `ShadowInvariantSpec` for every verified tool (by
   default), accepts chained frozen mappings (`_thaw_for_json`), validates JSON
   depth/node/size bounds, and freezes returned mappings/lists into immutable
   `MappingProxyType`/`tuple` trees.
2. Output Cross-Tenant Bleed (Alias-Normalized), Multi-Chunk Secret-Leak &
   Prompt-Poisoning Interception:
   - Normalizes keys (`tenantId`, `TENANT_ID`, `tid`, `account_tenant_id`,
     `owner_tenant_id`, `source_tenant_id`) and enforces constant-time
     `expected_tenant_id` equality (`ShadowCrossTenantBleedError`).
   - Collects value strings separately from dict keys and scans serialized JSON,
     individual strings, `" ".join(value_strings)`, and `"".join(value_strings)`
     against `UntrustedOutputFirewall.scan_outbound_text` and
     `_detect_prompt_poisoning` to defeat multi-chunk array/dict exfiltration
     and intra-word/key-interleaved prompt injections.
3. Fault-Isolated Postconditions & Metered Dual-Execution Shadow Equivalence:
   runs pure postconditions and non-empty validated shadow reference functions
   without misclassifying `WalletShield` `CircuitTrippedError`s as release
   invariant breaches.
4. Unconditional Audit/Containment Before Fault-Isolated Canary Auto-Rollback &
   Input/Fallback-Bound Single-Use Shadow Proofs (`verify_shadow_proof`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import threading
from types import MappingProxyType
from typing import Callable

from src.guards.wallet_shield import (
    CircuitTrippedError,
    RateLimitExceededError,
    WalletShield,
)
from src.resilience.canary_drift_sentinel import (
    CanaryRoutingTicket,
    CanarySentinelError,
    ReleaseCohort,
    RolloutDecisionSnapshot,
    RuntimeCanaryDriftSentinel,
)
from src.resilience.containment import SelfHealingCoordinator
from src.resilience.offline_triage import sanitize_telemetry_text
from src.security.ai_firewall import (
    FirewallBlockedError,
    UntrustedOutputFirewall,
    _is_forbidden_key,
    _precheck_json_nesting_depth,
)
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.security.memory_guard import _detect_prompt_poisoning
from src.telemetry.audit_chain import TamperEvidentAuditLog


SHADOW_PROOF_PURPOSE = "runtime:shadow-proof-v1"
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_ALNUM_LOWER_RE = re.compile(r"[^a-z0-9]")
_HEX_DIGITS = frozenset("0123456789abcdef")


class ShadowVerificationError(PermissionError):
    """Base fail-closed exception for all runtime shadow-invariant violations."""


class ShadowContractMissingError(ShadowVerificationError):
    """Raised when a tool lacks a registered `ShadowInvariantSpec` in fail-closed mode."""


class ShadowOutputLeakOrPoisonError(ShadowVerificationError):
    """Raised when tool output leaks a secret or carries an indirect prompt-injection payload."""


class ShadowCrossTenantBleedError(ShadowVerificationError):
    """Raised when tool output contains records belonging to a different `tenant_id`."""


class ShadowPostconditionViolationError(ShadowVerificationError):
    """Raised when a domain postcondition predicate returns False, raises, or rejects fallback mode."""


class ShadowDifferentialDivergenceError(ShadowVerificationError):
    """Raised when primary output diverges from the deterministic shadow reference execution."""


class ShadowProofReceiptError(ShadowVerificationError):
    """Raised when a sealed shadow-proof receipt is forged, replayed, or mismatched."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _validate_clean_tenant_id(tenant_id: object) -> str:
    if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > 128:
        raise ValueError("tenant_id must be a non-empty string <= 128 chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in tenant_id):
        raise ValueError("tenant_id cannot contain ASCII control characters.")
    tenant_id.encode("utf-8")
    return tenant_id


def _is_tenant_identifier_key(key: str) -> bool:
    low = key.strip().lower()
    if low == "tid":
        return True
    norm = _ALNUM_LOWER_RE.sub("", low)
    return norm.endswith("tenantid")


def _thaw_for_json(value: object) -> object:
    """Recursively thaw `MappingProxyType`/mappings to `dict` and tuples/lists to `list` for `json.dumps`."""
    if isinstance(value, Mapping):
        return {k: _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw_for_json(v) for v in value]
    return value


def _deep_freeze_value(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _deep_freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_deep_freeze_value(v) for v in value)
    return value


def _inspect_and_normalize_tree(
    root_obj: Mapping[str, object],
    *,
    expected_tenant_id: str,
    check_tenant_bleed: bool,
    max_depth: int = 12,
    max_nodes: int = 512,
) -> tuple[str, str, Mapping[str, object], list[str], list[str]]:
    """Validate mapping tree, check alias-normalized `tenant_id` bleed, and return canonical JSON + frozen tree."""
    if not isinstance(root_obj, Mapping):
        raise ShadowPostconditionViolationError("Verified input/output must be a mapping.")

    key_strings: list[str] = []
    value_strings: list[str] = []

    def _walk(cur: object, depth: int, counter: list[int]) -> None:
        if depth > max_depth:
            raise ShadowPostconditionViolationError(f"Structure exceeds max nesting depth ({max_depth}).")
        counter[0] += 1
        if counter[0] > max_nodes:
            raise ShadowPostconditionViolationError(f"Structure exceeds max node count ({max_nodes}).")

        if isinstance(cur, Mapping):
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise ShadowPostconditionViolationError(
                        f"Mapping keys must be strict strings, got {type(k).__name__}."
                    )
                if not k or "\x00" in k or _is_forbidden_key(k):
                    raise ShadowPostconditionViolationError(f"Forbidden or null-containing key '{k}'.")
                try:
                    k.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise ShadowPostconditionViolationError("Invalid UTF-8 key in mapping.") from exc
                key_strings.append(k)
                if check_tenant_bleed and _is_tenant_identifier_key(k):
                    if not isinstance(v, str):
                        raise ShadowCrossTenantBleedError(
                            f"Tenant identifier field '{k}' must be a string matching expected_tenant_id."
                        )
                    try:
                        v_bytes = v.encode("utf-8")
                    except UnicodeEncodeError as exc:
                        raise ShadowCrossTenantBleedError(f"Invalid UTF-8 in tenant field '{k}'.") from exc
                    if not hmac.compare_digest(v_bytes, expected_tenant_id.encode("utf-8")):
                        raise ShadowCrossTenantBleedError(
                            f"Cross-tenant data bleed intercepted in output field '{k}'!"
                        )
                _walk(v, depth + 1, counter)
        elif isinstance(cur, (list, tuple)):
            for item in cur:
                _walk(item, depth + 1, counter)
        elif isinstance(cur, str):
            if "\x00" in cur:
                raise ShadowPostconditionViolationError("Null byte forbidden in verified string.")
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ShadowPostconditionViolationError("Invalid UTF-8 string in verified output.") from exc
            value_strings.append(cur)
        elif cur is None or isinstance(cur, bool) or _is_strict_int(cur):
            return
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise ShadowPostconditionViolationError("Non-finite float forbidden in verified output.")
        else:
            raise ShadowPostconditionViolationError(f"Unsupported type '{type(cur).__name__}' in verified output.")

    _walk(root_obj, 1, [0])
    thawed_root = _thaw_for_json(root_obj)
    canonical_json = json.dumps(thawed_root, separators=(",", ":"), sort_keys=True, allow_nan=False)
    try:
        _precheck_json_nesting_depth(canonical_json, max_depth)
    except FirewallBlockedError as exc:
        raise ShadowPostconditionViolationError(str(exc)) from exc

    sha256_hex = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    frozen = _deep_freeze_value(json.loads(canonical_json))
    assert isinstance(frozen, Mapping)
    return canonical_json, sha256_hex, frozen, key_strings, value_strings


@dataclass(frozen=True)
class ShadowInvariantSpec:
    """Deterministic postcondition & optional shadow-reference contract for a tool."""

    tool_name: str
    required_output_keys: frozenset[str] = frozenset()
    allow_degraded_fallback: bool = True
    max_output_bytes: int = 16_384
    postcondition: Callable[[Mapping[str, object], Mapping[str, object]], tuple[bool, str]] | None = None
    shadow_reference_fn: Callable[[Mapping[str, object], str], Mapping[str, object]] | None = None
    shadow_cost_micros: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or not _TOOL_NAME_RE.match(self.tool_name):
            raise ValueError("tool_name must match ^[A-Za-z0-9._:-]{1,64}$.")
        if not isinstance(self.required_output_keys, frozenset) or any(
            not isinstance(k, str) or not k or _is_forbidden_key(k) for k in self.required_output_keys
        ):
            raise ValueError("required_output_keys must be a frozenset of safe non-empty strings.")
        if not isinstance(self.allow_degraded_fallback, bool):
            raise ValueError("allow_degraded_fallback must be a bool.")
        if not _is_strict_int(self.max_output_bytes) or not (1 <= self.max_output_bytes <= 65_536):
            raise ValueError("max_output_bytes must be in 1..65536.")
        if self.postcondition is not None and not callable(self.postcondition):
            raise TypeError("postcondition must be callable or None.")
        if self.shadow_reference_fn is not None and not callable(self.shadow_reference_fn):
            raise TypeError("shadow_reference_fn must be callable or None.")
        if not _is_strict_int(self.shadow_cost_micros) or self.shadow_cost_micros < 0:
            raise ValueError("shadow_cost_micros must be a non-negative integer.")


@dataclass(frozen=True)
class ShadowVerifiedResult:
    """Immutable, shadow-proven tool output + single-use `CryptoAgileKeyRing` proof receipt."""

    tool_name: str
    tenant_id: str
    inputs_sha256: str
    output_sha256: str
    frozen_output: Mapping[str, object]
    gateway_audit_seq: int
    shadow_audit_seq: int
    shadow_cost_charged_micros: int
    shadow_differential_checked: bool
    canary_snapshot: RolloutDecisionSnapshot | None
    sealed_shadow_proof: str


class LiveShadowInvariantVerifier:
    """Runtime postcondition, cross-tenant bleed, secret-leak, and shadow-differential verifier."""

    MAX_REPLAY_CACHE_SIZE = 4_096

    def __init__(
        self,
        *,
        firewall: UntrustedOutputFirewall,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        wallet_shield: WalletShield | None = None,
        containment: SelfHealingCoordinator | None = None,
        require_registered_contract: bool = True,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        if not isinstance(firewall, UntrustedOutputFirewall):
            raise TypeError("firewall must be an UntrustedOutputFirewall.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if wallet_shield is not None and not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield or None.")
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if not isinstance(require_registered_contract, bool):
            raise ValueError("require_registered_contract must be a bool.")
        if not isinstance(extra_secrets, Sequence) or isinstance(extra_secrets, (str, bytes)):
            raise TypeError("extra_secrets must be a sequence of strings.")

        self._firewall = firewall
        self._keyring = keyring
        self._audit = audit_log
        self._shield = wallet_shield
        self._containment = containment
        self._require_contract = require_registered_contract

        self._lock = threading.Lock()
        self._specs: dict[str, ShadowInvariantSpec] = {}
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_seq_watermark: int = 0
        self._extra_secrets: set[str] = {s for s in extra_secrets if isinstance(s, str) and len(s) >= 8}

    def register_sensitive_value(self, secret: str) -> None:
        if not isinstance(secret, str) or len(secret) < 8:
            raise ValueError("Sensitive secret must be a string of at least 8 characters.")
        with self._lock:
            self._extra_secrets.add(secret)

    def _sanitize(self, text: str, *, max_chars: int = 140) -> str:
        with self._lock:
            secrets_snap = tuple(self._extra_secrets)
        return sanitize_telemetry_text(text, extra_secrets=secrets_snap, max_chars=max_chars)

    def register_invariant_spec(self, spec: ShadowInvariantSpec) -> None:
        if not isinstance(spec, ShadowInvariantSpec):
            raise TypeError("spec must be a ShadowInvariantSpec.")
        if spec.shadow_cost_micros > 0 and self._shield is None:
            raise ValueError("wallet_shield is required to register shadow specs with shadow_cost_micros > 0.")
        with self._lock:
            self._specs[spec.tool_name] = spec

    def _ensure_active_signing_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("LiveShadowInvariantVerifier requires an ACTIVE key in CryptoAgileKeyRing.")

    def verify_execution_output(
        self,
        *,
        tool_name: str,
        expected_tenant_id: str,
        actor_subject: str,
        validated_inputs: Mapping[str, object],
        raw_output: object,
        gateway_audit_seq: int,
        degraded_fallback_used: bool = False,
        observed_cost_micros: int = 0,
        observed_latency_ms: int = 0,
        canary_sentinel: RuntimeCanaryDriftSentinel | None = None,
        canary_ticket: CanaryRoutingTicket | None = None,
    ) -> ShadowVerifiedResult:
        """Prove output postconditions, zero secret/poisoning/bleed, and report canary drift telemetry."""
        if not isinstance(tool_name, str) or not _TOOL_NAME_RE.match(tool_name):
            raise ValueError("Invalid tool_name.")
        _validate_clean_tenant_id(expected_tenant_id)
        if not isinstance(actor_subject, str) or not actor_subject or len(actor_subject) > 128:
            raise ValueError("actor_subject must be a non-empty string <= 128 chars.")
        if not _is_strict_int(gateway_audit_seq) or gateway_audit_seq <= 0:
            raise ValueError("gateway_audit_seq must be a positive integer.")
        if not isinstance(degraded_fallback_used, bool):
            raise ValueError("degraded_fallback_used must be a bool.")
        if not _is_strict_int(observed_cost_micros) or observed_cost_micros < 0:
            raise ValueError("observed_cost_micros must be a non-negative integer.")
        if not _is_strict_int(observed_latency_ms) or observed_latency_ms < 0:
            raise ValueError("observed_latency_ms must be a non-negative integer.")
        if (canary_sentinel is None) != (canary_ticket is None):
            raise ValueError("canary_sentinel and canary_ticket must be provided together or both omitted.")
        if canary_sentinel is not None and not isinstance(canary_sentinel, RuntimeCanaryDriftSentinel):
            raise TypeError("canary_sentinel must be a RuntimeCanaryDriftSentinel.")
        if canary_ticket is not None:
            if not isinstance(canary_ticket, CanaryRoutingTicket):
                raise TypeError("canary_ticket must be a CanaryRoutingTicket.")
            if not hmac.compare_digest(
                canary_ticket.tenant_id.encode("utf-8"),
                expected_tenant_id.encode("utf-8"),
            ):
                raise ShadowVerificationError("canary_ticket.tenant_id does not match expected_tenant_id.")

        self._ensure_active_signing_key()
        if self._shield is not None and self._shield.is_kill_switch_active(expected_tenant_id):
            raise ShadowVerificationError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        with self._lock:
            spec = self._specs.get(tool_name)

        if spec is None and self._require_contract:
            raise ShadowContractMissingError(
                f"No ShadowInvariantSpec registered for tool '{tool_name}' (fail-closed mode)."
            )

        _, inputs_sha256, frozen_inputs, _, _ = _inspect_and_normalize_tree(
            validated_inputs,
            expected_tenant_id=expected_tenant_id,
            check_tenant_bleed=False,
        )

        shadow_cost_charged = 0
        try:
            if not isinstance(raw_output, Mapping):
                raise ShadowPostconditionViolationError(
                    f"Tool '{tool_name}' output must be a JSON-object mapping, got {type(raw_output).__name__}."
                )

            out_json, output_sha256, frozen_output, key_strings, value_strings = _inspect_and_normalize_tree(
                raw_output,
                expected_tenant_id=expected_tenant_id,
                check_tenant_bleed=True,
            )

            max_bytes = spec.max_output_bytes if spec is not None else 16_384
            if len(out_json.encode("utf-8")) > max_bytes:
                raise ShadowPostconditionViolationError(
                    f"Tool '{tool_name}' output exceeds max_output_bytes ({max_bytes}B)."
                )

            joined_values_space = " ".join(value_strings) if len(value_strings) > 1 else ""
            joined_values_concat = "".join(value_strings) if len(value_strings) > 1 else ""

            # 1. Outbound secret-leak scan across JSON, individual nodes, and concatenated multi-chunk values!
            try:
                self._firewall.scan_outbound_text(out_json, field_name=f"shadow_output:{tool_name}")
                for s_val in (*key_strings, *value_strings):
                    if len(s_val) >= 8:
                        self._firewall.scan_outbound_text(s_val, field_name=f"shadow_output_field:{tool_name}")
                if len(joined_values_space) >= 8:
                    self._firewall.scan_outbound_text(
                        joined_values_space,
                        field_name=f"shadow_output_joined_space:{tool_name}",
                    )
                if len(joined_values_concat) >= 8:
                    self._firewall.scan_outbound_text(
                        joined_values_concat,
                        field_name=f"shadow_output_joined_concat:{tool_name}",
                    )
            except FirewallBlockedError as exc:
                raise ShadowOutputLeakOrPoisonError(
                    f"Runtime secret leak intercepted in '{tool_name}' output: {exc}"
                ) from exc

            # 2. Tool-output indirect prompt-injection scan (including key-free space & concat value joins!)
            poison = _detect_prompt_poisoning(out_json)
            if poison is None:
                for s_val in (*key_strings, *value_strings):
                    poison = _detect_prompt_poisoning(s_val)
                    if poison is not None:
                        break
            if poison is None and joined_values_space:
                poison = _detect_prompt_poisoning(joined_values_space)
            if poison is None and joined_values_concat:
                poison = _detect_prompt_poisoning(joined_values_concat)
            if poison is not None:
                raise ShadowOutputLeakOrPoisonError(
                    f"Indirect prompt-injection intercepted in '{tool_name}' output ({poison})."
                )

            shadow_checked = False
            if spec is not None:
                if degraded_fallback_used and not spec.allow_degraded_fallback:
                    raise ShadowPostconditionViolationError(
                        f"Tool '{tool_name}' contract forbids degraded fallback responses."
                    )

                missing_keys = sorted(spec.required_output_keys - set(frozen_output.keys()))
                if missing_keys:
                    raise ShadowPostconditionViolationError(
                        f"Tool '{tool_name}' output missing required postcondition keys: {missing_keys}"
                    )

                # 3. Fault-isolated domain postcondition predicate
                if spec.postcondition is not None:
                    try:
                        verdict_pair = spec.postcondition(frozen_inputs, frozen_output)
                    except Exception as exc:
                        raise ShadowPostconditionViolationError(
                            f"Shadow postcondition predicate raised '{type(exc).__name__}' (failing closed)."
                        ) from exc
                    if (
                        not isinstance(verdict_pair, tuple)
                        or len(verdict_pair) != 2
                        or not isinstance(verdict_pair[0], bool)
                        or not isinstance(verdict_pair[1], str)
                    ):
                        raise ShadowPostconditionViolationError(
                            "Shadow postcondition predicate must return (bool, str)."
                        )
                    ok, reason = verdict_pair
                    if not ok:
                        raise ShadowPostconditionViolationError(
                            f"Shadow postcondition failed for '{tool_name}': {reason[:160]}"
                        )

                # 4. Optional metered dual-execution shadow reference comparison
                if spec.shadow_reference_fn is not None and not degraded_fallback_used:
                    shadow_checked = True
                    try:
                        if spec.shadow_cost_micros > 0:
                            assert self._shield is not None
                            with self._shield.guard_call(expected_tenant_id, spec.shadow_cost_micros) as settle:
                                expected_ref = spec.shadow_reference_fn(frozen_inputs, expected_tenant_id)
                                settle(spec.shadow_cost_micros)
                            shadow_cost_charged = spec.shadow_cost_micros
                        else:
                            expected_ref = spec.shadow_reference_fn(frozen_inputs, expected_tenant_id)
                    except (CircuitTrippedError, RateLimitExceededError):
                        # Local tenant budget/rate exhaustion is NOT a canary release bug!
                        if canary_sentinel is not None and canary_ticket is not None:
                            try:
                                canary_sentinel.cancel_unrecorded_ticket(canary_ticket)
                            except CanarySentinelError:
                                pass
                        raise
                    except ShadowVerificationError:
                        raise
                    except Exception as exc:
                        raise ShadowDifferentialDivergenceError(
                            f"Shadow reference execution failed with '{type(exc).__name__}' (failing closed)."
                        ) from exc

                    if not isinstance(expected_ref, Mapping) or len(expected_ref) == 0:
                        raise ShadowDifferentialDivergenceError(
                            "shadow_reference_fn must return a non-empty mapping."
                        )

                    try:
                        _, _, frozen_ref, _, _ = _inspect_and_normalize_tree(
                            expected_ref,
                            expected_tenant_id=expected_tenant_id,
                            check_tenant_bleed=True,
                        )
                    except ShadowVerificationError as exc:
                        raise ShadowDifferentialDivergenceError(
                            f"Invalid shadow reference output structure: {exc}"
                        ) from exc

                    for ref_key, ref_val in frozen_ref.items():
                        if ref_key not in frozen_output:
                            raise ShadowDifferentialDivergenceError(
                                f"Primary output missing shadow reference key '{ref_key}'."
                            )
                        ref_canon = json.dumps(
                            _thaw_for_json(ref_val),
                            separators=(",", ":"),
                            sort_keys=True,
                            allow_nan=False,
                        )
                        act_canon = json.dumps(
                            _thaw_for_json(frozen_output[ref_key]),
                            separators=(",", ":"),
                            sort_keys=True,
                            allow_nan=False,
                        )
                        if not hmac.compare_digest(ref_canon.encode("utf-8"), act_canon.encode("utf-8")):
                            raise ShadowDifferentialDivergenceError(
                                f"Shadow-vs-primary differential divergence on key '{ref_key}'!"
                            )

        except ShadowVerificationError as violation:
            # 1. Always append SHADOW_INVARIANT_VIOLATION_BLOCKED audit entry & containment FIRST so
            #    stale/rolled-back canary tickets can NEVER suppress audit logging or mask the violation!
            safe_reason = self._sanitize(str(violation), max_chars=140)
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=actor_subject,
                action="SHADOW_INVARIANT_VIOLATION_BLOCKED",
                details={
                    "gateway_audit_seq": gateway_audit_seq,
                    "inputs_sha256": inputs_sha256,
                    "reason": safe_reason,
                    "tool_name": tool_name,
                    "violation_type": type(violation).__name__,
                },
            )
            is_canary_cohort = canary_ticket is not None and canary_ticket.cohort == ReleaseCohort.CANARY
            if self._containment is not None and not is_canary_cohort:
                self._containment.record_tenant_anomaly(
                    expected_tenant_id,
                    f"ShadowViolation:{tool_name}:{type(violation).__name__}",
                )
            if canary_sentinel is not None and canary_ticket is not None:
                try:
                    canary_sentinel.record_observation(
                        ticket=canary_ticket,
                        cost_micros=observed_cost_micros + shadow_cost_charged,
                        latency_ms=observed_latency_ms,
                        failed_or_blocked=True,
                        invariant_violation=True,
                        anomaly_detail=f"{type(violation).__name__}:{safe_reason}",
                    )
                except CanarySentinelError:
                    pass
            raise

        # Clean output! Record healthy canary observation FIRST (forged canary_ticket fails before sealing proof!)
        canary_snap: RolloutDecisionSnapshot | None = None
        if canary_sentinel is not None and canary_ticket is not None:
            canary_snap = canary_sentinel.record_observation(
                ticket=canary_ticket,
                cost_micros=observed_cost_micros + shadow_cost_charged,
                latency_ms=observed_latency_ms,
                failed_or_blocked=False,
                invariant_violation=False,
            )

        audit_entry = self._audit.append(
            tenant_id=expected_tenant_id,
            actor=actor_subject,
            action="SHADOW_INVARIANT_VERIFIED",
            details={
                "charged_cost_micros": shadow_cost_charged,
                "degraded_fallback_used": degraded_fallback_used,
                "gateway_audit_seq": gateway_audit_seq,
                "inputs_sha256": inputs_sha256,
                "output_sha256": output_sha256,
                "shadow_differential_checked": shadow_checked,
                "tool_name": tool_name,
            },
        )

        proof_doc = {
            "actor_subject": actor_subject,
            "degraded_fallback_used": degraded_fallback_used,
            "gateway_audit_seq": gateway_audit_seq,
            "inputs_sha256": inputs_sha256,
            "output_sha256": output_sha256,
            "schema": "shadow-proof-v1",
            "shadow_audit_entry_hash": audit_entry.entry_hash,
            "shadow_audit_seq": audit_entry.seq,
            "shadow_cost_charged_micros": shadow_cost_charged,
            "shadow_differential_checked": shadow_checked,
            "tenant_id": expected_tenant_id,
            "tool_name": tool_name,
        }
        sealed_proof = self._keyring.seal(
            payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=SHADOW_PROOF_PURPOSE,
        )

        return ShadowVerifiedResult(
            tool_name=tool_name,
            tenant_id=expected_tenant_id,
            inputs_sha256=inputs_sha256,
            output_sha256=output_sha256,
            frozen_output=frozen_output,
            gateway_audit_seq=gateway_audit_seq,
            shadow_audit_seq=audit_entry.seq,
            shadow_cost_charged_micros=shadow_cost_charged,
            shadow_differential_checked=shadow_checked,
            canary_snapshot=canary_snap,
            sealed_shadow_proof=sealed_proof,
        )

    def verify_shadow_proof(
        self,
        *,
        sealed_shadow_proof: str,
        expected_tenant_id: str,
        expected_tool_name: str,
        expected_output_sha256: str,
        expected_inputs: Mapping[str, object] | None = None,
        expected_inputs_sha256: str | None = None,
        expected_gateway_audit_seq: int | None = None,
        allow_degraded_fallback: bool = True,
        consume_once: bool = True,
    ) -> dict[str, object]:
        """Verify authenticity, tenant/tool/inputs/output/fallback binding, and single-use consumption."""
        if not isinstance(consume_once, bool) or not isinstance(allow_degraded_fallback, bool):
            raise ValueError("consume_once and allow_degraded_fallback must be booleans.")
        if (
            not isinstance(sealed_shadow_proof, str)
            or not sealed_shadow_proof
            or not isinstance(expected_tenant_id, str)
            or not expected_tenant_id
            or not isinstance(expected_tool_name, str)
            or not expected_tool_name
            or not _is_canonical_sha256_hex(expected_output_sha256)
        ):
            raise ShadowProofReceiptError("Invalid parameters for verify_shadow_proof.")
        if expected_gateway_audit_seq is not None and (
            not _is_strict_int(expected_gateway_audit_seq) or expected_gateway_audit_seq <= 0
        ):
            raise ShadowProofReceiptError("expected_gateway_audit_seq must be a positive integer.")

        computed_in_sha: str | None = None
        if expected_inputs is not None:
            try:
                _, computed_in_sha, _, _, _ = _inspect_and_normalize_tree(
                    expected_inputs,
                    expected_tenant_id=expected_tenant_id,
                    check_tenant_bleed=False,
                )
            except ShadowVerificationError as exc:
                raise ShadowProofReceiptError(f"Invalid expected_inputs: {exc}") from exc
        if expected_inputs_sha256 is not None:
            if not _is_canonical_sha256_hex(expected_inputs_sha256):
                raise ShadowProofReceiptError("expected_inputs_sha256 must be a canonical 64-char lowercase SHA-256.")
            if computed_in_sha is not None and not hmac.compare_digest(
                computed_in_sha.encode("ascii"), expected_inputs_sha256.encode("ascii")
            ):
                raise ShadowProofReceiptError("expected_inputs and expected_inputs_sha256 disagree.")
            computed_in_sha = expected_inputs_sha256

        if self._shield is not None and self._shield.is_kill_switch_active(expected_tenant_id):
            raise ShadowProofReceiptError("Emergency kill-switch active; shadow proof rejected.")

        try:
            raw = self._keyring.open(envelope=sealed_shadow_proof, expected_purpose=SHADOW_PROOF_PURPOSE)
            doc = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ShadowProofReceiptError(f"Shadow proof cryptographic verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "shadow-proof-v1":
            raise ShadowProofReceiptError("Invalid shadow proof schema.")

        p_tid = doc.get("tenant_id")
        p_tool = doc.get("tool_name")
        p_out_sha = doc.get("output_sha256")
        p_in_sha = doc.get("inputs_sha256")
        p_gw_seq = doc.get("gateway_audit_seq")
        p_sh_seq = doc.get("shadow_audit_seq")
        p_deg = doc.get("degraded_fallback_used")

        if (
            not isinstance(p_tid, str)
            or not isinstance(p_tool, str)
            or not _is_canonical_sha256_hex(p_out_sha)
            or not _is_canonical_sha256_hex(p_in_sha)
            or not _is_strict_int(p_gw_seq)
            or p_gw_seq <= 0  # type: ignore[operator]
            or not _is_strict_int(p_sh_seq)
            or p_sh_seq <= 0  # type: ignore[operator]
            or not isinstance(p_deg, bool)
        ):
            raise ShadowProofReceiptError("Malformed claims inside shadow proof receipt.")
        assert isinstance(p_out_sha, str) and isinstance(p_in_sha, str)
        assert isinstance(p_sh_seq, int) and isinstance(p_gw_seq, int)

        if not allow_degraded_fallback and p_deg:
            raise ShadowProofReceiptError("Shadow proof rejected because degraded_fallback_used is True.")
        if not hmac.compare_digest(p_tid.encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise ShadowProofReceiptError("Shadow proof tenant_id mismatch.")
        if not hmac.compare_digest(p_tool.encode("utf-8"), expected_tool_name.encode("utf-8")):
            raise ShadowProofReceiptError("Shadow proof tool_name mismatch.")
        if not hmac.compare_digest(p_out_sha.encode("ascii"), expected_output_sha256.encode("ascii")):
            raise ShadowProofReceiptError("Shadow proof output_sha256 mismatch.")
        if computed_in_sha is not None and not hmac.compare_digest(
            p_in_sha.encode("ascii"), computed_in_sha.encode("ascii")
        ):
            raise ShadowProofReceiptError("Shadow proof inputs_sha256 mismatch.")
        if expected_gateway_audit_seq is not None and p_gw_seq != expected_gateway_audit_seq:
            raise ShadowProofReceiptError("Shadow proof gateway_audit_seq mismatch.")

        if consume_once:
            with self._lock:
                if p_sh_seq <= self._evicted_seq_watermark or p_sh_seq in self._consumed_proof_seqs:
                    raise ShadowProofReceiptError(f"Shadow proof replay blocked for shadow_audit_seq={p_sh_seq}.")
                self._consumed_proof_seqs.add(p_sh_seq)
                if len(self._consumed_proof_seqs) > self.MAX_REPLAY_CACHE_SIZE:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_seq_watermark = max(self._evicted_seq_watermark, lowest)

        return doc
