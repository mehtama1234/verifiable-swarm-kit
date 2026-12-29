"""Unified Zero-Trust Swarm Execution Kernel & Sealed Execution Receipts.

Composes all 7 defense-in-depth layers in strict fail-closed order so callers
and agent coordinators cannot accidentally mis-order checks or bypass controls:

1. `PolicyEngine.authorize`: Short-TTL capability signature, revocation, scope & tenant check.
2. `CanaryTripwireRegistry.check_resource_access`: Decoy honey-token check (before budget/tool work).
3. `UntrustedOutputFirewall.validate_tool_call_json`: Strict schema, SSRF, path & secret-exfil check.
4. `BoundedAgentLoop.record_step`: Per-tenant quota-isolated `max_steps` & oscillation breaker.
5. `CryptoAgileKeyRing` ACTIVE signing precheck + `WalletShield.guard_call` pre-reservation.
6. `SelfHealingCoordinator.execute`: Single-flight circuit breaker & deterministic fallback.
7. `TamperEvidentAuditLog.append` + `CryptoAgileKeyRing.seal`: Appends an immutable audit entry
   and mints a cryptographically sealed receipt bound to `(tenant_id, subject, tool_name,
   args_sha256, audit_seq, audit_entry_hash)` so downstream backends verify gateway mediation.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import threading
from typing import Callable

from src.guards.wallet_shield import (
    BoundedAgentLoop,
    CircuitTrippedError,
    RateLimitExceededError,
    WalletShield,
)
from src.resilience.containment import SelfHealingCoordinator
from src.security.ai_firewall import FirewallBlockedError, ToolSpec, UntrustedOutputFirewall
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import CanaryTripwireRegistry, TamperEvidentAuditLog


RECEIPT_PURPOSE = "gateway:execution-receipt-v1"
_HEX_DIGITS = frozenset("0123456789abcdef")


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _validate_utf8_nonempty(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} contains invalid UTF-8 surrogates.") from exc
    return value


def _canonical_json_sha256(obj: Mapping[str, object]) -> tuple[str, str]:
    canonical = json.dumps(dict(obj), separators=(",", ":"), sort_keys=True, allow_nan=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return canonical, digest


class ReceiptVerificationError(PermissionError):
    """Raised when a downstream service rejects a forged, replayed, or mismatched gateway receipt."""


@dataclass(frozen=True)
class RegisteredToolBinding:
    spec: ToolSpec
    required_scope: str
    max_cost_micros: int
    handler: Callable[[Mapping[str, object], str], tuple[object, int]]
    fallback_handler: Callable[[Mapping[str, object]], tuple[object, int]] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.spec, ToolSpec):
            raise TypeError("spec must be a ToolSpec.")
        _validate_utf8_nonempty(self.required_scope, "required_scope")
        if "*" in self.required_scope:
            raise ValueError("Wildcard required_scope is forbidden.")
        if not _is_strict_int(self.max_cost_micros) or self.max_cost_micros <= 0:
            raise ValueError("max_cost_micros must be a positive integer.")
        if not callable(self.handler):
            raise TypeError("handler must be callable.")
        if self.fallback_handler is not None and not callable(self.fallback_handler):
            raise TypeError("fallback_handler must be callable or None.")


@dataclass(frozen=True)
class GatewayExecutionResult:
    tool_name: str
    tenant_id: str
    subject: str
    output: object
    charged_cost_micros: int
    degraded_fallback_used: bool
    audit_seq: int
    audit_entry_hash: str
    sealed_receipt: str


class ZeroTrustExecutionGateway:
    """Unbypassable 7-layer execution kernel with anti-lateral-movement sealed receipts."""

    MAX_TRACKED_TENANTS = 1024
    MAX_SESSIONS_PER_TENANT = 64
    MAX_REPLAY_CACHE_SIZE = 4096

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        firewall: UntrustedOutputFirewall,
        audit_log: TamperEvidentAuditLog,
        canary_registry: CanaryTripwireRegistry,
        containment: SelfHealingCoordinator,
        keyring: CryptoAgileKeyRing,
        session_max_steps: int = 15,
        session_max_identical_actions: int = 2,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(firewall, UntrustedOutputFirewall):
            raise TypeError("firewall must be an UntrustedOutputFirewall.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(canary_registry, CanaryTripwireRegistry):
            raise TypeError("canary_registry must be a CanaryTripwireRegistry.")
        if not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not _is_strict_int(session_max_steps) or session_max_steps <= 0:
            raise ValueError("session_max_steps must be a positive integer.")
        if not _is_strict_int(session_max_identical_actions) or session_max_identical_actions <= 0:
            raise ValueError("session_max_identical_actions must be a positive integer.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._firewall = firewall
        self._audit = audit_log
        self._canaries = canary_registry
        self._containment = containment
        self._keyring = keyring
        self._session_max_steps = session_max_steps
        self._session_max_identical = session_max_identical_actions

        self._lock = threading.Lock()
        self._bindings: dict[str, RegisteredToolBinding] = {}
        # Tenant-isolated session pools prevent cross-tenant eviction & single-tenant churn resets
        self._tenant_sessions: dict[str, dict[str, BoundedAgentLoop]] = {}
        self._consumed_receipt_seqs: set[int] = set()
        self._evicted_seq_watermark: int = 0

    def register_tool_binding(self, binding: RegisteredToolBinding) -> None:
        if not isinstance(binding, RegisteredToolBinding):
            raise TypeError("binding must be a RegisteredToolBinding.")
        self._firewall.register_tool(binding.spec)
        with self._lock:
            self._bindings[binding.spec.name] = binding

    def _get_or_create_session_loop(self, tenant_id: str, session_id: str) -> BoundedAgentLoop:
        with self._lock:
            tenant_pool = self._tenant_sessions.get(tenant_id)
            if tenant_pool is not None:
                existing = tenant_pool.get(session_id)
                if existing is not None:
                    return existing
                if len(tenant_pool) >= self.MAX_SESSIONS_PER_TENANT:
                    raise RateLimitExceededError(
                        f"Max tracked sessions ({self.MAX_SESSIONS_PER_TENANT}) exceeded for tenant '{tenant_id}'."
                    )
            else:
                if len(self._tenant_sessions) >= self.MAX_TRACKED_TENANTS:
                    raise RateLimitExceededError("Global tracked tenant session capacity exceeded.")
                tenant_pool = {}
                self._tenant_sessions[tenant_id] = tenant_pool

            loop = BoundedAgentLoop(
                max_steps=self._session_max_steps,
                max_identical_actions=self._session_max_identical,
            )
            tenant_pool[session_id] = loop
            return loop

    def _ensure_active_signing_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("No ACTIVE key available in gateway keyring to seal execution receipts.")

    def execute_tool_call(
        self,
        *,
        token: str,
        expected_tenant_id: str,
        session_id: str,
        raw_tool_call_json: str,
        resource_id: str | None = None,
    ) -> GatewayExecutionResult:
        """Run all 7 zero-trust gates in fail-closed order and return a sealed execution receipt."""
        _validate_utf8_nonempty(expected_tenant_id, "expected_tenant_id")
        _validate_utf8_nonempty(session_id, "session_id")
        if resource_id is not None:
            _validate_utf8_nonempty(resource_id, "resource_id")

        # Step 1: Authenticate capability & tenant isolation FIRST (no unauthenticated canary/schema oracle)
        claims = self._policy.authorize(
            token=token,
            expected_tenant_id=expected_tenant_id,
            required_scope="gateway:invoke",
        )

        # Step 2: Canary tripwire check BEFORE firewall, budget reservation, or handler work
        if resource_id is not None:
            self._canaries.check_resource_access(
                resource_id=resource_id,
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                token_id=claims.token_id,
            )

        # Step 3: Zero-Trust AI Output & Tool-Call Firewall
        try:
            validated_call = self._firewall.validate_tool_call_json(raw_tool_call_json)
        except FirewallBlockedError as exc:
            self._containment.record_tenant_anomaly(
                claims.tenant_id,
                f"FirewallBlocked:{type(exc).__name__}:{exc}",
            )
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="GATEWAY_FIREWALL_BLOCKED",
                details={"session_id": session_id, "reason": str(exc)[:200]},
            )
            raise

        with self._lock:
            binding = self._bindings.get(validated_call.tool_name)
        if binding is None:
            raise FirewallBlockedError(f"No execution binding registered for '{validated_call.tool_name}'.")

        if binding.required_scope not in claims.scopes:
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="GATEWAY_SCOPE_DENIED",
                details={"tool": validated_call.tool_name, "required_scope": binding.required_scope},
            )
            raise AuthorizationError(
                f"Missing required tool scope '{binding.required_scope}' for '{validated_call.tool_name}'."
            )

        # Fail closed BEFORE running irreversible handler side effects if keyring lacks an ACTIVE key
        self._ensure_active_signing_key()

        canonical_args_json, args_sha256 = _canonical_json_sha256(validated_call.arguments)

        # Step 4: Per-tenant isolated BoundedAgentLoop
        session_loop = self._get_or_create_session_loop(claims.tenant_id, session_id)
        try:
            session_loop.record_step(validated_call.tool_name, canonical_args_json)
        except CircuitTrippedError:
            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="GATEWAY_LOOP_BREAKER_TRIPPED",
                details={"tool": validated_call.tool_name, "session_id": session_id},
            )
            raise

        # Step 5 & 6: Atomic WalletShield pre-reservation + SelfHealingCoordinator containment
        degraded_used = False
        with self._shield.guard_call(claims.tenant_id, binding.max_cost_micros) as settle:
            def _primary_op() -> tuple[object, int]:
                res_obj, actual_cost = binding.handler(dict(validated_call.arguments), claims.tenant_id)
                if not _is_strict_int(actual_cost) or actual_cost < 0 or actual_cost > binding.max_cost_micros:
                    raise ValueError(
                        f"Handler returned invalid actual_cost ({actual_cost!r}); must be 0..{binding.max_cost_micros}."
                    )
                return res_obj, actual_cost

            if binding.fallback_handler is not None:
                fb_fn = binding.fallback_handler

                def _fallback_op() -> tuple[object, int]:
                    nonlocal degraded_used
                    degraded_used = True
                    res_obj, fb_cost = fb_fn(dict(validated_call.arguments))
                    if not _is_strict_int(fb_cost) or fb_cost < 0 or fb_cost > binding.max_cost_micros:
                        raise ValueError(
                            f"Fallback handler returned invalid cost ({fb_cost!r}); must be 0..{binding.max_cost_micros}."
                        )
                    return res_obj, fb_cost

                output, actual_cost_micros = self._containment.execute(_primary_op, fallback=_fallback_op)
            else:
                output, actual_cost_micros = self._containment.execute(_primary_op)

            settle(actual_cost_micros)

        # Step 7: Append tamper-evident audit record & mint CryptoAgileKeyRing sealed receipt
        audit_entry = self._audit.append(
            tenant_id=claims.tenant_id,
            actor=claims.subject,
            action="GATEWAY_TOOL_EXECUTED",
            details={
                "tool": validated_call.tool_name,
                "session_id": session_id,
                "args_sha256": args_sha256,
                "charged_cost_micros": actual_cost_micros,
                "degraded_fallback": degraded_used,
                "token_id": claims.token_id,
            },
        )

        receipt_payload = json.dumps(
            {
                "audit_entry_hash": audit_entry.entry_hash,
                "audit_seq": audit_entry.seq,
                "args_sha256": args_sha256,
                "charged_cost_micros": actual_cost_micros,
                "degraded": degraded_used,
                "session_id": session_id,
                "subject": claims.subject,
                "tenant_id": claims.tenant_id,
                "token_id": claims.token_id,
                "tool_name": validated_call.tool_name,
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        sealed_receipt = self._keyring.seal(payload=receipt_payload, purpose=RECEIPT_PURPOSE)

        return GatewayExecutionResult(
            tool_name=validated_call.tool_name,
            tenant_id=claims.tenant_id,
            subject=claims.subject,
            output=output,
            charged_cost_micros=actual_cost_micros,
            degraded_fallback_used=degraded_used,
            audit_seq=audit_entry.seq,
            audit_entry_hash=audit_entry.entry_hash,
            sealed_receipt=sealed_receipt,
        )

    def verify_execution_receipt(
        self,
        *,
        sealed_receipt: str,
        expected_tenant_id: str,
        expected_tool_name: str,
        expected_arguments: Mapping[str, object],
        consume_once: bool = True,
    ) -> dict[str, object]:
        """Downstream verification proving a call traversed the gateway (blocks lateral bypass & replay)."""
        if not isinstance(consume_once, bool):
            raise ValueError("consume_once must be a bool.")
        if (
            not isinstance(expected_tenant_id, str)
            or not expected_tenant_id
            or not isinstance(expected_tool_name, str)
            or not expected_tool_name
            or not isinstance(expected_arguments, Mapping)
        ):
            raise ReceiptVerificationError("Invalid expected receipt verification parameters.")

        try:
            raw_bytes = self._keyring.open(envelope=sealed_receipt, expected_purpose=RECEIPT_PURPOSE)
            claims = json.loads(raw_bytes.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReceiptVerificationError(f"Receipt cryptographic verification failed: {exc}") from exc

        if not isinstance(claims, dict):
            raise ReceiptVerificationError("Malformed receipt payload.")

        try:
            _, expected_args_sha256 = _canonical_json_sha256(expected_arguments)
        except (TypeError, ValueError) as exc:
            raise ReceiptVerificationError("Invalid expected_arguments mapping.") from exc

        rec_tenant = claims.get("tenant_id")
        rec_tool = claims.get("tool_name")
        rec_args_hash = claims.get("args_sha256")
        rec_seq = claims.get("audit_seq")

        if (
            not isinstance(rec_tenant, str)
            or not isinstance(rec_tool, str)
            or not _is_canonical_sha256_hex(rec_args_hash)
            or not _is_strict_int(rec_seq)
            or rec_seq <= 0
        ):
            raise ReceiptVerificationError("Invalid claim types inside receipt.")
        assert isinstance(rec_args_hash, str)

        try:
            tenant_match = hmac.compare_digest(rec_tenant.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            tool_match = hmac.compare_digest(rec_tool.encode("utf-8"), expected_tool_name.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise ReceiptVerificationError("Invalid UTF-8 in receipt verification inputs.") from exc

        if not tenant_match:
            raise ReceiptVerificationError("Receipt tenant_id mismatch.")
        if not tool_match:
            raise ReceiptVerificationError("Receipt tool_name mismatch.")
        if not hmac.compare_digest(rec_args_hash.encode("ascii"), expected_args_sha256.encode("ascii")):
            raise ReceiptVerificationError("Receipt arguments SHA-256 mismatch.")

        if consume_once:
            with self._lock:
                if rec_seq <= self._evicted_seq_watermark or rec_seq in self._consumed_receipt_seqs:
                    raise ReceiptVerificationError(f"Receipt replay detected for audit_seq={rec_seq}.")
                self._consumed_receipt_seqs.add(rec_seq)
                if len(self._consumed_receipt_seqs) > self.MAX_REPLAY_CACHE_SIZE:
                    lowest = min(self._consumed_receipt_seqs)
                    self._consumed_receipt_seqs.remove(lowest)
                    self._evicted_seq_watermark = max(self._evicted_seq_watermark, lowest)

        return claims

    def mark_restored_receipt_seq_consumed(self, audit_seq: int) -> None:
        """Record a cold-start restored execution receipt `audit_seq` as already consumed."""
        if not _is_strict_int(audit_seq) or audit_seq <= 0:
            raise ValueError("audit_seq must be a positive integer.")
        with self._lock:
            if audit_seq > self._evicted_seq_watermark:
                self._consumed_receipt_seqs.add(audit_seq)
                if len(self._consumed_receipt_seqs) > self.MAX_REPLAY_CACHE_SIZE:
                    lowest = min(self._consumed_receipt_seqs)
                    self._consumed_receipt_seqs.remove(lowest)
                    self._evicted_seq_watermark = max(self._evicted_seq_watermark, lowest)
