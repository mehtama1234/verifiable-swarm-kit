"""Continuous Canary Rollout & Runtime Behavioral Drift Sentinel.

Defends live swarm deployments against post-merge model drift, denial-of-wallet
cost amplification, error/block surges, and silent runtime invariant breaches:
1. Attested Release Pairing & SemVer 2.0.0 §11 Anti-Downgrade Floor: both
   `baseline_bundle` and `canary_bundle` are cryptographically verified via
   `HermeticReleaseBundleAttester.verify_release_bundle`, and `canary` must
   strictly advance SemVer 2.0.0 (including numeric dot-identifier pre-releases
   like `1.0.0-rc.2 < 1.0.0-rc.10 < 1.0.0`).
2. Cohort-Isolated & Per-Tenant Pending Ticket Quotas: routes `(rollout_id,
   tenant_id, request_id)` deterministically via HMAC-SHA256 without `random`,
   enforcing per-tenant (`<= 64`) and per-cohort fail-closed ticket caps so a
   flooder can never FIFO-evict an in-flight `CANARY` invariant-breach ticket.
3. Exact Zero-Float Sum Cross-Multiplication, Winsorized Baseline Outlier
   Resistance & Stage-Local Window Isolation:
   - 0-tolerance instant rollback on any canary `invariant_violation=True`.
   - Evaluates both stage-local and cumulative windows on every observation
     arrival (whether `CANARY` or `BASELINE`) using exact integer sum cross-
     multiplication and median-Winsorized baseline denominators so neither
     floor-division truncation, prior-stage dilution, nor single-sample
     baseline poisoning can mask canary drift.
   - Seals verifiable `CANARY_DECISION_PURPOSE` receipts (`verify_decision_receipt`).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from typing import Callable

from src.guards.wallet_shield import WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.resilience.offline_triage import sanitize_telemetry_text
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
)
from src.security.release_attester import (
    HermeticReleaseBundle,
    HermeticReleaseBundleAttester,
    ReleaseAttestationError,
)
from src.telemetry.audit_chain import TamperEvidentAuditLog


CANARY_DECISION_PURPOSE = "resilience:canary-decision-v1"
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_SEMVER_STRICT_RE = re.compile(
    r"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_HEX_DIGITS = frozenset("0123456789abcdef")


class CanarySentinelError(PermissionError):
    """Base fail-closed exception for canary rollout and drift evaluation."""


class CanaryReleaseDowngradeError(CanarySentinelError):
    """Raised when a canary release fails attestation or attempts a SemVer downgrade/duplicate."""


class CanaryTicketVerificationError(CanarySentinelError):
    """Raised when an observation presents a forged, mismatched, stale, or replayed routing ticket."""


class CanaryPromotionBlockedError(CanarySentinelError):
    """Raised when attempting to promote a rollout with insufficient samples or active drift."""


class CanaryReceiptVerificationError(CanarySentinelError):
    """Raised when a `RolloutDecisionSnapshot` sealed decision receipt fails verification."""


class ReleaseCohort(str, Enum):
    BASELINE = "BASELINE"
    CANARY = "CANARY"


class RolloutState(str, Enum):
    ACTIVE_CANARY = "ACTIVE_CANARY"
    PROMOTED = "PROMOTED"
    ROLLED_BACK = "ROLLED_BACK"


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_DIGITS for ch in value)


def _validate_identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_tenant_id(tenant_id: object) -> str:
    if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > 128:
        raise ValueError("tenant_id must be a non-empty string <= 128 chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in tenant_id):
        raise ValueError("tenant_id cannot contain ASCII control characters.")
    tenant_id.encode("utf-8")
    return tenant_id


def _parse_semver_key(version: str) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    """Parse SemVer 2.0.0 §11 into comparable tuple (numeric pre-release identifiers compare as ints)."""
    if not isinstance(version, str):
        raise CanaryReleaseDowngradeError("Version must be a string.")
    m = _SEMVER_STRICT_RE.match(version)
    if m is None:
        raise CanaryReleaseDowngradeError(f"Non-canonical SemVer 2.0.0 '{version}' rejected.")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    prerelease = m.group(4)
    if prerelease is None:
        return (major, minor, patch, 1, ())

    parsed_pre: list[tuple[int, int | str]] = []
    for ident in prerelease.split("."):
        if ident.isdigit():
            if len(ident) > 1 and ident.startswith("0"):
                raise CanaryReleaseDowngradeError(
                    f"Leading zero forbidden in numeric SemVer pre-release identifier '{ident}' in '{version}'."
                )
            parsed_pre.append((0, int(ident)))
        else:
            parsed_pre.append((1, ident))
    return (major, minor, patch, 0, tuple(parsed_pre))


@dataclass(frozen=True)
class CanaryDriftPolicy:
    """Deterministic integer thresholds governing canary promotion and auto-rollback."""

    rollout_stages_bps: tuple[int, ...] = (500, 2500, 5000, 10000)
    min_samples_per_stage: int = 8
    min_samples_before_statistical_drift: int = 4
    max_canary_error_rate_bps: int = 1500
    max_error_rate_delta_bps: int = 1000
    max_cost_amplification_ratio_milli: int = 1500
    max_absolute_cost_micros_per_call: int = 50_000
    max_latency_amplification_ratio_milli: int = 2000
    max_absolute_latency_ms: int = 5_000
    window_size: int = 256

    def __post_init__(self) -> None:
        if (
            not isinstance(self.rollout_stages_bps, tuple)
            or len(self.rollout_stages_bps) == 0
            or len(self.rollout_stages_bps) > 16
        ):
            raise ValueError("rollout_stages_bps must be a non-empty tuple of 1..16 integers.")
        prev = 0
        for stage in self.rollout_stages_bps:
            if not _is_strict_int(stage) or stage <= prev or stage > 10_000:
                raise ValueError("rollout_stages_bps must be strictly increasing integers in 1..10000.")
            prev = stage
        if self.rollout_stages_bps[-1] != 10_000:
            raise ValueError("Final stage in rollout_stages_bps must be 10000 (100%).")

        if not _is_strict_int(self.min_samples_per_stage) or self.min_samples_per_stage < 2:
            raise ValueError("min_samples_per_stage must be an integer >= 2.")
        if (
            not _is_strict_int(self.min_samples_before_statistical_drift)
            or self.min_samples_before_statistical_drift < 2
            or self.min_samples_before_statistical_drift > self.min_samples_per_stage
        ):
            raise ValueError(
                "min_samples_before_statistical_drift must be an integer in 2..min_samples_per_stage."
            )
        if not _is_strict_int(self.max_canary_error_rate_bps) or not (0 <= self.max_canary_error_rate_bps <= 10_000):
            raise ValueError("max_canary_error_rate_bps must be in 0..10000.")
        if not _is_strict_int(self.max_error_rate_delta_bps) or not (0 <= self.max_error_rate_delta_bps <= 10_000):
            raise ValueError("max_error_rate_delta_bps must be in 0..10000.")
        if (
            not _is_strict_int(self.max_cost_amplification_ratio_milli)
            or self.max_cost_amplification_ratio_milli < 1000
        ):
            raise ValueError("max_cost_amplification_ratio_milli must be >= 1000 (1.000x).")
        if not _is_strict_int(self.max_absolute_cost_micros_per_call) or self.max_absolute_cost_micros_per_call <= 0:
            raise ValueError("max_absolute_cost_micros_per_call must be a positive integer.")
        if (
            not _is_strict_int(self.max_latency_amplification_ratio_milli)
            or self.max_latency_amplification_ratio_milli < 1000
        ):
            raise ValueError("max_latency_amplification_ratio_milli must be >= 1000 (1.000x).")
        if not _is_strict_int(self.max_absolute_latency_ms) or self.max_absolute_latency_ms <= 0:
            raise ValueError("max_absolute_latency_ms must be a positive integer.")
        if not _is_strict_int(self.window_size) or self.window_size < self.min_samples_per_stage or self.window_size > 4096:
            raise ValueError("window_size must be in min_samples_per_stage..4096.")


@dataclass(frozen=True)
class CanaryRoutingTicket:
    """Single-use HMAC-authenticated routing assignment preventing forged telemetry poisoning."""

    ticket_id: str
    rollout_id: str
    stage_index: int
    tenant_id: str
    request_id: str
    cohort: ReleaseCohort
    active_release_version: str
    active_archive_sha256: str
    ticket_mac: str


@dataclass(frozen=True)
class CohortMetricsSummary:
    sample_count: int
    error_or_block_count: int
    error_rate_bps: int
    total_cost_micros: int
    mean_cost_micros: int
    total_latency_ms: int
    mean_latency_ms: int
    invariant_violations: int


@dataclass(frozen=True)
class RolloutDecisionSnapshot:
    rollout_id: str
    state: RolloutState
    stage_index: int
    canary_weight_bps: int
    active_primary_version: str
    active_primary_archive_sha256: str
    baseline_version: str
    baseline_archive_sha256: str
    canary_version: str
    canary_archive_sha256: str
    rollback_reason: str | None
    baseline_metrics: CohortMetricsSummary
    canary_metrics: CohortMetricsSummary
    sealed_decision_receipt: str | None


@dataclass(frozen=True)
class _ObservationSample:
    cost_micros: int
    latency_ms: int
    failed_or_blocked: bool
    invariant_violation: bool


class RuntimeCanaryDriftSentinel:
    """Deterministic canary traffic router, sliding-window behavioral drift detector & auto-rollback engine."""

    MAX_PENDING_TICKETS_PER_COHORT = 4_096
    MAX_PENDING_TICKETS_PER_TENANT = 64

    def __init__(
        self,
        *,
        release_attester: HermeticReleaseBundleAttester,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        wallet_shield: WalletShield | None = None,
        containment: SelfHealingCoordinator | None = None,
        policy: CanaryDriftPolicy | None = None,
        routing_secret: bytes | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(release_attester, HermeticReleaseBundleAttester):
            raise TypeError("release_attester must be a HermeticReleaseBundleAttester.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if wallet_shield is not None and not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield or None.")
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if policy is not None and not isinstance(policy, CanaryDriftPolicy):
            raise TypeError("policy must be a CanaryDriftPolicy or None.")
        if routing_secret is not None and (
            not isinstance(routing_secret, (bytes, bytearray)) or len(routing_secret) < 32
        ):
            raise ValueError("routing_secret must be at least 32 bytes when provided.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._attester = release_attester
        self._keyring = keyring
        self._audit = audit_log
        self._shield = wallet_shield
        self._containment = containment
        self._policy = policy or CanaryDriftPolicy()
        self._routing_secret = bytes(routing_secret) if routing_secret is not None else secrets.token_bytes(32)
        self._clock = clock

        self._lock = threading.Lock()
        self._last_clock: float = 0.0
        self._rollout_id: str | None = None
        self._state: RolloutState | None = None
        self._stage_index: int = 0
        self._baseline_bundle: HermeticReleaseBundle | None = None
        self._canary_bundle: HermeticReleaseBundle | None = None
        self._rollback_reason: str | None = None
        self._latest_sealed_receipt: str | None = None

        self._baseline_window: deque[_ObservationSample] = deque(maxlen=self._policy.window_size)
        self._canary_window: deque[_ObservationSample] = deque(maxlen=self._policy.window_size)
        self._stage_baseline_window: deque[_ObservationSample] = deque(maxlen=self._policy.window_size)
        self._stage_canary_window: deque[_ObservationSample] = deque(maxlen=self._policy.window_size)
        self._stage_baseline_samples: int = 0
        self._stage_canary_samples: int = 0

        self._pending_canary_tickets: dict[str, tuple[str, int, str, str, ReleaseCohort, str]] = {}
        self._pending_baseline_tickets: dict[str, tuple[str, int, str, str, ReleaseCohort, str]] = {}
        self._pending_by_tenant: dict[str, int] = {}
        self._rollout_issued_tickets: dict[str, tuple[str, int, str, str, ReleaseCohort, str]] = {}
        self._extra_secrets: set[str] = set()

    def register_sensitive_value(self, secret: str) -> None:
        """Register a runtime secret so canary rollback reasons and decision receipts redact it."""
        if not isinstance(secret, str) or len(secret) < 8:
            raise ValueError("Sensitive secret must be a string of at least 8 characters.")
        with self._lock:
            self._extra_secrets.add(secret)

    def _monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("RuntimeCanaryDriftSentinel clock returned invalid timestamp.")
        now = float(raw)
        if now < self._last_clock:
            return self._last_clock
        self._last_clock = now
        return now

    def _ensure_active_signing_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("RuntimeCanaryDriftSentinel requires an ACTIVE key in CryptoAgileKeyRing.")

    def _clear_pending_tickets_locked(self) -> None:
        self._pending_canary_tickets.clear()
        self._pending_baseline_tickets.clear()
        self._pending_by_tenant.clear()

    def _verify_and_cross_check_bundle(self, bundle: HermeticReleaseBundle, label: str) -> None:
        if not isinstance(bundle, HermeticReleaseBundle):
            raise TypeError(f"{label} must be a HermeticReleaseBundle.")
        try:
            verified = self._attester.verify_release_bundle(
                archive_bytes=bundle.archive_bytes,
                detached_attestation=bundle.detached_attestation,
                expected_release_version=bundle.release_version,
                expected_proposal_id=bundle.proposal_id,
            )
        except ReleaseAttestationError as exc:
            raise CanaryReleaseDowngradeError(f"{label} failed hermetic release attestation: {exc}") from exc

        if (
            not hmac.compare_digest(bundle.archive_sha256.encode("ascii"), verified.archive_sha256.encode("ascii"))
            or not hmac.compare_digest(
                bundle.governed_tree_sha256.encode("ascii"), verified.governed_tree_sha256.encode("ascii")
            )
            or not hmac.compare_digest(
                bundle.proof_bundle_sha256.encode("ascii"), verified.proof_bundle_sha256.encode("ascii")
            )
            or tuple(bundle.builder_agents) != verified.builder_agents
            or tuple(bundle.verifier_agents) != verified.verifier_agents
            or tuple(bundle.redteam_agents) != verified.redteam_agents
        ):
            raise CanaryReleaseDowngradeError(f"{label} dataclass fields diverge from verified attestation!")

    def start_canary_rollout(
        self,
        *,
        rollout_id: str,
        baseline_bundle: HermeticReleaseBundle,
        canary_bundle: HermeticReleaseBundle,
    ) -> RolloutDecisionSnapshot:
        """Verify both attested release bundles, enforce SemVer 2.0.0 progression, and open stage 0 canary."""
        _validate_identifier(rollout_id, "rollout_id")
        self._ensure_active_signing_key()
        self._verify_and_cross_check_bundle(baseline_bundle, "baseline_bundle")
        self._verify_and_cross_check_bundle(canary_bundle, "canary_bundle")

        if hmac.compare_digest(
            baseline_bundle.archive_sha256.encode("ascii"),
            canary_bundle.archive_sha256.encode("ascii"),
        ):
            raise CanaryReleaseDowngradeError("canary_bundle archive_sha256 must differ from baseline_bundle.")

        base_sem = _parse_semver_key(baseline_bundle.release_version)
        canary_sem = _parse_semver_key(canary_bundle.release_version)
        if canary_sem <= base_sem:
            raise CanaryReleaseDowngradeError(
                f"Canary version '{canary_bundle.release_version}' must strictly advance baseline "
                f"'{baseline_bundle.release_version}' (anti-downgrade)."
            )

        with self._lock:
            _ = self._monotonic_now_locked()
            self._rollout_id = rollout_id
            self._state = RolloutState.ACTIVE_CANARY
            self._stage_index = 0
            self._baseline_bundle = baseline_bundle
            self._canary_bundle = canary_bundle
            self._rollback_reason = None
            self._latest_sealed_receipt = None
            self._baseline_window.clear()
            self._canary_window.clear()
            self._stage_baseline_window.clear()
            self._stage_canary_window.clear()
            self._stage_baseline_samples = 0
            self._stage_canary_samples = 0
            self._clear_pending_tickets_locked()
            self._rollout_issued_tickets.clear()
            snap = self._build_snapshot_locked()

        self._audit.append(
            tenant_id="system",
            actor="canary_drift_sentinel",
            action="CANARY_ROLLOUT_STARTED",
            details={
                "baseline_archive_sha256": baseline_bundle.archive_sha256,
                "baseline_version": baseline_bundle.release_version,
                "canary_archive_sha256": canary_bundle.archive_sha256,
                "canary_version": canary_bundle.release_version,
                "canary_weight_bps": self._policy.rollout_stages_bps[0],
                "rollout_id": rollout_id,
            },
        )
        return snap

    def _compute_ticket_mac(
        self,
        *,
        ticket_id: str,
        rollout_id: str,
        stage_index: int,
        tenant_id: str,
        request_id: str,
        cohort: ReleaseCohort,
        archive_sha256: str,
    ) -> str:
        fields = (
            "canary-ticket-v1",
            ticket_id,
            rollout_id,
            str(stage_index),
            tenant_id,
            request_id,
            cohort.value,
            archive_sha256,
        )
        framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
        return hmac.new(self._routing_secret, framed, hashlib.sha256).hexdigest()

    def _validate_and_verify_ticket_mac(self, ticket: CanaryRoutingTicket) -> None:
        if not isinstance(ticket, CanaryRoutingTicket):
            raise TypeError("ticket must be a CanaryRoutingTicket.")
        try:
            _validate_identifier(ticket.ticket_id, "ticket_id")
            _validate_identifier(ticket.rollout_id, "rollout_id")
            _validate_clean_tenant_id(ticket.tenant_id)
            _validate_identifier(ticket.request_id, "request_id")
        except ValueError as exc:
            raise CanaryTicketVerificationError(f"Malformed CanaryRoutingTicket field: {exc}") from exc

        if (
            not _is_strict_int(ticket.stage_index)
            or ticket.stage_index < 0
            or not isinstance(ticket.cohort, ReleaseCohort)
            or not _is_canonical_sha256_hex(ticket.active_archive_sha256)
            or not isinstance(ticket.ticket_mac, str)
        ):
            raise CanaryTicketVerificationError("Invalid claim types in CanaryRoutingTicket.")

        expected_mac = self._compute_ticket_mac(
            ticket_id=ticket.ticket_id,
            rollout_id=ticket.rollout_id,
            stage_index=ticket.stage_index,
            tenant_id=ticket.tenant_id,
            request_id=ticket.request_id,
            cohort=ticket.cohort,
            archive_sha256=ticket.active_archive_sha256,
        )
        try:
            mac_ok = hmac.compare_digest(ticket.ticket_mac.encode("ascii"), expected_mac.encode("ascii"))
        except UnicodeEncodeError as exc:
            raise CanaryTicketVerificationError("Non-ASCII ticket_mac rejected.") from exc
        if not mac_ok:
            raise CanaryTicketVerificationError("CanaryRoutingTicket HMAC verification failed.")

    def route_request(
        self,
        *,
        tenant_id: str,
        request_id: str,
    ) -> CanaryRoutingTicket:
        """Deterministically route `(tenant_id, request_id)` without `random` and issue a quota-guarded ticket."""
        _validate_clean_tenant_id(tenant_id)
        _validate_identifier(request_id, "request_id")
        if self._shield is not None and self._shield.is_kill_switch_active(tenant_id):
            raise CanarySentinelError(f"Tenant '{tenant_id}' kill-switch active; routing denied.")

        with self._lock:
            if (
                self._rollout_id is None
                or self._state is None
                or self._baseline_bundle is None
                or self._canary_bundle is None
            ):
                raise CanarySentinelError("No canary rollout is initialized.")

            rollout_id = self._rollout_id
            stage_idx = self._stage_index

            if self._state == RolloutState.ROLLED_BACK:
                cohort = ReleaseCohort.BASELINE
                chosen = self._baseline_bundle
            elif self._state == RolloutState.PROMOTED:
                cohort = ReleaseCohort.CANARY
                chosen = self._canary_bundle
            else:
                tenant_pending = self._pending_by_tenant.get(tenant_id, 0)
                if tenant_pending >= self.MAX_PENDING_TICKETS_PER_TENANT:
                    raise CanarySentinelError(
                        f"Tenant '{tenant_id}' exceeded MAX_PENDING_TICKETS_PER_TENANT "
                        f"({self.MAX_PENDING_TICKETS_PER_TENANT}); refusing ticket flood."
                    )

                weight_bps = self._policy.rollout_stages_bps[stage_idx]
                route_key = (
                    f"{len(rollout_id)}:{rollout_id}|"
                    f"{stage_idx}|"
                    f"{len(tenant_id)}:{tenant_id}|"
                    f"{len(request_id)}:{request_id}"
                )
                digest = hmac.new(self._routing_secret, route_key.encode("utf-8"), hashlib.sha256).digest()
                bucket = int.from_bytes(digest[:8], "big") % 10_000
                if bucket < weight_bps:
                    cohort = ReleaseCohort.CANARY
                    chosen = self._canary_bundle
                    target_map = self._pending_canary_tickets
                else:
                    cohort = ReleaseCohort.BASELINE
                    chosen = self._baseline_bundle
                    target_map = self._pending_baseline_tickets

                if len(target_map) >= self.MAX_PENDING_TICKETS_PER_COHORT:
                    raise CanarySentinelError(
                        f"Pending {cohort.value} routing ticket cap ({self.MAX_PENDING_TICKETS_PER_COHORT}) "
                        f"saturated; failing closed rather than evicting in-flight tickets."
                    )

            ticket_id = secrets.token_urlsafe(18)
            t_mac = self._compute_ticket_mac(
                ticket_id=ticket_id,
                rollout_id=rollout_id,
                stage_index=stage_idx,
                tenant_id=tenant_id,
                request_id=request_id,
                cohort=cohort,
                archive_sha256=chosen.archive_sha256,
            )
            if self._state == RolloutState.ACTIVE_CANARY:
                cohort_map = (
                    self._pending_canary_tickets
                    if cohort == ReleaseCohort.CANARY
                    else self._pending_baseline_tickets
                )
                meta = (
                    rollout_id,
                    stage_idx,
                    tenant_id,
                    request_id,
                    cohort,
                    chosen.archive_sha256,
                )
                cohort_map[ticket_id] = meta
                if len(self._rollout_issued_tickets) >= (self.MAX_PENDING_TICKETS_PER_COHORT * 4):
                    oldest_issued = next(iter(self._rollout_issued_tickets))
                    del self._rollout_issued_tickets[oldest_issued]
                self._rollout_issued_tickets[ticket_id] = meta
                self._pending_by_tenant[tenant_id] = self._pending_by_tenant.get(tenant_id, 0) + 1

            return CanaryRoutingTicket(
                ticket_id=ticket_id,
                rollout_id=rollout_id,
                stage_index=stage_idx,
                tenant_id=tenant_id,
                request_id=request_id,
                cohort=cohort,
                active_release_version=chosen.release_version,
                active_archive_sha256=chosen.archive_sha256,
                ticket_mac=t_mac,
            )

    @property
    def has_active_canary_rollout(self) -> bool:
        with self._lock:
            return self._state == RolloutState.ACTIVE_CANARY

    def cancel_unrecorded_ticket(self, ticket: CanaryRoutingTicket) -> bool:
        """Release a MAC-authenticated pending ticket if pre-execution admission fails before handler runs."""
        self._validate_and_verify_ticket_mac(ticket)
        expected_tuple = (
            ticket.rollout_id,
            ticket.stage_index,
            ticket.tenant_id,
            ticket.request_id,
            ticket.cohort,
            ticket.active_archive_sha256,
        )

        with self._lock:
            if (
                self._state != RolloutState.ACTIVE_CANARY
                or self._rollout_id != ticket.rollout_id
                or self._stage_index != ticket.stage_index
            ):
                self._rollout_issued_tickets.pop(ticket.ticket_id, None)
                return False

            cohort_map = (
                self._pending_canary_tickets
                if ticket.cohort == ReleaseCohort.CANARY
                else self._pending_baseline_tickets
            )
            existing = cohort_map.get(ticket.ticket_id)
            if existing is None:
                return False
            if existing != expected_tuple:
                raise CanaryTicketVerificationError("Ticket metadata mismatch on cancel.")
            del cohort_map[ticket.ticket_id]
            self._rollout_issued_tickets.pop(ticket.ticket_id, None)
            rem = self._pending_by_tenant.get(ticket.tenant_id, 0) - 1
            if rem <= 0:
                self._pending_by_tenant.pop(ticket.tenant_id, None)
            else:
                self._pending_by_tenant[ticket.tenant_id] = rem
            return True

    def record_observation(
        self,
        *,
        ticket: CanaryRoutingTicket,
        cost_micros: int,
        latency_ms: int,
        failed_or_blocked: bool = False,
        invariant_violation: bool = False,
        anomaly_detail: str = "",
    ) -> RolloutDecisionSnapshot:
        """Consume a single-use `CanaryRoutingTicket` and trigger instant rollback if drift/invariants breach."""
        self._validate_and_verify_ticket_mac(ticket)
        if not _is_strict_int(cost_micros) or cost_micros < 0:
            raise ValueError("cost_micros must be a non-negative integer.")
        if not _is_strict_int(latency_ms) or latency_ms < 0:
            raise ValueError("latency_ms must be a non-negative integer.")
        if not isinstance(failed_or_blocked, bool) or not isinstance(invariant_violation, bool):
            raise ValueError("failed_or_blocked and invariant_violation must be booleans.")
        if not isinstance(anomaly_detail, str):
            raise TypeError("anomaly_detail must be a string.")

        if self._shield is not None and self._shield.is_kill_switch_active(ticket.tenant_id):
            raise CanarySentinelError(
                f"Observation rejected from kill-switched tenant '{ticket.tenant_id}' (anti-poisoning)."
            )

        self._ensure_active_signing_key()
        rollback_triggered_reason: str | None = None
        audit_payload: dict[str, object] | None = None
        expected_tuple = (
            ticket.rollout_id,
            ticket.stage_index,
            ticket.tenant_id,
            ticket.request_id,
            ticket.cohort,
            ticket.active_archive_sha256,
        )

        with self._lock:
            now = self._monotonic_now_locked()
            if (
                self._rollout_id is None
                or self._state is None
                or self._baseline_bundle is None
                or self._canary_bundle is None
            ):
                raise CanarySentinelError("No canary rollout is active.")

            if self._rollout_id != ticket.rollout_id:
                raise CanaryTicketVerificationError("Ticket rollout_id does not match active rollout.")

            # Single-use anti-replay check across the entire rollout lifetime
            issued_meta = self._rollout_issued_tickets.pop(ticket.ticket_id, None)
            if issued_meta is None:
                raise CanaryTicketVerificationError(
                    "CanaryRoutingTicket is unknown, already consumed (replay), or cancelled."
                )
            if issued_meta != expected_tuple:
                raise CanaryTicketVerificationError("Ticket identity fields diverge from issued record.")

            cohort_map = (
                self._pending_canary_tickets
                if ticket.cohort == ReleaseCohort.CANARY
                else self._pending_baseline_tickets
            )
            popped_stage = cohort_map.pop(ticket.ticket_id, None)
            if popped_stage is not None:
                rem = self._pending_by_tenant.get(ticket.tenant_id, 0) - 1
                if rem <= 0:
                    self._pending_by_tenant.pop(ticket.tenant_id, None)
                else:
                    self._pending_by_tenant[ticket.tenant_id] = rem

            # If a concurrent sibling thread ALREADY rolled back or promoted/advanced the stage while this
            # authentic request was executing, complete gracefully once without crashing the healthy caller!
            if self._state != RolloutState.ACTIVE_CANARY or ticket.stage_index != self._stage_index:
                return self._build_snapshot_locked()

            sample = _ObservationSample(
                cost_micros=cost_micros,
                latency_ms=latency_ms,
                failed_or_blocked=failed_or_blocked,
                invariant_violation=invariant_violation,
            )
            if ticket.cohort == ReleaseCohort.CANARY:
                self._canary_window.append(sample)
                self._stage_canary_window.append(sample)
                self._stage_canary_samples += 1
            else:
                self._baseline_window.append(sample)
                self._stage_baseline_window.append(sample)
                self._stage_baseline_samples += 1

            # Evaluate BOTH stage-local and cumulative rolling windows regardless of cohort arrival order!
            drift_reason = self._detect_window_pair_drift_locked(
                c_win=self._stage_canary_window,
                b_win=self._stage_baseline_window,
                anomaly_detail=anomaly_detail,
            )
            if drift_reason is None:
                drift_reason = self._detect_window_pair_drift_locked(
                    c_win=self._canary_window,
                    b_win=self._baseline_window,
                    anomaly_detail=anomaly_detail,
                )

            if drift_reason is not None:
                self._state = RolloutState.ROLLED_BACK
                self._rollback_reason = drift_reason
                self._clear_pending_tickets_locked()
                b_metrics = self._summarize_window(self._baseline_window)
                c_metrics = self._summarize_window(self._canary_window)
                decision_doc = {
                    "action": "AUTO_ROLLBACK_TO_BASELINE",
                    "active_archive_sha256": self._baseline_bundle.archive_sha256,
                    "active_version": self._baseline_bundle.release_version,
                    "baseline_error_rate_bps": b_metrics.error_rate_bps,
                    "canary_archive_sha256": self._canary_bundle.archive_sha256,
                    "canary_error_rate_bps": c_metrics.error_rate_bps,
                    "canary_invariant_violations": c_metrics.invariant_violations,
                    "canary_mean_cost_micros": c_metrics.mean_cost_micros,
                    "canary_version": self._canary_bundle.release_version,
                    "decided_at": now,
                    "rollback_reason": drift_reason,
                    "rollout_id": self._rollout_id,
                    "schema": "canary-decision-v1",
                    "stage_index": self._stage_index,
                    "state": RolloutState.ROLLED_BACK.value,
                }
                self._latest_sealed_receipt = self._keyring.seal(
                    payload=json.dumps(decision_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                    purpose=CANARY_DECISION_PURPOSE,
                )
                rollback_triggered_reason = drift_reason
                audit_payload = decision_doc

            snap = self._build_snapshot_locked()

        if rollback_triggered_reason is not None and audit_payload is not None:
            if self._containment is not None and ticket.cohort == ReleaseCohort.CANARY and invariant_violation:
                self._containment.record_tenant_anomaly(
                    ticket.tenant_id,
                    f"CanaryInvariantBreach:{rollback_triggered_reason[:80]}",
                )
            self._audit.append(
                tenant_id="system",
                actor="canary_drift_sentinel",
                action="CANARY_DRIFT_AUTO_ROLLBACK",
                details=audit_payload,
            )

        return snap

    @staticmethod
    def _winsorized_baseline_sum(values: list[int], hard_ceiling: int) -> int:
        """Median-Winsorized integer sum preventing 1 extreme baseline outlier from masking canary spikes."""
        if not values:
            return 0
        sorted_vals = sorted(values)
        lower_median = sorted_vals[(len(sorted_vals) - 1) // 2]
        if lower_median > 0:
            outlier_cap = min(hard_ceiling, max(4 * lower_median, 10))
        else:
            outlier_cap = min(hard_ceiling, 10)
        total = sum(min(v, outlier_cap) for v in sorted_vals)
        return total if total > 0 else len(sorted_vals)

    def _detect_window_pair_drift_locked(
        self,
        *,
        c_win: deque[_ObservationSample],
        b_win: deque[_ObservationSample],
        anomaly_detail: str,
    ) -> str | None:
        c_count = len(c_win)
        if c_count == 0:
            return None

        secrets_snap = tuple(self._extra_secrets)
        sanitized_note = (
            sanitize_telemetry_text(anomaly_detail, extra_secrets=secrets_snap, max_chars=96)
            if anomaly_detail
            else ""
        )
        suffix = f" ({sanitized_note})" if sanitized_note else ""

        # 1. Zero-tolerance hard runtime invariant breach on CANARY -> instant 1-sample rollback
        c_inv = sum(1 for s in c_win if s.invariant_violation)
        if c_inv > 0:
            return f"HARD_INVARIANT_VIOLATION:count={c_inv}{suffix}"

        # 2. Exact integer cross-multiplied statistical & amplification checks
        min_n = self._policy.min_samples_before_statistical_drift
        if c_count < min_n:
            return None

        c_errs = sum(1 for s in c_win if s.failed_or_blocked)
        if (c_errs * 10_000) > (self._policy.max_canary_error_rate_bps * c_count):
            c_bps = (c_errs * 10_000) // c_count
            return (
                f"CANARY_ERROR_RATE_EXCEEDED:{c_bps}bps>"
                f"{self._policy.max_canary_error_rate_bps}bps{suffix}"
            )

        b_count = len(b_win)
        if b_count >= min_n:
            b_errs = sum(1 for s in b_win if s.failed_or_blocked)
            if ((c_errs * b_count - b_errs * c_count) * 10_000) > (
                self._policy.max_error_rate_delta_bps * c_count * b_count
            ):
                c_bps = (c_errs * 10_000) // c_count
                b_bps = (b_errs * 10_000) // b_count
                return f"ERROR_RATE_DELTA_SURGE:canary={c_bps}bps,baseline={b_bps}bps{suffix}"

        c_tot_cost = sum(s.cost_micros for s in c_win)
        if c_tot_cost > (self._policy.max_absolute_cost_micros_per_call * c_count):
            return (
                f"CANARY_ABSOLUTE_COST_CEILING:{c_tot_cost // c_count}us>"
                f"{self._policy.max_absolute_cost_micros_per_call}us{suffix}"
            )

        if b_count >= min_n:
            b_eff_cost = self._winsorized_baseline_sum(
                [s.cost_micros for s in b_win],
                self._policy.max_absolute_cost_micros_per_call,
            )
            if (c_tot_cost * b_count * 1000) > (
                b_eff_cost * c_count * self._policy.max_cost_amplification_ratio_milli
            ):
                return (
                    f"COST_AMPLIFICATION_DRIFT:canary_sum={c_tot_cost}/{c_count}us,"
                    f"baseline_winsor_sum={b_eff_cost}/{b_count}us{suffix}"
                )

        c_tot_lat = sum(s.latency_ms for s in c_win)
        if c_tot_lat > (self._policy.max_absolute_latency_ms * c_count):
            return (
                f"CANARY_ABSOLUTE_LATENCY_CEILING:{c_tot_lat // c_count}ms>"
                f"{self._policy.max_absolute_latency_ms}ms{suffix}"
            )

        if b_count >= min_n:
            b_eff_lat = self._winsorized_baseline_sum(
                [s.latency_ms for s in b_win],
                self._policy.max_absolute_latency_ms,
            )
            if (c_tot_lat * b_count * 1000) > (
                b_eff_lat * c_count * self._policy.max_latency_amplification_ratio_milli
            ):
                return (
                    f"LATENCY_AMPLIFICATION_DRIFT:canary_sum={c_tot_lat}/{c_count}ms,"
                    f"baseline_winsor_sum={b_eff_lat}/{b_count}ms{suffix}"
                )

        return None

    def promote_canary_stage(self) -> RolloutDecisionSnapshot:
        """Advance canary to the next traffic stage (or `PROMOTED` at final stage) if sample & health gates pass."""
        self._ensure_active_signing_key()
        promoted_final = False
        stage_advanced_payload: dict[str, object] | None = None

        with self._lock:
            now = self._monotonic_now_locked()
            if (
                self._rollout_id is None
                or self._state is None
                or self._baseline_bundle is None
                or self._canary_bundle is None
            ):
                raise CanaryPromotionBlockedError("No canary rollout is initialized.")
            if self._state != RolloutState.ACTIVE_CANARY:
                raise CanaryPromotionBlockedError(f"Cannot promote rollout in state '{self._state.value}'.")

            cur_weight = self._policy.rollout_stages_bps[self._stage_index]
            if self._stage_canary_samples < self._policy.min_samples_per_stage:
                raise CanaryPromotionBlockedError(
                    f"Insufficient canary samples at stage {self._stage_index} "
                    f"({self._stage_canary_samples} < {self._policy.min_samples_per_stage})."
                )
            if cur_weight < 10_000 and self._stage_baseline_samples < self._policy.min_samples_before_statistical_drift:
                raise CanaryPromotionBlockedError(
                    f"Insufficient baseline comparison samples at stage {self._stage_index} "
                    f"({self._stage_baseline_samples} < {self._policy.min_samples_before_statistical_drift})."
                )

            # Re-verify zero drift across BOTH stage-local and cumulative windows before advancing
            drift_reason = self._detect_window_pair_drift_locked(
                c_win=self._stage_canary_window,
                b_win=self._stage_baseline_window,
                anomaly_detail="",
            )
            if drift_reason is None:
                drift_reason = self._detect_window_pair_drift_locked(
                    c_win=self._canary_window,
                    b_win=self._baseline_window,
                    anomaly_detail="",
                )
            if drift_reason is not None:
                raise CanaryPromotionBlockedError(f"Cannot promote canary with active drift: {drift_reason}")

            self._clear_pending_tickets_locked()
            if self._stage_index + 1 >= len(self._policy.rollout_stages_bps):
                self._state = RolloutState.PROMOTED
                promoted_final = True
                c_metrics = self._summarize_window(self._canary_window)
                decision_doc = {
                    "action": "PROMOTED_CANARY_TO_PRIMARY",
                    "active_archive_sha256": self._canary_bundle.archive_sha256,
                    "active_version": self._canary_bundle.release_version,
                    "baseline_archive_sha256": self._baseline_bundle.archive_sha256,
                    "baseline_version": self._baseline_bundle.release_version,
                    "canary_error_rate_bps": c_metrics.error_rate_bps,
                    "canary_mean_cost_micros": c_metrics.mean_cost_micros,
                    "decided_at": now,
                    "rollout_id": self._rollout_id,
                    "schema": "canary-decision-v1",
                    "stage_index": self._stage_index,
                    "state": RolloutState.PROMOTED.value,
                }
            else:
                self._stage_index += 1
                self._stage_baseline_samples = 0
                self._stage_canary_samples = 0
                self._stage_baseline_window.clear()
                self._stage_canary_window.clear()
                decision_doc = {
                    "action": "STAGE_ADVANCED",
                    "active_archive_sha256": self._baseline_bundle.archive_sha256,
                    "active_version": self._baseline_bundle.release_version,
                    "canary_archive_sha256": self._canary_bundle.archive_sha256,
                    "canary_version": self._canary_bundle.release_version,
                    "decided_at": now,
                    "new_canary_weight_bps": self._policy.rollout_stages_bps[self._stage_index],
                    "rollout_id": self._rollout_id,
                    "schema": "canary-decision-v1",
                    "stage_index": self._stage_index,
                    "state": RolloutState.ACTIVE_CANARY.value,
                }

            self._latest_sealed_receipt = self._keyring.seal(
                payload=json.dumps(decision_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                purpose=CANARY_DECISION_PURPOSE,
            )
            stage_advanced_payload = decision_doc
            snap = self._build_snapshot_locked()

        if stage_advanced_payload is not None:
            self._audit.append(
                tenant_id="system",
                actor="canary_drift_sentinel",
                action="CANARY_RELEASE_PROMOTED" if promoted_final else "CANARY_STAGE_ADVANCED",
                details=stage_advanced_payload,
            )
        return snap

    def verify_decision_receipt(self, *, snapshot: RolloutDecisionSnapshot) -> dict[str, object]:
        """Cryptographically verify `snapshot.sealed_decision_receipt` and cross-check snapshot fields."""
        if not isinstance(snapshot, RolloutDecisionSnapshot):
            raise TypeError("snapshot must be a RolloutDecisionSnapshot.")
        if not isinstance(snapshot.sealed_decision_receipt, str) or not snapshot.sealed_decision_receipt:
            raise CanaryReceiptVerificationError("snapshot.sealed_decision_receipt is missing or empty.")

        try:
            raw = self._keyring.open(
                envelope=snapshot.sealed_decision_receipt,
                expected_purpose=CANARY_DECISION_PURPOSE,
            )
            doc = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CanaryReceiptVerificationError(f"Canary decision receipt verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "canary-decision-v1":
            raise CanaryReceiptVerificationError("Invalid canary decision receipt schema.")

        r_rollout = doc.get("rollout_id")
        r_state = doc.get("state")
        r_stage = doc.get("stage_index")
        r_ver = doc.get("active_version")
        r_sha = doc.get("active_archive_sha256")

        if (
            not isinstance(r_rollout, str)
            or not isinstance(r_state, str)
            or not _is_strict_int(r_stage)
            or not isinstance(r_ver, str)
            or not _is_canonical_sha256_hex(r_sha)
        ):
            raise CanaryReceiptVerificationError("Malformed claims in canary decision receipt.")
        assert isinstance(r_sha, str)

        if (
            r_rollout != snapshot.rollout_id
            or r_state != snapshot.state.value
            or r_stage != snapshot.stage_index
            or r_ver != snapshot.active_primary_version
            or not hmac.compare_digest(r_sha.encode("ascii"), snapshot.active_primary_archive_sha256.encode("ascii"))
        ):
            raise CanaryReceiptVerificationError(
                "RolloutDecisionSnapshot fields diverge from sealed canary decision receipt!"
            )
        return doc

    def snapshot(self) -> RolloutDecisionSnapshot:
        with self._lock:
            if (
                self._rollout_id is None
                or self._state is None
                or self._baseline_bundle is None
                or self._canary_bundle is None
            ):
                raise CanarySentinelError("No canary rollout is initialized.")
            return self._build_snapshot_locked()

    @staticmethod
    def _summarize_window(window: deque[_ObservationSample]) -> CohortMetricsSummary:
        count = len(window)
        if count == 0:
            return CohortMetricsSummary(
                sample_count=0,
                error_or_block_count=0,
                error_rate_bps=0,
                total_cost_micros=0,
                mean_cost_micros=0,
                total_latency_ms=0,
                mean_latency_ms=0,
                invariant_violations=0,
            )
        errs = sum(1 for s in window if s.failed_or_blocked)
        inv_v = sum(1 for s in window if s.invariant_violation)
        tot_cost = sum(s.cost_micros for s in window)
        tot_lat = sum(s.latency_ms for s in window)
        return CohortMetricsSummary(
            sample_count=count,
            error_or_block_count=errs,
            error_rate_bps=(errs * 10_000) // count,
            total_cost_micros=tot_cost,
            mean_cost_micros=tot_cost // count,
            total_latency_ms=tot_lat,
            mean_latency_ms=tot_lat // count,
            invariant_violations=inv_v,
        )

    def _build_snapshot_locked(self) -> RolloutDecisionSnapshot:
        assert (
            self._rollout_id is not None
            and self._state is not None
            and self._baseline_bundle is not None
            and self._canary_bundle is not None
        )
        if self._state == RolloutState.ROLLED_BACK:
            weight_bps = 0
            primary_ver = self._baseline_bundle.release_version
            primary_sha = self._baseline_bundle.archive_sha256
        elif self._state == RolloutState.PROMOTED:
            weight_bps = 10_000
            primary_ver = self._canary_bundle.release_version
            primary_sha = self._canary_bundle.archive_sha256
        else:
            weight_bps = self._policy.rollout_stages_bps[self._stage_index]
            primary_ver = self._baseline_bundle.release_version
            primary_sha = self._baseline_bundle.archive_sha256

        return RolloutDecisionSnapshot(
            rollout_id=self._rollout_id,
            state=self._state,
            stage_index=self._stage_index,
            canary_weight_bps=weight_bps,
            active_primary_version=primary_ver,
            active_primary_archive_sha256=primary_sha,
            baseline_version=self._baseline_bundle.release_version,
            baseline_archive_sha256=self._baseline_bundle.archive_sha256,
            canary_version=self._canary_bundle.release_version,
            canary_archive_sha256=self._canary_bundle.archive_sha256,
            rollback_reason=self._rollback_reason,
            baseline_metrics=self._summarize_window(self._baseline_window),
            canary_metrics=self._summarize_window(self._canary_window),
            sealed_decision_receipt=self._latest_sealed_receipt,
        )
