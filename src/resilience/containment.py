"""Deterministic Self-Healing & Anomaly Containment Coordinator.

Implements closed-loop runtime resilience WITHOUT unsafe live AI code mutation:
- Sliding-window fault detection (`CLOSED` -> `OPEN` -> single-flight `HALF_OPEN` -> `CLOSED`)
- Deterministic degraded-mode fallback shedding when `OPEN` or when `HALF_OPEN` probe slot is busy
- Per-tenant anomaly quarantine wired directly into `WalletShield.trip_kill_switch`
- Immutable `IncidentPacket` generation + `TamperEvidentAuditLog` recording for out-of-band repair swarms
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
from enum import Enum
import math
import threading
import time
from typing import Callable, TypeVar

from src.guards.wallet_shield import WalletShield
from src.telemetry.audit_chain import TamperEvidentAuditLog


T = TypeVar("T")
MAX_TRACKED_ANOMALY_TENANTS = 1024


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_positive_finite_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    )


class HealthState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class ContainmentOpenError(RuntimeError):
    """Raised when a component is isolated in OPEN/HALF_OPEN containment with no fallback."""


@dataclass(frozen=True)
class ContainmentConfig:
    component_name: str
    failure_threshold: int = 5
    window_seconds: float = 60.0
    cooldown_seconds: float = 30.0
    recovery_success_threshold: int = 2
    tenant_anomaly_threshold: int = 3
    max_incident_history: int = 100


@dataclass(frozen=True)
class IncidentPacket:
    """Out-of-band diagnostic artifact emitted for offline staging repair swarms."""

    incident_id: int
    component_name: str
    triggered_at: float
    previous_state: HealthState
    new_state: HealthState
    failure_count_in_window: int
    last_error_type: str
    last_error_message: str
    quarantined_tenant_id: str | None = None


class SelfHealingCoordinator:
    """Thread-safe deterministic containment, single-flight probe recovery, and tenant quarantine."""

    def __init__(
        self,
        config: ContainmentConfig,
        *,
        audit_log: TamperEvidentAuditLog | None = None,
        wallet_shield: WalletShield | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(config.component_name, str) or not config.component_name:
            raise ValueError("component_name must be a non-empty string.")
        if not _is_strict_int(config.failure_threshold) or config.failure_threshold <= 0:
            raise ValueError("failure_threshold must be a positive integer.")
        if not _is_positive_finite_number(config.window_seconds):
            raise ValueError("window_seconds must be a finite positive number.")
        if not _is_positive_finite_number(config.cooldown_seconds):
            raise ValueError("cooldown_seconds must be a finite positive number.")
        if not _is_strict_int(config.recovery_success_threshold) or config.recovery_success_threshold <= 0:
            raise ValueError("recovery_success_threshold must be a positive integer.")
        if not _is_strict_int(config.tenant_anomaly_threshold) or config.tenant_anomaly_threshold <= 0:
            raise ValueError("tenant_anomaly_threshold must be a positive integer.")
        if not _is_strict_int(config.max_incident_history) or config.max_incident_history <= 0:
            raise ValueError("max_incident_history must be a positive integer.")
        if audit_log is not None and not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog or None.")
        if wallet_shield is not None and not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield or None.")

        self._config = config
        self._audit = audit_log
        self._shield = wallet_shield
        self._clock = clock
        self._lock = threading.Lock()

        self._state = HealthState.CLOSED
        self._opened_at: float | None = None
        self._last_clock: float | None = None
        self._last_tenant_sweep: float | None = None

        self._failures: deque[float] = deque()
        self._half_open_probe_in_flight = False
        self._half_open_successes = 0

        self._tenant_anomalies: OrderedDict[str, deque[float]] = OrderedDict()
        self._quarantined_tenants: set[str] = set()
        self._incident_seq = 0
        self._incidents: deque[IncidentPacket] = deque(maxlen=config.max_incident_history)

    def _monotonic_now(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            raise ValueError("Clock returned non-finite timestamp.")
        now = float(raw)
        if self._last_clock is not None and now < self._last_clock:
            now = self._last_clock
        else:
            self._last_clock = now
        return now

    @property
    def state(self) -> HealthState:
        with self._lock:
            now = self._monotonic_now()
            self._maybe_promote_open_to_half_open(now)
            return self._state

    def incidents(self) -> tuple[IncidentPacket, ...]:
        with self._lock:
            return tuple(self._incidents)

    def _maybe_promote_open_to_half_open(self, now: float) -> None:
        if (
            self._state == HealthState.OPEN
            and self._opened_at is not None
            and (now - self._opened_at) >= self._config.cooldown_seconds
        ):
            self._state = HealthState.HALF_OPEN
            self._half_open_probe_in_flight = False
            self._half_open_successes = 0

    def _evict_expired_failures(self, now: float) -> None:
        cutoff = now - self._config.window_seconds
        while self._failures and self._failures[0] <= cutoff:
            self._failures.popleft()

    def _emit_incident_locked(
        self,
        *,
        now: float,
        prev_state: HealthState,
        new_state: HealthState,
        failure_count: int,
        err_type: str,
        err_msg: str,
        quarantined_tenant_id: str | None = None,
    ) -> IncidentPacket:
        self._incident_seq += 1
        packet = IncidentPacket(
            incident_id=self._incident_seq,
            component_name=self._config.component_name,
            triggered_at=now,
            previous_state=prev_state,
            new_state=new_state,
            failure_count_in_window=failure_count,
            last_error_type=err_type,
            last_error_message=err_msg[:256],
            quarantined_tenant_id=quarantined_tenant_id,
        )
        self._incidents.append(packet)
        return packet

    def record_tenant_anomaly(self, tenant_id: str, reason: str) -> bool:
        """Track tenant-scoped drift/abuse anomalies and isolate the tenant on threshold breach.

        Returns True if the tenant is quarantined (idempotent once quarantined so retry floods
        cannot evict component IncidentPackets or spam the audit chain).
        """
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("tenant_id must be a non-empty string.")
        if not isinstance(reason, str) or not reason:
            raise ValueError("reason must be a non-empty string.")

        newly_quarantined = False
        already_quarantined = False
        with self._lock:
            if tenant_id in self._quarantined_tenants:
                already_quarantined = True
            else:
                now = self._monotonic_now()
                cutoff = now - self._config.window_seconds

                if self._last_tenant_sweep is None or (now - self._last_tenant_sweep) >= self._config.window_seconds:
                    for tid in list(self._tenant_anomalies.keys()):
                        dq_existing = self._tenant_anomalies[tid]
                        while dq_existing and dq_existing[0] <= cutoff:
                            dq_existing.popleft()
                        if not dq_existing:
                            del self._tenant_anomalies[tid]
                    self._last_tenant_sweep = now

                if tenant_id in self._tenant_anomalies:
                    dq = self._tenant_anomalies[tenant_id]
                    self._tenant_anomalies.move_to_end(tenant_id)
                else:
                    if len(self._tenant_anomalies) >= MAX_TRACKED_ANOMALY_TENANTS:
                        self._tenant_anomalies.popitem(last=False)
                    dq = deque()
                    self._tenant_anomalies[tenant_id] = dq

                while dq and dq[0] <= cutoff:
                    dq.popleft()
                dq.append(now)

                if len(dq) >= self._config.tenant_anomaly_threshold:
                    newly_quarantined = True
                    self._quarantined_tenants.add(tenant_id)
                    del self._tenant_anomalies[tenant_id]
                    self._emit_incident_locked(
                        now=now,
                        prev_state=self._state,
                        new_state=self._state,
                        failure_count=len(dq),
                        err_type="TenantAnomalyThresholdExceeded",
                        err_msg=reason,
                        quarantined_tenant_id=tenant_id,
                    )

        if already_quarantined:
            if self._shield is not None:
                self._shield.trip_kill_switch(tenant_id)
            return True

        if newly_quarantined:
            if self._shield is not None:
                self._shield.trip_kill_switch(tenant_id)
            if self._audit is not None:
                self._audit.append(
                    tenant_id=tenant_id,
                    actor="self_healing_coordinator",
                    action="TENANT_QUARANTINED",
                    details={
                        "component": self._config.component_name,
                        "reason": reason[:256],
                        "shield_isolated": self._shield is not None,
                    },
                )
            return True

        return False

    def execute(
        self,
        operation: Callable[[], T],
        *,
        fallback: Callable[[], T] | None = None,
    ) -> T:
        """Execute `operation` under deterministic circuit-breaker & single-flight probe recovery."""
        if not callable(operation):
            raise TypeError("operation must be callable.")
        if fallback is not None and not callable(fallback):
            raise TypeError("fallback must be callable or None.")

        is_half_open_probe = False
        use_fallback = False

        with self._lock:
            now = self._monotonic_now()
            self._maybe_promote_open_to_half_open(now)

            if self._state == HealthState.OPEN:
                if fallback is None:
                    raise ContainmentOpenError(
                        f"Component '{self._config.component_name}' is isolated in OPEN containment."
                    )
                use_fallback = True

            elif self._state == HealthState.HALF_OPEN:
                # Single-flight probe gate prevents thundering-herd stampede during recovery
                if self._half_open_probe_in_flight:
                    if fallback is None:
                        raise ContainmentOpenError(
                            f"Component '{self._config.component_name}' is probing recovery (HALF_OPEN busy)."
                        )
                    use_fallback = True
                else:
                    self._half_open_probe_in_flight = True
                    is_half_open_probe = True

        if use_fallback:
            assert fallback is not None
            return fallback()

        try:
            result = operation()
        except Exception as exc:
            audit_event: tuple[str, dict[str, object]] | None = None
            with self._lock:
                fail_now = self._monotonic_now()
                prev_state = self._state
                self._evict_expired_failures(fail_now)
                self._failures.append(fail_now)

                if is_half_open_probe:
                    # Any probe Exception immediately re-opens containment for another full cooldown
                    self._half_open_probe_in_flight = False
                    self._half_open_successes = 0
                    self._state = HealthState.OPEN
                    self._opened_at = fail_now
                    packet = self._emit_incident_locked(
                        now=fail_now,
                        prev_state=prev_state,
                        new_state=HealthState.OPEN,
                        failure_count=len(self._failures),
                        err_type=type(exc).__name__,
                        err_msg=str(exc),
                    )
                    audit_event = (
                        "CONTAINMENT_REOPENED",
                        {
                            "component": self._config.component_name,
                            "incident_id": packet.incident_id,
                            "error_type": packet.last_error_type,
                        },
                    )
                elif (
                    self._state == HealthState.CLOSED
                    and len(self._failures) >= self._config.failure_threshold
                ):
                    self._state = HealthState.OPEN
                    self._opened_at = fail_now
                    packet = self._emit_incident_locked(
                        now=fail_now,
                        prev_state=prev_state,
                        new_state=HealthState.OPEN,
                        failure_count=len(self._failures),
                        err_type=type(exc).__name__,
                        err_msg=str(exc),
                    )
                    audit_event = (
                        "CONTAINMENT_TRIPPED_OPEN",
                        {
                            "component": self._config.component_name,
                            "incident_id": packet.incident_id,
                            "failures_in_window": packet.failure_count_in_window,
                            "error_type": packet.last_error_type,
                        },
                    )

            if audit_event is not None and self._audit is not None:
                self._audit.append(
                    tenant_id="system",
                    actor="self_healing_coordinator",
                    action=audit_event[0],
                    details=audit_event[1],
                )

            if fallback is not None:
                return fallback()
            raise
        except BaseException:
            # Control-flow signals (KeyboardInterrupt, cancellation) release probe slot without tripping circuit
            if is_half_open_probe:
                with self._lock:
                    self._half_open_probe_in_flight = False
            raise

        # Operation succeeded
        healed_audit = False
        with self._lock:
            if is_half_open_probe:
                self._half_open_probe_in_flight = False
                self._half_open_successes += 1
                if self._half_open_successes >= self._config.recovery_success_threshold:
                    self._state = HealthState.CLOSED
                    self._opened_at = None
                    self._half_open_successes = 0
                    self._failures.clear()
                    healed_audit = True

        if healed_audit and self._audit is not None:
            self._audit.append(
                tenant_id="system",
                actor="self_healing_coordinator",
                action="CONTAINMENT_SELF_HEALED_CLOSED",
                details={"component": self._config.component_name},
            )

        return result
