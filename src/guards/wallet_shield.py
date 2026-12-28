"""Atomic Denial-of-Wallet & Runaway-Loop Circuit Breakers.

Designed to stop volumetric agent-swarm attacks, TOCTOU concurrent budget
exhaustion, clock-rollback double-spends, ephemeral-tenant memory exhaustion,
and recursive tool-call billing loops.
"""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import math
import threading
import time
from typing import Callable, Iterator


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class CircuitTrippedError(RuntimeError):
    """Raised when a spend cap, rate limit, concurrency cap, or loop guard trips."""


class KillSwitchTrippedError(CircuitTrippedError):
    """Raised when the global or tenant emergency kill-switch is active."""


class BudgetExceededError(CircuitTrippedError):
    """Raised when a tenant or global budget reservation fails."""


class RateLimitExceededError(CircuitTrippedError):
    """Raised when request rate or max in-flight concurrency is exceeded."""


class RunawayLoopError(CircuitTrippedError):
    """Raised when an agent loop exceeds max_steps or repeats identical actions."""


@dataclass(frozen=True)
class ShieldConfig:
    """Configuration using integer micro-dollars (1 USD = 1_000_000 units) to prevent float drift."""

    tenant_budget_micros: int
    global_budget_micros: int
    window_seconds: float = 3600.0
    max_requests_per_window: int = 120
    max_in_flight_per_tenant: int = 8


class WalletShield:
    """Thread-safe pre-reservation budget & concurrency circuit breaker.

    Pre-reserves worst-case cost *before* an upstream call executes so a parallel
    attacker swarm cannot bypass spend caps via concurrent in-flight requests (TOCTOU).
    """

    def __init__(
        self,
        config: ShieldConfig,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not _is_strict_int(config.tenant_budget_micros) or config.tenant_budget_micros <= 0:
            raise ValueError("tenant_budget_micros must be a positive integer.")
        if not _is_strict_int(config.global_budget_micros) or config.global_budget_micros <= 0:
            raise ValueError("global_budget_micros must be a positive integer.")
        if (
            not isinstance(config.window_seconds, (int, float))
            or isinstance(config.window_seconds, bool)
            or not math.isfinite(config.window_seconds)
            or config.window_seconds <= 0
        ):
            raise ValueError("window_seconds must be a finite positive number.")
        if not _is_strict_int(config.max_requests_per_window) or config.max_requests_per_window <= 0:
            raise ValueError("max_requests_per_window must be a positive integer.")
        if not _is_strict_int(config.max_in_flight_per_tenant) or config.max_in_flight_per_tenant <= 0:
            raise ValueError("max_in_flight_per_tenant must be a positive integer.")

        self._config = config
        self._clock = clock
        self._lock = threading.Lock()
        self._global_kill = False
        self._killed_tenants: set[str] = set()
        self._last_clock: float | None = None
        self._last_full_sweep: float | None = None

        # Rolling ledger entries: deque of (timestamp, amount_micros)
        self._global_ledger: deque[tuple[float, int]] = deque()
        self._tenant_ledgers: dict[str, deque[tuple[float, int]]] = {}
        self._tenant_requests: dict[str, deque[float]] = {}
        self._in_flight: dict[str, int] = {}
        self._reserved_global: int = 0
        self._reserved_tenant: dict[str, int] = {}

    def _monotonic_now(self) -> float:
        """Read clock and clamp non-decreasingly to prevent rollback double-spend attacks."""
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            raise ValueError("Clock returned non-finite timestamp.")
        now = float(raw)
        if self._last_clock is not None and now < self._last_clock:
            now = self._last_clock
        else:
            self._last_clock = now
        return now

    def trip_kill_switch(self, tenant_id: str | None = None) -> None:
        """Deterministically isolate a single tenant or the entire service."""
        with self._lock:
            if tenant_id is None:
                self._global_kill = True
            else:
                self._killed_tenants.add(tenant_id)

    def reset_kill_switch(self, tenant_id: str | None = None) -> None:
        with self._lock:
            if tenant_id is None:
                self._global_kill = False
            else:
                self._killed_tenants.discard(tenant_id)

    def is_kill_switch_active(self, tenant_id: str | None = None) -> bool:
        """Return True if global kill-switch or the given tenant's kill-switch is tripped."""
        with self._lock:
            if self._global_kill:
                return True
            if tenant_id is not None and tenant_id in self._killed_tenants:
                return True
            return False

    def _evict_expired_for_tenant(self, cutoff: float, tenant_id: str) -> None:
        t_ledger = self._tenant_ledgers.get(tenant_id)
        if t_ledger is not None:
            while t_ledger and t_ledger[0][0] <= cutoff:
                t_ledger.popleft()
            if not t_ledger and self._in_flight.get(tenant_id, 0) == 0:
                del self._tenant_ledgers[tenant_id]

        t_reqs = self._tenant_requests.get(tenant_id)
        if t_reqs is not None:
            while t_reqs and t_reqs[0] <= cutoff:
                t_reqs.popleft()
            if not t_reqs and self._in_flight.get(tenant_id, 0) == 0:
                del self._tenant_requests[tenant_id]

    def _evict_expired(self, now: float, tenant_id: str) -> None:
        cutoff = now - self._config.window_seconds
        while self._global_ledger and self._global_ledger[0][0] <= cutoff:
            self._global_ledger.popleft()

        self._evict_expired_for_tenant(cutoff, tenant_id)

        # Periodic housekeeping sweep so expired ephemeral tenants never leak memory
        if self._last_full_sweep is None or (now - self._last_full_sweep) >= self._config.window_seconds:
            for tid in list(self._tenant_ledgers.keys()):
                if tid != tenant_id:
                    self._evict_expired_for_tenant(cutoff, tid)
            for tid in list(self._tenant_requests.keys()):
                if tid != tenant_id:
                    self._evict_expired_for_tenant(cutoff, tid)
            self._last_full_sweep = now

    @contextmanager
    def guard_call(
        self,
        tenant_id: str,
        max_cost_micros: int,
    ) -> Iterator[Callable[[int], None]]:
        """Atomically reserve budget & concurrency slot before running metered work.

        Yields a single-use `settle(actual_cost_micros)` callback. If `settle` is never
        called or if any unhandled exception escapes the `with` block, the full
        `max_cost_micros` remains charged conservatively.
        """
        if not tenant_id or not isinstance(tenant_id, str):
            raise ValueError("tenant_id must be a non-empty string.")
        if not _is_strict_int(max_cost_micros) or max_cost_micros <= 0:
            raise ValueError("max_cost_micros must be a positive integer.")

        settled_cost: int | None = None
        settle_committed = False
        settle_poisoned = False
        closed = False
        block_failed = False

        def settle(actual_cost_micros: int) -> None:
            nonlocal settled_cost, settle_committed, settle_poisoned
            with self._lock:
                if closed:
                    raise RuntimeError("Cannot call settle() after guard_call context has exited.")
                if settle_poisoned or settle_committed:
                    settled_cost = None
                    settle_poisoned = True
                    raise RuntimeError("settle() has already been committed for this guard_call.")
                if not _is_strict_int(actual_cost_micros) or actual_cost_micros < 0:
                    raise ValueError("actual_cost_micros must be a non-negative integer.")
                if actual_cost_micros > max_cost_micros:
                    raise BudgetExceededError(
                        f"Actual cost ({actual_cost_micros}) exceeded pre-reserved cap ({max_cost_micros})."
                    )
                settled_cost = actual_cost_micros
                settle_committed = True

        with self._lock:
            if self._global_kill or tenant_id in self._killed_tenants:
                raise KillSwitchTrippedError(f"Kill-switch active for tenant '{tenant_id}'.")

            now = self._monotonic_now()
            self._evict_expired(now, tenant_id)

            in_flight = self._in_flight.get(tenant_id, 0)
            if in_flight >= self._config.max_in_flight_per_tenant:
                raise RateLimitExceededError(
                    f"Max in-flight concurrency ({self._config.max_in_flight_per_tenant}) exceeded for '{tenant_id}'."
                )

            existing_reqs = self._tenant_requests.get(tenant_id)
            if existing_reqs is not None and len(existing_reqs) >= self._config.max_requests_per_window:
                raise RateLimitExceededError(
                    f"Rate limit ({self._config.max_requests_per_window}/window) exceeded for '{tenant_id}'."
                )

            existing_ledger = self._tenant_ledgers.get(tenant_id)
            tenant_ledger_sum = sum(cost for _, cost in existing_ledger) if existing_ledger else 0
            tenant_spent = tenant_ledger_sum + self._reserved_tenant.get(tenant_id, 0)
            global_spent = sum(cost for _, cost in self._global_ledger) + self._reserved_global

            if tenant_spent + max_cost_micros > self._config.tenant_budget_micros:
                raise BudgetExceededError(f"Tenant '{tenant_id}' budget cap exceeded.")
            if global_spent + max_cost_micros > self._config.global_budget_micros:
                raise BudgetExceededError("Global budget circuit breaker tripped.")

            # Allocate per-tenant structures ONLY after all admission checks succeed
            reqs = self._tenant_requests.setdefault(tenant_id, deque())
            reqs.append(now)
            self._in_flight[tenant_id] = in_flight + 1
            self._reserved_tenant[tenant_id] = self._reserved_tenant.get(tenant_id, 0) + max_cost_micros
            self._reserved_global += max_cost_micros

        try:
            yield settle
        except BaseException:
            block_failed = True
            raise
        finally:
            with self._lock:
                closed = True
                final_charge = (
                    max_cost_micros
                    if (block_failed or settle_poisoned or settled_cost is None)
                    else settled_cost
                )
                end_now = self._monotonic_now()

                remaining_in_flight = self._in_flight[tenant_id] - 1
                if remaining_in_flight <= 0:
                    del self._in_flight[tenant_id]
                else:
                    self._in_flight[tenant_id] = remaining_in_flight

                remaining_reserved = self._reserved_tenant[tenant_id] - max_cost_micros
                if remaining_reserved <= 0:
                    del self._reserved_tenant[tenant_id]
                else:
                    self._reserved_tenant[tenant_id] = remaining_reserved

                self._reserved_global -= max_cost_micros
                if final_charge > 0:
                    self._tenant_ledgers.setdefault(tenant_id, deque()).append((end_now, final_charge))
                    self._global_ledger.append((end_now, final_charge))


class BoundedAgentLoop:
    """Thread-safe guard preventing runaway recursive agent/tool loops and oscillation."""

    def __init__(self, max_steps: int = 15, max_identical_actions: int = 2) -> None:
        if not _is_strict_int(max_steps) or max_steps <= 0:
            raise ValueError("max_steps must be a positive integer.")
        if not _is_strict_int(max_identical_actions) or max_identical_actions <= 0:
            raise ValueError("max_identical_actions must be a positive integer.")
        self._max_steps = max_steps
        self._max_identical = max_identical_actions
        self._steps = 0
        self._seen_counts: dict[str, int] = {}
        self._tripped = False
        self._lock = threading.Lock()

    def record_step(self, tool_name: str, canonical_args: str) -> int:
        if not isinstance(tool_name, str) or not isinstance(canonical_args, str):
            raise TypeError("tool_name and canonical_args must be strings.")

        # Length-prefixed encoding prevents delimiter collisions across arbitrary embedded bytes
        framed = f"{len(tool_name)}:{tool_name}|{len(canonical_args)}:{canonical_args}".encode("utf-8")
        digest = hashlib.sha256(framed).hexdigest()

        with self._lock:
            if self._tripped:
                raise RunawayLoopError("BoundedAgentLoop has already tripped and is latched.")

            next_step = self._steps + 1
            if next_step > self._max_steps:
                self._tripped = True
                raise RunawayLoopError(f"Agent exceeded max_steps ({self._max_steps}).")

            count = self._seen_counts.get(digest, 0) + 1
            if count > self._max_identical:
                self._tripped = True
                raise RunawayLoopError(
                    f"Loop oscillation detected: '{tool_name}' repeated {count} times with identical arguments."
                )

            self._steps = next_step
            self._seen_counts[digest] = count
            return self._steps
