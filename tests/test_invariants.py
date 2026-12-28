"""Independent Formal Invariant Verification Suite for verifiable-swarm-kit.

Covers:
1. WalletShield micro-dollar tenant/global spend caps, partial/zero settlement
   refunds, conservative full-reservation charging on unhandled exceptions,
   in-flight concurrency caps, and concurrent TOCTOU swarm resistance.
2. WalletShield deterministic rolling-window eviction restoring spend and rate
   quotas after `window_seconds`.
3. WalletShield deterministic per-tenant and global emergency kill-switches and
   reset recovery.
4. BoundedAgentLoop exact trip thresholds (`max_steps + 1` and
   `max_identical_actions + 1`).
5. PolicyEngine short-TTL cap (`MAX_TTL_SECONDS`), wildcard `*` prohibition,
   exact tenant isolation, immediate `jti` revocation, expiry/future-iat bounds,
   and cryptographic tamper rejection.
6. `scripts/policy_gate.py` clean pass on `src/` and deterministic violation
   detection on synthetic AST fixtures.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import ModuleType
import unittest
from unittest.mock import patch

from src.guards.wallet_shield import (
    BoundedAgentLoop,
    BudgetExceededError,
    CircuitTrippedError,
    KillSwitchTrippedError,
    RateLimitExceededError,
    RunawayLoopError,
    ShieldConfig,
    WalletShield,
)
from src.security.policy import (
    AuthorizationError,
    CapabilityClaims,
    PolicyEngine,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
POLICY_GATE_PATH = REPO_ROOT / "scripts" / "policy_gate.py"


def _load_policy_gate_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("policy_gate", POLICY_GATE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {POLICY_GATE_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


policy_gate = _load_policy_gate_module()


class FakeClock:
    """Deterministic monotonic/wall clock for testing time-sensitive invariants."""

    def __init__(self, initial: float = 1_000_000.0) -> None:
        self._now = float(initial)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, delta_seconds: float) -> float:
        with self._lock:
            self._now += delta_seconds
            return self._now

    def set(self, timestamp: float) -> None:
        with self._lock:
            self._now = float(timestamp)


class TestWalletShieldBudgetInvariants(unittest.TestCase):
    """Invariant 1: Tenant & global spend never exceed configured micro-dollar budgets."""

    def test_invalid_shield_configuration_and_call_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            WalletShield(ShieldConfig(tenant_budget_micros=0, global_budget_micros=100))
        with self.assertRaises(ValueError):
            WalletShield(ShieldConfig(tenant_budget_micros=100, global_budget_micros=-1))
        with self.assertRaises(ValueError):
            WalletShield(
                ShieldConfig(tenant_budget_micros=100, global_budget_micros=200, window_seconds=0)
            )
        with self.assertRaises(ValueError):
            WalletShield(
                ShieldConfig(
                    tenant_budget_micros=100,
                    global_budget_micros=200,
                    max_requests_per_window=0,
                )
            )
        with self.assertRaises(ValueError):
            WalletShield(
                ShieldConfig(
                    tenant_budget_micros=100,
                    global_budget_micros=200,
                    max_in_flight_per_tenant=0,
                )
            )

        shield = WalletShield(ShieldConfig(tenant_budget_micros=500, global_budget_micros=1_000))
        for bad_tenant in ("", None):
            with self.assertRaises(ValueError):
                with shield.guard_call(bad_tenant, 10):  # type: ignore[arg-type]
                    pass

        for bad_cost in (0, -5, True, 12.5):
            with self.assertRaises(ValueError):
                with shield.guard_call("tenant-a", bad_cost):  # type: ignore[arg-type]
                    pass

    def test_tenant_and_global_caps_enforced_to_exact_micro_dollar(self) -> None:
        clock = FakeClock()
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000,
                global_budget_micros=1_500,
                window_seconds=60.0,
            ),
            clock=clock,
        )

        # Tenant A spends 600 + 400 = 1_000 (exact tenant cap).
        with shield.guard_call("tenant-a", 600) as settle:
            settle(600)
        with shield.guard_call("tenant-a", 400) as settle:
            settle(400)

        # 1 micro-dollar over tenant A's cap is blocked.
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 1):
                self.fail("Call exceeding tenant budget must not execute body.")

        # Tenant B has 1_000 tenant budget, but only 500 global budget remains.
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-b", 501):
                self.fail("Call exceeding global budget must not execute body.")

        # Exact remaining 500 global micro-dollars succeeds.
        with shield.guard_call("tenant-b", 500) as settle:
            settle(500)

        # Global budget is now saturated at 1_500; even a fresh tenant C is blocked.
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-c", 1):
                self.fail("Call exceeding saturated global budget must not execute.")

    def test_settle_refunds_unused_reservation_including_zero_actual_cost(self) -> None:
        clock = FakeClock()
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000,
                global_budget_micros=1_000,
                window_seconds=60.0,
            ),
            clock=clock,
        )

        # Reserve full 1_000, settle at 250 -> 750 must be refunded.
        with shield.guard_call("tenant-a", 1_000) as settle:
            settle(250)

        # Reserve 750, settle at 0 -> all 750 refunded.
        with shield.guard_call("tenant-a", 750) as settle:
            settle(0)

        # Attempt to reserve 751 fails (250 already spent), while 750 succeeds.
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 751):
                pass

        with shield.guard_call("tenant-a", 750) as settle:
            settle(750)

        # Total settled spend is now exactly 1_000; 1 more micro-dollar fails.
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 1):
                pass

    def test_settle_rejects_negative_invalid_or_over_reservation_amounts(self) -> None:
        shield = WalletShield(ShieldConfig(tenant_budget_micros=1_000, global_budget_micros=1_000))

        with shield.guard_call("tenant-a", 300) as settle:
            with self.assertRaises(ValueError):
                settle(-1)
            with self.assertRaises(ValueError):
                settle(True)  # type: ignore[arg-type]
            settle(100)

        # Settling above pre-reserved max_cost_micros trips BudgetExceededError and
        # conservatively charges the full 300 reservation (since settled_cost remains None).
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 300) as settle:
                settle(301)

        # Spent so far: 100 + 300 = 400 -> 600 remains, 601 must fail.
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 601):
                pass
        with shield.guard_call("tenant-a", 600) as settle:
            settle(600)

    def test_unhandled_exception_without_settle_charges_full_reservation_conservatively(self) -> None:
        clock = FakeClock()
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000,
                global_budget_micros=1_200,
                max_in_flight_per_tenant=1,
            ),
            clock=clock,
        )

        class UpstreamTimeoutError(RuntimeError):
            pass

        with self.assertRaises(UpstreamTimeoutError):
            with shield.guard_call("tenant-a", 700):
                raise UpstreamTimeoutError("LLM upstream timed out mid-stream")

        # Full 700 micro-dollars must remain charged to BOTH tenant-a and global ledgers,
        # AND the single in-flight concurrency slot must have been released cleanly.
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 301):
                pass

        # Global ledger also lost 700 (only 500 of 1_200 left globally for tenant-b).
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-b", 501):
                pass

        # Tenant-a can still execute up to remaining 300 (proving in-flight slot recovered).
        # Also verify normal exit without calling settle() charges full 300 conservatively.
        with shield.guard_call("tenant-a", 300):
            pass

        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 1):
                pass

    def test_concurrent_toctou_swarm_cannot_exceed_tenant_or_global_budget_or_inflight_cap(self) -> None:
        clock = FakeClock()
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000,
                global_budget_micros=1_500,
                max_in_flight_per_tenant=4,
                max_requests_per_window=200,
            ),
            clock=clock,
        )

        num_threads = 24
        cost_per_call = 250
        start_barrier = threading.Barrier(num_threads)
        state_lock = threading.Lock()
        admitted_spend_by_tenant: dict[str, int] = {"tenant-a": 0, "tenant-b": 0}
        active_by_tenant: dict[str, int] = {"tenant-a": 0, "tenant-b": 0}
        peak_active_by_tenant: dict[str, int] = {"tenant-a": 0, "tenant-b": 0}
        unexpected_errors: list[BaseException] = []

        def worker(idx: int) -> None:
            tenant = "tenant-a" if idx % 2 == 0 else "tenant-b"
            start_barrier.wait()
            try:
                with shield.guard_call(tenant, cost_per_call) as settle:
                    with state_lock:
                        active_by_tenant[tenant] += 1
                        peak_active_by_tenant[tenant] = max(
                            peak_active_by_tenant[tenant], active_by_tenant[tenant]
                        )
                    try:
                        settle(cost_per_call)
                        with state_lock:
                            admitted_spend_by_tenant[tenant] += cost_per_call
                    finally:
                        with state_lock:
                            active_by_tenant[tenant] -= 1
            except (BudgetExceededError, RateLimitExceededError):
                pass
            except BaseException as exc:  # pragma: no cover - defensive capture
                with state_lock:
                    unexpected_errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)

        self.assertEqual(unexpected_errors, [])
        self.assertLessEqual(admitted_spend_by_tenant["tenant-a"], 1_000)
        self.assertLessEqual(admitted_spend_by_tenant["tenant-b"], 1_000)
        self.assertLessEqual(sum(admitted_spend_by_tenant.values()), 1_500)
        self.assertGreater(sum(admitted_spend_by_tenant.values()), 0)
        self.assertLessEqual(peak_active_by_tenant["tenant-a"], 4)
        self.assertLessEqual(peak_active_by_tenant["tenant-b"], 4)

    def test_in_flight_concurrency_and_request_rate_limits_enforced(self) -> None:
        clock = FakeClock()
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=10_000,
                global_budget_micros=10_000,
                max_in_flight_per_tenant=2,
                max_requests_per_window=3,
            ),
            clock=clock,
        )

        # Nested guard_calls simulate 2 concurrent in-flight reservations for tenant-a.
        with shield.guard_call("tenant-a", 10) as s1:
            with shield.guard_call("tenant-a", 10) as s2:
                # 3rd simultaneous in-flight call for tenant-a trips RateLimitExceededError,
                # while tenant-b remains unaffected.
                with self.assertRaises(RateLimitExceededError):
                    with shield.guard_call("tenant-a", 10):
                        pass
                with shield.guard_call("tenant-b", 10) as sb:
                    sb(10)
                s2(10)
            s1(10)

        # Tenant-a has executed 2 requests in this window; 3rd succeeds, 4th trips rate limit.
        with shield.guard_call("tenant-a", 10) as s3:
            s3(10)
        with self.assertRaises(RateLimitExceededError):
            with shield.guard_call("tenant-a", 10):
                pass


class TestRollingWindowEvictionInvariants(unittest.TestCase):
    """Invariant 2: Rolling window eviction restores quota accurately after window_seconds."""

    def test_rolling_window_evicts_tenant_and_global_spend_at_exact_boundary(self) -> None:
        clock = FakeClock(initial=1_000.0)
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000,
                global_budget_micros=1_200,
                window_seconds=60.0,
                max_requests_per_window=50,
            ),
            clock=clock,
        )

        # t=1000: tenant-a spends 600.
        with shield.guard_call("tenant-a", 600) as settle:
            settle(600)

        # t=1020: tenant-a spends 400 (saturating 1_000) and tenant-b spends 200 (saturating 1_200 global).
        clock.advance(20.0)
        with shield.guard_call("tenant-a", 400) as settle:
            settle(400)
        with shield.guard_call("tenant-b", 200) as settle:
            settle(200)

        # t=1059.999 (just before 60s window from t=1000): still saturated.
        clock.set(1_059.999)
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 1):
                pass
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-c", 1):
                pass

        # t=1060.0 (exact 60s elapsed since t=1000): 600 micro-dollars evicted, 400+200 still active.
        clock.set(1_060.0)
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-a", 601):
                pass
        with shield.guard_call("tenant-a", 600) as settle:
            settle(600)

        # t=1080.0 (60s elapsed since t=1020): the 400 (tenant-a) and 200 (tenant-b) charges evict.
        clock.set(1_080.0)
        with shield.guard_call("tenant-a", 400) as settle:
            settle(400)
        with shield.guard_call("tenant-b", 200) as settle:
            settle(200)

    def test_rolling_window_restores_request_rate_limit_quota(self) -> None:
        clock = FakeClock(initial=5_000.0)
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=100_000,
                global_budget_micros=100_000,
                window_seconds=30.0,
                max_requests_per_window=2,
            ),
            clock=clock,
        )

        # Request 1 at t=5000, Request 2 at t=5010.
        with shield.guard_call("tenant-a", 10) as settle:
            settle(10)
        clock.advance(10.0)
        with shield.guard_call("tenant-a", 10) as settle:
            settle(10)

        # Blocked at t=5029.999.
        clock.set(5_029.999)
        with self.assertRaises(RateLimitExceededError):
            with shield.guard_call("tenant-a", 10):
                pass

        # At t=5030.0, exactly 1 request slot (from t=5000) evicts; a 2nd new call still blocks.
        clock.set(5_030.0)
        with shield.guard_call("tenant-a", 10) as settle:
            settle(10)
        with self.assertRaises(RateLimitExceededError):
            with shield.guard_call("tenant-a", 10):
                pass

        # At t=5040.0, the t=5010 slot evicts as well.
        clock.set(5_040.0)
        with shield.guard_call("tenant-a", 10) as settle:
            settle(10)


class TestKillSwitchInvariants(unittest.TestCase):
    """Invariant 3: Per-tenant and global kill-switches deterministically block and recover."""

    def test_per_tenant_kill_switch_isolates_tenant_and_recovers_on_reset(self) -> None:
        shield = WalletShield(ShieldConfig(tenant_budget_micros=1_000, global_budget_micros=2_000))

        shield.trip_kill_switch("tenant-bad")

        with self.assertRaises(KillSwitchTrippedError):
            with shield.guard_call("tenant-bad", 10):
                self.fail("Killed tenant must not execute.")

        # Healthy tenant is completely unaffected.
        with shield.guard_call("tenant-good", 50) as settle:
            settle(50)

        # Resetting an unrelated tenant does not unblock tenant-bad.
        shield.reset_kill_switch("tenant-good")
        with self.assertRaises(KillSwitchTrippedError):
            with shield.guard_call("tenant-bad", 10):
                pass

        # Resetting tenant-bad restores service deterministically.
        shield.reset_kill_switch("tenant-bad")
        with shield.guard_call("tenant-bad", 50) as settle:
            settle(50)

    def test_global_kill_switch_blocks_all_tenants_and_preserves_tenant_kills_on_reset(self) -> None:
        shield = WalletShield(ShieldConfig(tenant_budget_micros=1_000, global_budget_micros=2_000))

        shield.trip_kill_switch("tenant-isolated")
        shield.trip_kill_switch(None)  # Global emergency stop

        for tid in ("tenant-a", "tenant-b", "tenant-isolated"):
            with self.assertRaises(KillSwitchTrippedError):
                with shield.guard_call(tid, 10):
                    pass

        # Resetting global kill-switch recovers healthy tenants, while keeping
        # individually isolated tenants blocked until explicitly reset.
        shield.reset_kill_switch(None)

        with shield.guard_call("tenant-a", 10) as settle:
            settle(10)
        with shield.guard_call("tenant-b", 10) as settle:
            settle(10)
        with self.assertRaises(KillSwitchTrippedError):
            with shield.guard_call("tenant-isolated", 10):
                pass

        shield.reset_kill_switch("tenant-isolated")
        with shield.guard_call("tenant-isolated", 10) as settle:
            settle(10)


class TestBoundedAgentLoopInvariants(unittest.TestCase):
    """Invariant 4: BoundedAgentLoop trips at max_steps + 1 and max_identical_actions + 1."""

    def test_invalid_bounds_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            BoundedAgentLoop(max_steps=0, max_identical_actions=2)
        with self.assertRaises(ValueError):
            BoundedAgentLoop(max_steps=-3, max_identical_actions=2)
        with self.assertRaises(ValueError):
            BoundedAgentLoop(max_steps=5, max_identical_actions=0)

    def test_trips_at_exact_max_steps_plus_one(self) -> None:
        max_steps = 6
        loop = BoundedAgentLoop(max_steps=max_steps, max_identical_actions=2)

        for expected_step in range(1, max_steps + 1):
            recorded = loop.record_step("search_tool", f'{{"page":{expected_step}}}')
            self.assertEqual(recorded, expected_step)

        # Step max_steps + 1 MUST trip RunawayLoopError (subclass of CircuitTrippedError).
        with self.assertRaises(RunawayLoopError) as ctx:
            loop.record_step("search_tool", '{"page":999}')
        self.assertIsInstance(ctx.exception, CircuitTrippedError)

    def test_trips_at_exact_max_identical_actions_plus_one(self) -> None:
        max_identical = 3
        loop = BoundedAgentLoop(max_steps=20, max_identical_actions=max_identical)

        for i in range(1, max_identical + 1):
            loop.record_step("query_db", '{"id":42}')
            # Interleave distinct actions to verify non-consecutive oscillations are also caught.
            loop.record_step("log_progress", f'{{"iter":{i}}}')

        # Distinct argument or distinct tool name with same argument is still allowed.
        loop.record_step("query_db", '{"id":43}')
        loop.record_step("other_tool", '{"id":42}')

        # The (max_identical + 1)-th identical invocation trips RunawayLoopError.
        with self.assertRaises(RunawayLoopError):
            loop.record_step("query_db", '{"id":42}')


class TestPolicyEngineInvariants(unittest.TestCase):
    """Invariant 5: PolicyEngine TTL cap, wildcard ban, tenant isolation, revocation, and expiry."""

    SIGNING_KEY = b"0123456789abcdef0123456789abcdef"  # 32 bytes

    def test_rejects_weak_or_non_bytes_signing_keys(self) -> None:
        with self.assertRaises(ValueError):
            PolicyEngine(b"short-key-under-32-bytes")
        with self.assertRaises(ValueError):
            PolicyEngine("0123456789abcdef0123456789abcdef")  # type: ignore[arg-type]

    def test_enforces_short_ttl_cap_and_required_mint_fields(self) -> None:
        clock = FakeClock(initial=2_000_000.0)
        engine = PolicyEngine(self.SIGNING_KEY, clock=clock)

        # Boundary checks around 1..MAX_TTL_SECONDS (900s).
        for invalid_ttl in (-10, 0, PolicyEngine.MAX_TTL_SECONDS + 1, 3_600):
            with self.assertRaises(ValueError):
                engine.mint_scoped_token(
                    subject="agent-1",
                    tenant_id="tenant-a",
                    scopes={"docs:read"},
                    ttl_seconds=invalid_ttl,
                    token_id="jti-invalid",
                )

        # Exact min (1s) and max (MAX_TTL_SECONDS = 900s) succeed.
        min_tok = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"docs:read"},
            ttl_seconds=1,
            token_id="jti-min",
        )
        max_tok = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes=frozenset({"docs:read", "docs:write"}),
            ttl_seconds=PolicyEngine.MAX_TTL_SECONDS,
            token_id="jti-max",
        )

        claims_min = engine.authorize(
            token=min_tok, expected_tenant_id="tenant-a", required_scope="docs:read"
        )
        claims_max = engine.authorize(
            token=max_tok, expected_tenant_id="tenant-a", required_scope="docs:write"
        )
        self.assertIsInstance(claims_min, CapabilityClaims)
        self.assertEqual(claims_max.expires_at, 2_000_000 + PolicyEngine.MAX_TTL_SECONDS)

        # Empty subject, tenant_id, or token_id rejected.
        for sub, tid, jti in (("", "t", "j"), ("s", "", "j"), ("s", "t", "")):
            with self.assertRaises(ValueError):
                engine.mint_scoped_token(
                    subject=sub,
                    tenant_id=tid,
                    scopes={"docs:read"},
                    ttl_seconds=60,
                    token_id=jti,
                )

    def test_forbids_wildcard_and_empty_scopes(self) -> None:
        engine = PolicyEngine(self.SIGNING_KEY, clock=FakeClock())

        forbidden_scope_sets: list[set[str]] = [
            set(),
            {""},
            {"*"},
            {"tools:*"},
            {"*:admin"},
            {"docs:read", " billing:* "},
            {"docs:read", ""},
        ]
        for bad_scopes in forbidden_scope_sets:
            with self.assertRaises(ValueError, msg=f"Expected rejection for scopes={bad_scopes!r}"):
                engine.mint_scoped_token(
                    subject="agent-1",
                    tenant_id="tenant-a",
                    scopes=bad_scopes,
                    ttl_seconds=60,
                    token_id="jti-wild",
                )

    def test_enforces_exact_tenant_isolation_and_least_privilege_scopes(self) -> None:
        clock = FakeClock(initial=2_000_000.0)
        engine = PolicyEngine(self.SIGNING_KEY, clock=clock)

        token = engine.mint_scoped_token(
            subject="worker-7",
            tenant_id="tenant-alpha",
            scopes={"orders:read"},
            ttl_seconds=120,
            token_id="jti-101",
        )

        claims = engine.authorize(
            token=token,
            expected_tenant_id="tenant-alpha",
            required_scope="orders:read",
        )
        self.assertEqual(claims.subject, "worker-7")
        self.assertEqual(claims.tenant_id, "tenant-alpha")
        self.assertEqual(claims.scopes, frozenset({"orders:read"}))
        self.assertEqual(claims.token_id, "jti-101")

        # Any tenant mismatch (cross-tenant, prefix/suffix, case variation) is denied.
        for wrong_tenant in ("tenant-beta", "tenant-alph", "tenant-alpha-2", "Tenant-Alpha"):
            with self.assertRaises(AuthorizationError):
                engine.authorize(
                    token=token,
                    expected_tenant_id=wrong_tenant,
                    required_scope="orders:read",
                )

        # Unminted scope is denied.
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=token,
                expected_tenant_id="tenant-alpha",
                required_scope="orders:delete",
            )

        # Missing required arguments are denied.
        with self.assertRaises(AuthorizationError):
            engine.authorize(token="", expected_tenant_id="tenant-alpha", required_scope="orders:read")
        with self.assertRaises(AuthorizationError):
            engine.authorize(token=token, expected_tenant_id="", required_scope="orders:read")
        with self.assertRaises(AuthorizationError):
            engine.authorize(token=token, expected_tenant_id="tenant-alpha", required_scope="")

    def test_revokes_jti_immediately_without_affecting_other_tokens(self) -> None:
        clock = FakeClock(initial=3_000_000.0)
        engine = PolicyEngine(self.SIGNING_KEY, clock=clock)

        tok_revoked = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"jobs:run"},
            ttl_seconds=300,
            token_id="jti-compromised",
        )
        tok_healthy = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"jobs:run"},
            ttl_seconds=300,
            token_id="jti-healthy",
        )

        # Authorize succeeds prior to revocation.
        engine.authorize(
            token=tok_revoked, expected_tenant_id="tenant-a", required_scope="jobs:run"
        )

        engine.revoke_token("jti-compromised")

        # Compromised JTI is rejected immediately at the very same clock timestamp.
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=tok_revoked, expected_tenant_id="tenant-a", required_scope="jobs:run"
            )

        # Healthy token for the same subject/tenant continues working.
        engine.authorize(
            token=tok_healthy, expected_tenant_id="tenant-a", required_scope="jobs:run"
        )

    def test_rejects_expired_and_future_dated_tokens(self) -> None:
        clock = FakeClock(initial=4_000_000.0)
        engine = PolicyEngine(self.SIGNING_KEY, clock=clock)

        token = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"metrics:read"},
            ttl_seconds=60,
            token_id="jti-time",
        )

        # Valid up to 4_000_059.999.
        clock.set(4_000_059.999)
        engine.authorize(token=token, expected_tenant_id="tenant-a", required_scope="metrics:read")

        # Fails at exact expiration (now == exp) and after expiration (now > exp).
        for expired_ts in (4_000_060.0, 4_000_500.0):
            clock.set(expired_ts)
            with self.assertRaises(AuthorizationError):
                engine.authorize(
                    token=token, expected_tenant_id="tenant-a", required_scope="metrics:read"
                )

        # Future-dated check: iat is 4_000_000. Up to 5s clock skew (now = 3_999_995.0) is accepted,
        # whereas > 5s in the future (now = 3_999_994.9) is rejected.
        clock.set(3_999_995.0)
        engine.authorize(token=token, expected_tenant_id="tenant-a", required_scope="metrics:read")

        clock.set(3_999_994.9)
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=token, expected_tenant_id="tenant-a", required_scope="metrics:read"
            )

    def test_rejects_tampered_signatures_malformed_envelopes_and_bad_claim_types(self) -> None:
        clock = FakeClock(initial=5_000_000.0)
        engine = PolicyEngine(self.SIGNING_KEY, clock=clock)
        other_engine = PolicyEngine(b"fedcba9876543210fedcba9876543210", clock=clock)

        token = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"data:read"},
            ttl_seconds=60,
            token_id="jti-tamper",
        )

        # Signed by a different key -> rejected.
        with self.assertRaises(AuthorizationError):
            other_engine.authorize(
                token=token, expected_tenant_id="tenant-a", required_scope="data:read"
            )

        # Tampered payload with original signature -> rejected.
        _, sig_part = token.split(".")
        forged_payload = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": "agent-1",
                    "tid": "tenant-b",
                    "scp": ["data:read"],
                    "iat": 5_000_000,
                    "exp": 5_000_060,
                    "jti": "jti-tamper",
                }
            ).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=f"{forged_payload}.{sig_part}",
                expected_tenant_id="tenant-b",
                required_scope="data:read",
            )

        # Malformed envelopes -> rejected.
        for malformed in ("no-dot-token", "a.b.c", "payload_only."):
            with self.assertRaises(AuthorizationError):
                engine.authorize(
                    token=malformed, expected_tenant_id="tenant-a", required_scope="data:read"
                )

        # Validly signed payload with invalid claim types (e.g. boolean exp) -> rejected.
        bad_claims_b64 = base64.urlsafe_b64encode(
            json.dumps(
                {
                    "sub": "agent-1",
                    "tid": "tenant-a",
                    "scp": ["data:read"],
                    "iat": 5_000_000,
                    "exp": True,
                    "jti": "jti-bool",
                }
            ).encode("utf-8")
        ).rstrip(b"=")
        bad_claims_sig = base64.urlsafe_b64encode(
            hmac.new(self.SIGNING_KEY, bad_claims_b64, hashlib.sha256).digest()
        ).rstrip(b"=")
        bad_type_token = f"{bad_claims_b64.decode('ascii')}.{bad_claims_sig.decode('ascii')}"
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=bad_type_token, expected_tenant_id="tenant-a", required_scope="data:read"
            )


class TestPolicyGateInvariants(unittest.TestCase):
    """Invariant 6: policy_gate.py passes on src/ and flags dangerous synthetic AST fixtures."""

    def test_policy_gate_passes_cleanly_on_repository_src(self) -> None:
        violations = policy_gate.scan_paths([SRC_DIR])
        self.assertEqual(violations, [])

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
            rc = policy_gate.main(["policy_gate.py", str(SRC_DIR)])
        self.assertEqual(rc, 0)
        self.assertIn("[PASS]", stdout_buf.getvalue())
        self.assertEqual(stderr_buf.getvalue(), "")

        # Also verify CLI execution as an external process (and scan tests/ itself).
        proc = subprocess.run(
            [sys.executable, str(POLICY_GATE_PATH), str(SRC_DIR), str(Path(__file__).resolve())],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_policy_gate_cli_usage_error_returns_exit_code_2(self) -> None:
        stderr_buf = io.StringIO()
        with patch("sys.stderr", stderr_buf):
            rc = policy_gate.main(["policy_gate.py"])
        self.assertEqual(rc, 2)
        self.assertIn("Usage:", stderr_buf.getvalue())

    def test_policy_gate_flags_all_banned_primitives_on_synthetic_ast_fixtures(self) -> None:
        synthetic_bad_code = "\n".join(
            [
                "import hashlib",
                "import os",
                "import pickle",
                "import random",
                "from random import randint",
                "import subprocess",
                "",
                "def unsafe_bundle(payload: bytes, cmd: str) -> None:",
                "    eval('1 + 1')",
                "    exec('x = 1')",
                "    compile('x = 1', '<str>', 'exec')",
                "    os.system(cmd)",
                "    os.popen(cmd)",
                "    hashlib.md5(payload)",
                "    hashlib.sha1(payload)",
                "    pickle.loads(payload)",
                "    subprocess.run(cmd, shell=True)",
                "",
            ]
        )

        synthetic_safe_code = "\n".join(
            [
                "import hashlib",
                "import secrets",
                "import subprocess",
                "",
                "def safe_bundle(payload: bytes) -> str:",
                "    token = secrets.token_hex(32)",
                "    subprocess.run(['echo', 'ok'], shell=False, check=True)",
                "    return hashlib.sha256(payload + token.encode('utf-8')).hexdigest()",
                "",
            ]
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            bad_file = tmp_path / "bad_fixture.py"
            safe_file = tmp_path / "safe_fixture.py"
            bad_file.write_text(synthetic_bad_code, encoding="utf-8")
            safe_file.write_text(synthetic_safe_code, encoding="utf-8")

            # Safe synthetic fixture passes with zero violations.
            self.assertEqual(policy_gate.scan_paths([safe_file]), [])

            # Bad synthetic fixture triggers every expected rule category with exact line tracking.
            violations = policy_gate.scan_paths([ tmp_path ])
            rules_found = [v.rule for v in violations]
            expected_rule_counts = {
                "NO_INSECURE_RANDOM": 2,
                "NO_DYNAMIC_EXEC": 3,
                "NO_SHELL_EXEC": 2,
                "NO_WEAK_CRYPTO": 2,
                "NO_UNSAFE_DESERIALIZE": 1,
                "NO_SHELL_TRUE": 1,
            }
            for rule, expected_count in expected_rule_counts.items():
                self.assertEqual(
                    rules_found.count(rule),
                    expected_count,
                    msg=f"Mismatch for rule {rule}: got {violations}",
                )
            self.assertTrue(all(v.path == bad_file for v in violations))

            # main() returns exit code 1 and logs [BLOCKED] diagnostics to stderr.
            stderr_buf = io.StringIO()
            with patch("sys.stderr", stderr_buf):
                rc = policy_gate.main(["policy_gate.py", str(tmp_path)])
            self.assertEqual(rc, 1)
            self.assertIn("[BLOCKED]", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
