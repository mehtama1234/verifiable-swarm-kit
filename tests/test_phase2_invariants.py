"""Phase 2 & Phase 3 Independent Formal Invariant Verification Suite.

Verifies formal invariants across:
1. `TamperEvidentAuditLog` (`src/telemetry/audit_chain.py`):
   - Genesis linkage (`"0" * 64`), monotonic sequence & timestamp clamping,
     canonical JSON serialization, length-prefixed framing against field-boundary
     collisions, and `verify_integrity` detection of payload mutation, sequence
     reorder/deletion, `prev_hash` splicing, key mismatch, and tail truncation
     (`expected_count` / `expected_head_hash`).
2. `CanaryTripwireRegistry` (`src/telemetry/audit_chain.py`):
   - Non-canary resources pass untouched; touching any registered canary
     atomically revokes `token_id` in `PolicyEngine`, trips `tenant_id`
     kill-switch in `WalletShield`, appends a cryptographically verifiable
     `CANARY_TRIPWIRE_TRIGGERED` audit record, and raises `CanaryTripwireError`.
3. `SelfHealingCoordinator` (`src/resilience/containment.py`):
   - Exact `CLOSED -> OPEN -> HALF_OPEN -> CLOSED` transitions across
     `failure_threshold`, `window_seconds`, `cooldown_seconds`, and
     `recovery_success_threshold`; single-flight `HALF_OPEN` concurrency gate;
     immediate re-open on `HALF_OPEN` probe failure; deterministic `fallback`
     execution when `OPEN` or on exception; `record_tenant_anomaly` isolating bad
     tenants in `WalletShield` while leaving healthy tenants unaffected; and
     `IncidentPacket` + `TamperEvidentAuditLog` emission.
4. `scripts/proof_bundle_gate.py`:
   - Accepts valid `PROOF_BUNDLE.json` backed by non-hollow AST test symbols
     across independent Verifier and Red-Team files, and blocks missing/placeholder
     fields, `> 60s` rollback plans, hollow `pass`/`...`/docstring-only tests,
     nonexistent/path-traversal test symbols, and collapsed single-file
     separation-of-powers violations.
"""

from __future__ import annotations

from dataclasses import replace
import io
import json
import math
from pathlib import Path
import threading
import unittest
from unittest.mock import patch
import tempfile

from scripts import proof_bundle_gate
from src.guards.wallet_shield import (
    KillSwitchTrippedError,
    ShieldConfig,
    WalletShield,
)
from src.resilience.containment import (
    ContainmentConfig,
    ContainmentOpenError,
    HealthState,
    SelfHealingCoordinator,
)
from src.security.policy import (
    AuthorizationError,
    PolicyEngine,
)
from src.telemetry.audit_chain import (
    AuditEntry,
    AuditTamperError,
    CanaryTripwireError,
    CanaryTripwireRegistry,
    GENESIS_PREV_HASH,
    TamperEvidentAuditLog,
)


class FakeClock:
    """Deterministic thread-safe fake clock for time-window and chain tests."""

    def __init__(self, initial: float = 1_700_000_000.0) -> None:
        self._now = float(initial)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> float:
        with self._lock:
            self._now += seconds
            return self._now

    def set(self, timestamp: float) -> None:
        with self._lock:
            self._now = float(timestamp)


AUDIT_KEY = b"a1b2c3d4e5f60718293a4b5c6d7e8f90"  # 32 bytes
POLICY_KEY = b"0123456789abcdef0123456789abcdef"  # 32 bytes


class TestTamperEvidentAuditLogInvariants(unittest.TestCase):
    """Formal invariants for TamperEvidentAuditLog."""

    def test_rejects_invalid_keys_inputs_details_and_clocks(self) -> None:
        with self.assertRaises(ValueError):
            TamperEvidentAuditLog(b"too-short-key")
        with self.assertRaises(ValueError):
            TamperEvidentAuditLog("a" * 32)  # type: ignore[arg-type]

        log = TamperEvidentAuditLog(AUDIT_KEY, clock=FakeClock(100.0))
        for tid, actor, action in (
            ("", "agent", "ACT"),
            ("tenant", "", "ACT"),
            ("tenant", "agent", ""),
            (None, "agent", "ACT"),  # type: ignore[list-item]
        ):
            with self.assertRaises(ValueError):
                log.append(tenant_id=tid, actor=actor, action=action)  # type: ignore[arg-type]

        # Non-mapping or NaN/Infinity details must fail closed.
        with self.assertRaises(TypeError):
            log.append(tenant_id="t1", actor="a1", action="EV", details=["bad"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            log.append(tenant_id="t1", actor="a1", action="EV", details={"score": math.nan})
        with self.assertRaises(ValueError):
            log.append(tenant_id="t1", actor="a1", action="EV", details={"score": math.inf})

        # Negative or non-finite clock timestamps are rejected.
        bad_neg_log = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: -1.0)
        with self.assertRaises(ValueError):
            bad_neg_log.append(tenant_id="t1", actor="a1", action="EV")

        bad_nan_log = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: math.nan)
        with self.assertRaises(ValueError):
            bad_nan_log.append(tenant_id="t1", actor="a1", action="EV")

    def test_genesis_linkage_monotonic_seq_timestamp_clamping_and_canonical_json(self) -> None:
        self.assertEqual(GENESIS_PREV_HASH, "0" * 64)
        clock = FakeClock(1_000.0)
        log = TamperEvidentAuditLog(AUDIT_KEY, clock=clock)

        # Empty log starts at genesis hash and verifies cleanly.
        self.assertEqual(log.head_hash(), GENESIS_PREV_HASH)
        self.assertEqual(log.snapshot(), ())
        self.assertTrue(log.verify_integrity(expected_count=0, expected_head_hash=GENESIS_PREV_HASH))

        # Entry 1 links to GENESIS_PREV_HASH and canonicalizes unsorted keys.
        e1 = log.append(
            tenant_id="tenant-a",
            actor="worker-1",
            action="TOOL_CALL",
            details={"z_key": [1, 2], "a_key": "ok"},
        )
        self.assertEqual(e1.seq, 1)
        self.assertEqual(e1.prev_hash, GENESIS_PREV_HASH)
        self.assertEqual(e1.timestamp_ms, 1_000_000)
        self.assertEqual(e1.details_json, '{"a_key":"ok","z_key":[1,2]}')
        self.assertEqual(log.head_hash(), e1.entry_hash)

        # Entry 2 with differently ordered equivalent dict produces identical details_json
        # and clamps backward clock drift to preserve monotonic timestamp continuity.
        clock.set(950.0)  # Backward wall-clock jump of 50s
        e2 = log.append(
            tenant_id="tenant-a",
            actor="worker-1",
            action="TOOL_CALL",
            details={"a_key": "ok", "z_key": [1, 2]},
        )
        self.assertEqual(e2.seq, 2)
        self.assertEqual(e2.prev_hash, e1.entry_hash)
        self.assertEqual(e2.timestamp_ms, e1.timestamp_ms)
        self.assertEqual(e2.details_json, e1.details_json)

        # Entry 3 with None details serializes to "{}" and advances timestamp normally.
        clock.set(1_005.25)
        e3 = log.append(tenant_id="tenant-b", actor="worker-2", action="DONE", details=None)
        self.assertEqual(e3.seq, 3)
        self.assertEqual(e3.prev_hash, e2.entry_hash)
        self.assertEqual(e3.timestamp_ms, 1_005_250)
        self.assertEqual(e3.details_json, "{}")

        self.assertTrue(
            log.verify_integrity(
                expected_count=3,
                expected_head_hash=e3.entry_hash,
            )
        )

    def test_length_prefixed_framing_prevents_field_boundary_collisions(self) -> None:
        clock1 = FakeClock(500.0)
        clock2 = FakeClock(500.0)
        log1 = TamperEvidentAuditLog(AUDIT_KEY, clock=clock1)
        log2 = TamperEvidentAuditLog(AUDIT_KEY, clock=clock2)

        e1 = log1.append(tenant_id="tenant|x", actor="actor", action="ACT")
        e2 = log2.append(tenant_id="tenant", actor="x|actor", action="ACT")
        self.assertNotEqual(e1.entry_hash, e2.entry_hash)

    def test_verify_integrity_detects_payload_mutation_reorder_deletion_splice_and_truncation(self) -> None:
        clock = FakeClock(2_000.0)
        log = TamperEvidentAuditLog(AUDIT_KEY, clock=clock)

        e1 = log.append(tenant_id="t1", actor="u1", action="STEP_1", details={"n": 1})
        clock.advance(1.0)
        e2 = log.append(tenant_id="t1", actor="u1", action="STEP_2", details={"n": 2})
        clock.advance(1.0)
        e3 = log.append(tenant_id="t1", actor="u1", action="STEP_3", details={"n": 3})

        chain = list(log.snapshot())
        anchor_count = len(chain)
        anchor_head = log.head_hash()

        # 1. Payload field mutations (details_json, actor, tenant_id, action, timestamp_ms, entry_hash)
        mutations: list[AuditEntry] = [
            replace(e2, details_json='{"n":999}'),
            replace(e2, actor="attacker"),
            replace(e2, tenant_id="t2"),
            replace(e2, action="FORGED"),
            replace(e2, timestamp_ms=e2.timestamp_ms + 1),
            replace(e2, entry_hash="f" * 64),
        ]
        for mutated_e2 in mutations:
            with self.assertRaises(AuditTamperError):
                log.verify_integrity([e1, mutated_e2, e3])

        # 2. Timestamp rollback before previous entry
        with self.assertRaises(AuditTamperError):
            log.verify_integrity([e1, replace(e2, timestamp_ms=e1.timestamp_ms - 1), e3])

        # 3. Sequence deletion (first or middle entry) and sequence reordering
        with self.assertRaises(AuditTamperError):
            log.verify_integrity([e2, e3])
        with self.assertRaises(AuditTamperError):
            log.verify_integrity([e1, e3])
        with self.assertRaises(AuditTamperError):
            log.verify_integrity([e1, e3, e2])

        # 4. prev_hash splice (e.g. re-numbering e3 to seq=2 or splicing prev_hash to e1)
        spliced = replace(e3, seq=2, prev_hash=e1.entry_hash)
        with self.assertRaises(AuditTamperError):
            log.verify_integrity([e1, spliced])
        with self.assertRaises(AuditTamperError):
            log.verify_integrity([replace(e1, prev_hash="1" * 64), e2, e3])

        # 5. Verification under a different integrity key fails
        wrong_key_log = TamperEvidentAuditLog(b"z" * 32, clock=clock)
        with self.assertRaises(AuditTamperError):
            wrong_key_log.verify_integrity(chain)

        # 6. Tail truncation: prefix [e1, e2] is internally self-consistent,
        #    but MUST be caught when anchored by expected_count or expected_head_hash!
        self.assertTrue(log.verify_integrity([e1, e2]))
        with self.assertRaises(AuditTamperError):
            log.verify_integrity([e1, e2], expected_count=anchor_count)
        with self.assertRaises(AuditTamperError):
            log.verify_integrity([e1, e2], expected_head_hash=anchor_head)

        # Invalid expected_count / expected_head_hash parameter types raise ValueError
        with self.assertRaises(ValueError):
            log.verify_integrity(expected_count=-1)
        with self.assertRaises(ValueError):
            log.verify_integrity(expected_count=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            log.verify_integrity(expected_head_hash=123)  # type: ignore[arg-type]


class TestCanaryTripwireRegistryInvariants(unittest.TestCase):
    """Formal invariants for CanaryTripwireRegistry."""

    def test_validation_and_non_canary_access_passes_untouched(self) -> None:
        with self.assertRaises(TypeError):
            CanaryTripwireRegistry(audit_log="not-a-log")  # type: ignore[arg-type]

        clock = FakeClock(3_000_000.0)
        audit = TamperEvidentAuditLog(AUDIT_KEY, clock=clock)
        shield = WalletShield(
            ShieldConfig(tenant_budget_micros=5_000, global_budget_micros=10_000),
            clock=clock,
        )
        policy = PolicyEngine(POLICY_KEY, clock=clock)
        registry = CanaryTripwireRegistry(
            audit_log=audit,
            wallet_shield=shield,
            policy_engine=policy,
        )

        with self.assertRaises(ValueError):
            registry.register_canary("", "decoy")
        with self.assertRaises(ValueError):
            registry.register_canary("canary://secret", "")
        with self.assertRaises(ValueError):
            registry.check_resource_access(
                resource_id="doc-1", tenant_id="tenant-a", actor="agent-1", token_id=""
            )

        registry.register_canary("s3://prod-honey/root-keys.pem", "Decoy Root Keys")

        token = policy.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"storage:read"},
            ttl_seconds=300,
            token_id="jti-benign",
        )

        # Accessing a normal resource leaves token, tenant wallet, and audit log untouched.
        registry.check_resource_access(
            resource_id="s3://prod-docs/public-readme.md",
            tenant_id="tenant-a",
            actor="agent-1",
            token_id="jti-benign",
        )

        self.assertEqual(len(audit.snapshot()), 0)
        claims = policy.authorize(
            token=token, expected_tenant_id="tenant-a", required_scope="storage:read"
        )
        self.assertEqual(claims.token_id, "jti-benign")
        with shield.guard_call("tenant-a", 100) as settle:
            settle(100)

    def test_canary_touch_atomically_revokes_token_isolates_tenant_audits_and_raises(self) -> None:
        clock = FakeClock(3_500_000.0)
        audit = TamperEvidentAuditLog(AUDIT_KEY, clock=clock)
        shield = WalletShield(
            ShieldConfig(tenant_budget_micros=5_000, global_budget_micros=10_000),
            clock=clock,
        )
        policy = PolicyEngine(POLICY_KEY, clock=clock)
        registry = CanaryTripwireRegistry(
            audit_log=audit,
            wallet_shield=shield,
            policy_engine=policy,
        )
        registry.register_canary("secret://canary/aws-master-creds", "AWS Honey-Credential")

        attacker_token = policy.mint_scoped_token(
            subject="compromised-agent",
            tenant_id="tenant-intruder",
            scopes={"secrets:read"},
            ttl_seconds=300,
            token_id="jti-attacker-1",
        )
        bystander_token = policy.mint_scoped_token(
            subject="healthy-agent",
            tenant_id="tenant-healthy",
            scopes={"secrets:read"},
            ttl_seconds=300,
            token_id="jti-healthy-1",
        )

        # Touching the canary MUST raise CanaryTripwireError.
        with self.assertRaises(CanaryTripwireError):
            registry.check_resource_access(
                resource_id="secret://canary/aws-master-creds",
                tenant_id="tenant-intruder",
                actor="compromised-agent",
                token_id="jti-attacker-1",
            )

        # 1. Attacker's token_id (jti) is immediately revoked in PolicyEngine.
        with self.assertRaises(AuthorizationError):
            policy.authorize(
                token=attacker_token,
                expected_tenant_id="tenant-intruder",
                required_scope="secrets:read",
            )

        # 2. Attacker's tenant_id is isolated in WalletShield via emergency kill-switch.
        with self.assertRaises(KillSwitchTrippedError):
            with shield.guard_call("tenant-intruder", 10):
                pass

        # 3. Bystander tenant & bystander token remain completely unaffected.
        policy.authorize(
            token=bystander_token,
            expected_tenant_id="tenant-healthy",
            required_scope="secrets:read",
        )
        with shield.guard_call("tenant-healthy", 50) as settle:
            settle(50)

        # 4. High-severity CANARY_TRIPWIRE_TRIGGERED record is appended & cryptographically valid.
        entries = audit.snapshot()
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry.tenant_id, "tenant-intruder")
        self.assertEqual(entry.actor, "compromised-agent")
        self.assertEqual(entry.action, "CANARY_TRIPWIRE_TRIGGERED")
        parsed_details = json.loads(entry.details_json)
        self.assertEqual(
            parsed_details,
            {
                "canary_id": "secret://canary/aws-master-creds",
                "canary_label": "AWS Honey-Credential",
                "revoked_token_id": "jti-attacker-1",
                "tenant_isolated": True,
            },
        )
        self.assertTrue(audit.verify_integrity(expected_count=1, expected_head_hash=entry.entry_hash))


class TestSelfHealingCoordinatorInvariants(unittest.TestCase):
    """Formal invariants for SelfHealingCoordinator."""

    def test_config_and_callable_validation(self) -> None:
        bad_configs = [
            ContainmentConfig(component_name=""),
            ContainmentConfig(component_name="llm", failure_threshold=0),
            ContainmentConfig(component_name="llm", failure_threshold=True),  # type: ignore[arg-type]
            ContainmentConfig(component_name="llm", window_seconds=0),
            ContainmentConfig(component_name="llm", cooldown_seconds=-5.0),
            ContainmentConfig(component_name="llm", cooldown_seconds=math.inf),
            ContainmentConfig(component_name="llm", recovery_success_threshold=0),
            ContainmentConfig(component_name="llm", tenant_anomaly_threshold=0),
            ContainmentConfig(component_name="llm", max_incident_history=0),
        ]
        for cfg in bad_configs:
            with self.assertRaises(ValueError):
                SelfHealingCoordinator(cfg)

        valid_cfg = ContainmentConfig(component_name="llm-gateway")
        with self.assertRaises(TypeError):
            SelfHealingCoordinator(valid_cfg, audit_log="bad")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            SelfHealingCoordinator(valid_cfg, wallet_shield="bad")  # type: ignore[arg-type]

        coord = SelfHealingCoordinator(valid_cfg)
        with self.assertRaises(TypeError):
            coord.execute("not-callable")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            coord.execute(lambda: "ok", fallback="not-callable")  # type: ignore[arg-type]

    def test_closed_open_half_open_closed_transitions_and_probe_reopen(self) -> None:
        clock = FakeClock(10_000.0)
        audit = TamperEvidentAuditLog(AUDIT_KEY, clock=clock)
        coord = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="tool-router",
                failure_threshold=3,
                window_seconds=60.0,
                cooldown_seconds=30.0,
                recovery_success_threshold=2,
            ),
            audit_log=audit,
            clock=clock,
        )

        def fail_op() -> str:
            raise RuntimeError("upstream 503")

        # 2 failures at t=10000 and t=10010 (< failure_threshold=3) keep state CLOSED.
        with self.assertRaises(RuntimeError):
            coord.execute(fail_op)
        clock.advance(10.0)
        with self.assertRaises(RuntimeError):
            coord.execute(fail_op)
        self.assertEqual(coord.state, HealthState.CLOSED)

        # Advance to t=10060.0 -> first failure (t=10000) evicts from 60s window!
        # Only 1 failure (t=10010) remains active, so one more failure becomes count=2 (still CLOSED).
        clock.set(10_060.0)
        with self.assertRaises(RuntimeError):
            coord.execute(fail_op)
        self.assertEqual(coord.state, HealthState.CLOSED)

        # Next failure at t=10065.0 reaches 3 failures in window -> trips CLOSED -> OPEN!
        clock.set(10_065.0)
        with self.assertRaises(RuntimeError):
            coord.execute(fail_op)
        self.assertEqual(coord.state, HealthState.OPEN)

        # While OPEN (before t=10065 + 30 = 10095):
        # - No fallback raises ContainmentOpenError without invoking operation.
        # - Provided fallback deterministically runs without invoking operation.
        clock.set(10_094.999)
        op_called = False

        def unexpected_op() -> str:
            nonlocal op_called
            op_called = True
            return "live"

        with self.assertRaises(ContainmentOpenError):
            coord.execute(unexpected_op)
        self.assertEqual(
            coord.execute(unexpected_op, fallback=lambda: "degraded-cache"),
            "degraded-cache",
        )
        self.assertFalse(op_called)

        # At exact cooldown boundary t=10095.0, state transitions OPEN -> HALF_OPEN.
        clock.set(10_095.0)
        self.assertEqual(coord.state, HealthState.HALF_OPEN)

        # First probe succeeds (1 of 2 required recovery_success_threshold) -> remains HALF_OPEN.
        self.assertEqual(coord.execute(lambda: "probe-1-ok"), "probe-1-ok")
        self.assertEqual(coord.state, HealthState.HALF_OPEN)

        # Second probe FAILS in HALF_OPEN -> immediately re-opens for another full 30s cooldown
        # and resets recovery success count back to 0!
        clock.set(10_096.0)
        self.assertEqual(
            coord.execute(fail_op, fallback=lambda: "fallback-on-probe-fail"),
            "fallback-on-probe-fail",
        )
        self.assertEqual(coord.state, HealthState.OPEN)

        # Still OPEN at t=10125.999 (30s cooldown from 10096.0 not yet elapsed).
        clock.set(10_125.999)
        self.assertEqual(coord.state, HealthState.OPEN)

        # At t=10126.0, promotes to HALF_OPEN again; now requires a full 2 consecutive probe successes.
        clock.set(10_126.0)
        self.assertEqual(coord.state, HealthState.HALF_OPEN)
        self.assertEqual(coord.execute(lambda: "probe-a-ok"), "probe-a-ok")
        self.assertEqual(coord.state, HealthState.HALF_OPEN)
        self.assertEqual(coord.execute(lambda: "probe-b-ok"), "probe-b-ok")
        self.assertEqual(coord.state, HealthState.CLOSED)

        # Verify IncidentPackets and tamper-evident audit trail across the full healing cycle.
        incidents = coord.incidents()
        self.assertEqual(len(incidents), 2)
        self.assertEqual(incidents[0].previous_state, HealthState.CLOSED)
        self.assertEqual(incidents[0].new_state, HealthState.OPEN)
        self.assertEqual(incidents[0].failure_count_in_window, 3)
        self.assertEqual(incidents[1].previous_state, HealthState.HALF_OPEN)
        self.assertEqual(incidents[1].new_state, HealthState.OPEN)

        actions = [e.action for e in audit.snapshot()]
        self.assertEqual(
            actions,
            [
                "CONTAINMENT_TRIPPED_OPEN",
                "CONTAINMENT_REOPENED",
                "CONTAINMENT_SELF_HEALED_CLOSED",
            ],
        )
        self.assertTrue(audit.verify_integrity(expected_count=3))

    def test_single_flight_half_open_gate_sheds_concurrent_callers(self) -> None:
        clock = FakeClock(20_000.0)
        coord = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="vector-store",
                failure_threshold=1,
                cooldown_seconds=10.0,
                recovery_success_threshold=1,
            ),
            clock=clock,
        )

        # Trip to OPEN via fallback-handled exception, then advance past cooldown to HALF_OPEN.
        res = coord.execute(
            lambda: (_ for _ in ()).throw(ValueError("boom")),
            fallback=lambda: "trip-fallback",
        )
        self.assertEqual(res, "trip-fallback")
        self.assertEqual(coord.state, HealthState.OPEN)
        clock.advance(10.0)

        probe_entered = threading.Event()
        release_probe = threading.Event()

        def blocking_probe() -> str:
            probe_entered.set()
            release_probe.wait(timeout=5.0)
            return "recovered"

        probe_result: list[str] = []
        t = threading.Thread(target=lambda: probe_result.append(coord.execute(blocking_probe)))
        t.start()
        self.assertTrue(probe_entered.wait(timeout=5.0))

        # While the single HALF_OPEN probe is in flight:
        # - Call without fallback raises ContainmentOpenError.
        # - Call with fallback immediately sheds to fallback without running operation.
        concurrent_op_ran = False

        def concurrent_op() -> str:
            nonlocal concurrent_op_ran
            concurrent_op_ran = True
            return "should-not-run"

        with self.assertRaises(ContainmentOpenError):
            coord.execute(concurrent_op)
        self.assertEqual(
            coord.execute(concurrent_op, fallback=lambda: "busy-fallback"),
            "busy-fallback",
        )
        self.assertFalse(concurrent_op_ran)

        release_probe.set()
        t.join(timeout=5.0)
        self.assertEqual(probe_result, ["recovered"])
        self.assertEqual(coord.state, HealthState.CLOSED)

    def test_record_tenant_anomaly_quarantines_bad_tenant_while_preserving_healthy_tenants(self) -> None:
        clock = FakeClock(30_000.0)
        audit = TamperEvidentAuditLog(AUDIT_KEY, clock=clock)
        shield = WalletShield(
            ShieldConfig(tenant_budget_micros=5_000, global_budget_micros=10_000),
            clock=clock,
        )
        coord = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="agent-dispatcher",
                window_seconds=60.0,
                tenant_anomaly_threshold=3,
                max_incident_history=2,
            ),
            audit_log=audit,
            wallet_shield=shield,
            clock=clock,
        )

        with self.assertRaises(ValueError):
            coord.record_tenant_anomaly("", "bad")
        with self.assertRaises(ValueError):
            coord.record_tenant_anomaly("tenant-x", "")

        # 2 anomalies for tenant-rogue (< threshold 3) do not quarantine.
        self.assertFalse(coord.record_tenant_anomaly("tenant-rogue", "prompt-injection-1"))
        clock.advance(10.0)
        self.assertFalse(coord.record_tenant_anomaly("tenant-rogue", "prompt-injection-2"))

        with shield.guard_call("tenant-rogue", 50) as settle:
            settle(50)

        # If first anomaly expires at t=30060.0, count is 2 again (still below threshold 3).
        clock.set(30_060.0)
        self.assertFalse(coord.record_tenant_anomaly("tenant-rogue", "prompt-injection-3"))

        # Next anomaly within window hits 3 -> quarantines tenant-rogue!
        clock.set(30_065.0)
        long_reason = "X" * 400
        self.assertTrue(coord.record_tenant_anomaly("tenant-rogue", long_reason))

        # Rogue tenant is blocked in WalletShield, while healthy tenant works normally.
        with self.assertRaises(KillSwitchTrippedError):
            with shield.guard_call("tenant-rogue", 10):
                pass
        with shield.guard_call("tenant-healthy", 100) as settle:
            settle(100)

        incidents = coord.incidents()
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].quarantined_tenant_id, "tenant-rogue")
        self.assertEqual(incidents[0].last_error_type, "TenantAnomalyThresholdExceeded")
        self.assertEqual(len(incidents[0].last_error_message), 256)

        entries = audit.snapshot()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].action, "TENANT_QUARANTINED")
        self.assertEqual(entries[0].tenant_id, "tenant-rogue")
        self.assertTrue(audit.verify_integrity(expected_count=1))


class TestProofBundleGateInvariants(unittest.TestCase):
    """Formal invariants for scripts/proof_bundle_gate.py."""

    def _create_synthetic_repo(self, root: Path) -> Path:
        """Populate a temporary repository layout with real AST-verifiable tests."""
        (root / "src").mkdir(parents=True, exist_ok=True)
        (root / "tests").mkdir(parents=True, exist_ok=True)
        (root / "src" / "service.py").write_text(
            "def add(a: int, b: int) -> int:\n    return a + b\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_verifier.py").write_text(
            "\n".join(
                [
                    "import unittest",
                    "",
                    "class TestVerifierSuite(unittest.TestCase):",
                    "    def test_addition_invariant(self) -> None:",
                    '        """Non-hollow invariant test."""',
                    "        self.assertEqual(1 + 1, 2)",
                    "",
                    "    def test_hollow_pass(self) -> None:",
                    '        """Docstring plus pass only."""',
                    "        pass",
                    "",
                    "    def test_hollow_ellipsis(self) -> None:",
                    "        ...",
                    "",
                    "def test_top_level_non_hollow() -> None:",
                    "    assert 2 * 2 == 4",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (root / "tests" / "test_redteam.py").write_text(
            "\n".join(
                [
                    "import unittest",
                    "",
                    "class TestRedTeamSuite(unittest.TestCase):",
                    "    def test_overflow_attack_blocked(self) -> None:",
                    "        self.assertTrue(True)",
                    "",
                ]
            ),
            encoding="utf-8",
        )

        valid_bundle = {
            "schema_version": "1.0",
            "blast_radius": {
                "summary": "Core metered arithmetic service guarded by fail-closed invariants.",
                "fail_mode": "FAIL_CLOSED",
                "protected_modules": ["src/service.py"],
            },
            "invariants": [
                {
                    "id": "INV-001",
                    "statement": "Addition preserves exact integer commutativity and bounds.",
                    "verified_by_tests": [
                        "tests/test_verifier.py::TestVerifierSuite.test_addition_invariant",
                        "tests/test_verifier.py::test_top_level_non_hollow",
                    ],
                }
            ],
            "adversarial_findings": [
                {
                    "attack_vector": "Concurrent integer overflow burst attack",
                    "mitigation": "Strict integer type enforcement and pre-execution range gate.",
                    "verified_by_tests": [
                        "tests/test_redteam.py::TestRedTeamSuite.test_overflow_attack_blocked"
                    ],
                }
            ],
            "rollback_plan": {
                "max_recovery_seconds": 60,
                "commands": ["git revert --no-edit HEAD"],
            },
        }
        bundle_path = root / "PROOF_BUNDLE.json"
        bundle_path.write_text(json.dumps(valid_bundle, indent=2), encoding="utf-8")
        return bundle_path

    def test_passes_valid_proof_bundle_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_path = self._create_synthetic_repo(root)

            self.assertEqual(proof_bundle_gate.validate_proof_bundle(bundle_path, root), [])

            stdout_buf = io.StringIO()
            with patch("sys.stdout", stdout_buf):
                rc = proof_bundle_gate.main(["proof_bundle_gate.py", str(bundle_path), str(root)])
            self.assertEqual(rc, 0)
            self.assertIn("[PASS]", stdout_buf.getvalue())

            # Usage error returns exit code 2.
            stderr_buf = io.StringIO()
            with patch("sys.stderr", stderr_buf):
                self.assertEqual(proof_bundle_gate.main(["proof_bundle_gate.py"]), 2)

    def test_blocks_missing_fields_placeholders_and_over_60s_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_path = self._create_synthetic_repo(root)
            base = json.loads(bundle_path.read_text(encoding="utf-8"))

            # Missing file & invalid JSON
            missing_v = proof_bundle_gate.validate_proof_bundle(root / "MISSING.json", root)
            self.assertEqual([v.field for v in missing_v], ["bundle_path"])

            bad_json = root / "BAD.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            self.assertEqual(
                [v.field for v in proof_bundle_gate.validate_proof_bundle(bad_json, root)],
                ["json"],
            )

            # Schema version, short/placeholder summary, bad fail_mode, missing module, >60s rollback
            broken = json.loads(json.dumps(base))
            broken["schema_version"] = "2.0"
            broken["blast_radius"]["summary"] = "TODO"
            broken["blast_radius"]["fail_mode"] = "FAIL_OPEN"
            broken["blast_radius"]["protected_modules"] = ["src/does_not_exist.py", "../outside.py"]
            broken["rollback_plan"]["max_recovery_seconds"] = 61
            broken["rollback_plan"]["commands"] = []
            bundle_path.write_text(json.dumps(broken), encoding="utf-8")

            violations = proof_bundle_gate.validate_proof_bundle(bundle_path, root)
            fields = {v.field for v in violations}
            self.assertIn("schema_version", fields)
            self.assertIn("blast_radius.summary", fields)
            self.assertIn("blast_radius.fail_mode", fields)
            self.assertIn("blast_radius.protected_modules", fields)
            self.assertIn("rollback_plan.max_recovery_seconds", fields)
            self.assertIn("rollback_plan.commands", fields)

            # Boolean max_recovery_seconds (True == 1) and 0s must also be rejected.
            for bad_sec in (0, -5, True):
                b2 = json.loads(json.dumps(base))
                b2["rollback_plan"]["max_recovery_seconds"] = bad_sec
                bundle_path.write_text(json.dumps(b2), encoding="utf-8")
                v2 = proof_bundle_gate.validate_proof_bundle(bundle_path, root)
                self.assertIn("rollback_plan.max_recovery_seconds", {v.field for v in v2})

            stderr_buf = io.StringIO()
            with patch("sys.stderr", stderr_buf):
                self.assertEqual(
                    proof_bundle_gate.main(["proof_bundle_gate.py", str(bundle_path), str(root)]),
                    1,
                )
            self.assertIn("[BLOCKED]", stderr_buf.getvalue())

    def test_blocks_hollow_tests_nonexistent_symbols_and_path_traversal_refs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_path = self._create_synthetic_repo(root)
            base = json.loads(bundle_path.read_text(encoding="utf-8"))

            bad_refs = [
                "tests/test_verifier.py::TestVerifierSuite.test_hollow_pass",
                "tests/test_verifier.py::TestVerifierSuite.test_hollow_ellipsis",
                "tests/test_verifier.py::TestVerifierSuite.test_hallucinated_symbol",
                "src/service.py::add",
                "../outside.py::test_escape",
                "malformed_without_separator",
            ]
            for ref in bad_refs:
                mutated = json.loads(json.dumps(base))
                mutated["invariants"][0]["verified_by_tests"] = [ref]
                bundle_path.write_text(json.dumps(mutated), encoding="utf-8")
                violations = proof_bundle_gate.validate_proof_bundle(bundle_path, root)
                self.assertTrue(
                    any(v.field == "invariants[0].verified_by_tests[0]" for v in violations),
                    msg=f"Expected rejection for bad test reference {ref!r}, got {violations}",
                )

    def test_blocks_collapsed_single_file_separation_of_powers_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_path = self._create_synthetic_repo(root)
            collapsed = json.loads(bundle_path.read_text(encoding="utf-8"))

            # Point adversarial_findings at the exact same file used by invariants.
            collapsed["adversarial_findings"][0]["verified_by_tests"] = [
                "tests/test_verifier.py::TestVerifierSuite.test_addition_invariant"
            ]
            bundle_path.write_text(json.dumps(collapsed), encoding="utf-8")

            violations = proof_bundle_gate.validate_proof_bundle(bundle_path, root)
            self.assertIn("separation_of_powers", {v.field for v in violations})


if __name__ == "__main__":
    unittest.main()
