"""Phase 2/3 Adversarial Red-Team Suite for verifiable-swarm-kit.

Attacks:
1. `TamperEvidentAuditLog` & `CanaryTripwireRegistry` (`src/telemetry/audit_chain.py`)
2. `SelfHealingCoordinator` (`src/resilience/containment.py`)
3. `validate_proof_bundle` (`scripts/proof_bundle_gate.py`)
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest

from scripts.proof_bundle_gate import validate_proof_bundle
from src.guards.wallet_shield import KillSwitchTrippedError, ShieldConfig, WalletShield
from src.resilience.containment import (
    ContainmentConfig,
    ContainmentOpenError,
    HealthState,
    SelfHealingCoordinator,
)
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import (
    AuditEntry,
    AuditTamperError,
    CanaryTripwireError,
    CanaryTripwireRegistry,
    TamperEvidentAuditLog,
    _compute_entry_hash,
)


AUDIT_KEY = b"A" * 32
POLICY_KEY = b"P" * 32


class SimulatedInterrupt(BaseException):
    """Non-Exception BaseException (analogous to KeyboardInterrupt / cancellation)."""


class RedTeamAuditAndCanaryTests(unittest.TestCase):
    """Adversarial attacks against TamperEvidentAuditLog and CanaryTripwireRegistry."""

    def test_multibyte_unicode_and_delimiter_collision_resistance(self) -> None:
        """Multi-byte UTF-8 code points (4-byte emoji vs 1 code point) + '|' / ':' must never collide."""
        # '🚀' is 1 code point (len == 1) but 4 UTF-8 bytes; verify framing cannot desync boundaries.
        pairs = [
            (
                ("tenant|3:abc", "actor", "ACT", '{"k":"v"}'),
                ("tenant", "abc|5:actor", "ACT", '{"k":"v"}'),
            ),
            (
                ("🚀:1|x", "y", "ACT", "{}"),
                ("🚀", "1|x|1:y", "ACT", "{}"),
            ),
            (
                ("αβγ\x00δε", "actor:1|z", "READ|WRITE", '{"a":"1|2:b"}'),
                ("αβγ", "\x00δε|9:actor:1|z", "READ|WRITE", '{"a":"1|2:b"}'),
            ),
        ]
        for idx, (left, right) in enumerate(pairs):
            with self.subTest(pair=idx):
                h_left = _compute_entry_hash(
                    hmac_key=AUDIT_KEY,
                    seq=1,
                    timestamp_ms=1_700_000_000_000,
                    tenant_id=left[0],
                    actor=left[1],
                    action=left[2],
                    details_json=left[3],
                    prev_hash="0" * 64,
                )
                h_right = _compute_entry_hash(
                    hmac_key=AUDIT_KEY,
                    seq=1,
                    timestamp_ms=1_700_000_000_000,
                    tenant_id=right[0],
                    actor=right[1],
                    action=right[2],
                    details_json=right[3],
                    prev_hash="0" * 64,
                )
                self.assertNotEqual(h_left, h_right)

    def test_post_append_caller_mutation_nan_injection_and_key_mutation(self) -> None:
        log = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: 100.0)
        caller_details: dict[str, object] = {"items": [1, 2], "nested": {"ok": True}}
        entry = log.append(
            tenant_id="tenant-1",
            actor="agent-1",
            action="TOOL_CALL",
            details=caller_details,
        )
        # Mutate caller dict & nested list in-place after append()
        caller_details["items"].append(999)  # type: ignore[union-attr]
        caller_details["nested"]["ok"] = False  # type: ignore[index]
        caller_details["injected"] = "evil"

        self.assertEqual(entry.details_json, '{"items":[1,2],"nested":{"ok":true}}')
        self.assertTrue(log.verify_integrity(expected_count=1, expected_head_hash=entry.entry_hash))

        # NaN / Infinity / -Infinity nested inside details must be rejected
        for bad_float in [float("nan"), float("inf"), float("-inf")]:
            with self.subTest(bad_float=repr(bad_float)):
                with self.assertRaises((ValueError, TypeError)):
                    log.append(
                        tenant_id="tenant-1",
                        actor="agent-1",
                        action="METRIC",
                        details={"nested": [bad_float]},
                    )

        # Mutable bytearray passed as integrity_key must either be rejected or defensively copied
        raw_ba = bytearray(b"B" * 32)
        try:
            ba_log = TamperEvidentAuditLog(raw_ba)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            pass
        else:
            ba_log.append(tenant_id="t1", actor="a1", action="INIT")
            raw_ba[:] = b"\x00" * 32
            self.assertTrue(ba_log.verify_integrity(expected_count=1))

    def test_lone_surrogate_rejects_cleanly_without_corrupting_monotonic_clock(self) -> None:
        """Lone UTF-16 surrogates in fields must raise ValueError without advancing _last_ts_ms on failed append."""
        now_box = [100.0]
        log = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: now_box[0])
        e1 = log.append(tenant_id="t1", actor="agent", action="STEP_1")
        self.assertEqual(e1.timestamp_ms, 100_000)

        # Failed append at a transiently higher clock reading must raise ValueError (not UnicodeEncodeError)
        # and must NOT poison _last_ts_ms before the entry is actually committed.
        now_box[0] = 500.0
        with self.assertRaises(ValueError):
            log.append(tenant_id="t1", actor="surrogate-\ud800", action="STEP_BAD")

        now_box[0] = 101.0
        e2 = log.append(tenant_id="t1", actor="agent", action="STEP_2")
        self.assertEqual(e2.seq, 2)
        self.assertEqual(e2.timestamp_ms, 101_000)
        self.assertTrue(log.verify_integrity(expected_count=2))

    def test_forged_audit_entries_bool_int_negative_ts_and_non_ascii_digests(self) -> None:
        """verify_integrity must raise AuditTamperError on bool/negative fields, non-ASCII, or lone surrogates."""
        log = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: 10.0)
        valid = log.append(tenant_id="t1", actor="a1", action="OK", details={"k": 1})

        forged_cases: dict[str, list[AuditEntry]] = {
            "seq_is_bool_true": [
                AuditEntry(
                    seq=True,  # type: ignore[arg-type]
                    timestamp_ms=valid.timestamp_ms,
                    tenant_id=valid.tenant_id,
                    actor=valid.actor,
                    action=valid.action,
                    details_json=valid.details_json,
                    prev_hash=valid.prev_hash,
                    entry_hash=valid.entry_hash,
                )
            ],
            "timestamp_is_bool": [
                AuditEntry(
                    seq=1,
                    timestamp_ms=True,  # type: ignore[arg-type]
                    tenant_id=valid.tenant_id,
                    actor=valid.actor,
                    action=valid.action,
                    details_json=valid.details_json,
                    prev_hash=valid.prev_hash,
                    entry_hash=valid.entry_hash,
                )
            ],
            "negative_timestamp": [
                AuditEntry(
                    seq=1,
                    timestamp_ms=-1,
                    tenant_id=valid.tenant_id,
                    actor=valid.actor,
                    action=valid.action,
                    details_json=valid.details_json,
                    prev_hash=valid.prev_hash,
                    entry_hash=valid.entry_hash,
                )
            ],
            "uppercase_hex_hash": [
                AuditEntry(
                    seq=1,
                    timestamp_ms=valid.timestamp_ms,
                    tenant_id=valid.tenant_id,
                    actor=valid.actor,
                    action=valid.action,
                    details_json=valid.details_json,
                    prev_hash=valid.prev_hash,
                    entry_hash=valid.entry_hash.upper(),
                )
            ],
            "non_ascii_entry_hash": [
                AuditEntry(
                    seq=1,
                    timestamp_ms=valid.timestamp_ms,
                    tenant_id=valid.tenant_id,
                    actor=valid.actor,
                    action=valid.action,
                    details_json=valid.details_json,
                    prev_hash=valid.prev_hash,
                    entry_hash="é" * 64,
                )
            ],
            "surrogate_entry_hash": [
                AuditEntry(
                    seq=1,
                    timestamp_ms=valid.timestamp_ms,
                    tenant_id=valid.tenant_id,
                    actor=valid.actor,
                    action=valid.action,
                    details_json=valid.details_json,
                    prev_hash=valid.prev_hash,
                    entry_hash="\ud800" * 64,
                )
            ],
        }
        for label, chain in forged_cases.items():
            with self.subTest(case=label):
                with self.assertRaises(AuditTamperError):
                    log.verify_integrity(chain)

        with self.subTest(case="surrogate_expected_head_hash"):
            with self.assertRaises(AuditTamperError):
                log.verify_integrity(expected_head_hash="\ud800" * 64)

    def test_40_thread_concurrent_append_chain_integrity(self) -> None:
        log = TamperEvidentAuditLog(AUDIT_KEY)
        barrier = threading.Barrier(40)
        errors: list[BaseException] = []
        lock = threading.Lock()

        def worker(tid: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                for step in range(5):
                    log.append(
                        tenant_id=f"tenant-{tid % 4}",
                        actor=f"worker-{tid}",
                        action="SWARM_EVENT",
                        details={"step": step, "worker": tid},
                    )
            except BaseException as exc:  # pragma: no cover
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(errors, [])
        snap = log.snapshot()
        self.assertEqual(len(snap), 200)
        self.assertEqual([e.seq for e in snap], list(range(1, 201)))
        self.assertTrue(log.verify_integrity(expected_count=200, expected_head_hash=log.head_hash()))

    def test_canary_registry_validates_dependencies_and_survives_partial_failures(self) -> None:
        """Canary tripwire must validate constructor deps, survive partial hook failures, and not falsify audit fields."""
        log = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: 100.0)

        with self.subTest(case="reject_invalid_shield_or_policy_types"):
            with self.assertRaises(TypeError):
                CanaryTripwireRegistry(audit_log=log, wallet_shield="bad-shield")  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                CanaryTripwireRegistry(audit_log=log, policy_engine="bad-policy")  # type: ignore[arg-type]

        with self.subTest(case="revoke_failure_still_trips_kill_switch_logs_audit_and_raises_canary_error"):
            audit_a = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: 100.0)
            shield_a = WalletShield(ShieldConfig(tenant_budget_micros=1_000, global_budget_micros=1_000))

            class FailingRevokePolicy(PolicyEngine):
                def revoke_token(self, token_id: str) -> None:
                    raise RuntimeError("Simulated revocation backend outage")

            reg_a = CanaryTripwireRegistry(
                audit_log=audit_a,
                wallet_shield=shield_a,
                policy_engine=FailingRevokePolicy(POLICY_KEY),
            )
            reg_a.register_canary("canary://secrets/prod-root", "Prod root decoy")

            with self.assertRaises(CanaryTripwireError):
                reg_a.check_resource_access(
                    resource_id="canary://secrets/prod-root",
                    tenant_id="tenant-evil",
                    actor="agent-evil",
                    token_id="jti-123",
                )

            # Tenant MUST still be isolated in WalletShield and audited despite revoke_token outage!
            with self.assertRaises(KillSwitchTrippedError):
                with shield_a.guard_call("tenant-evil", 10):
                    pass
            self.assertEqual(len(audit_a.snapshot()), 1)

        with self.subTest(case="audit_failure_still_revokes_isolates_and_raises_canary_error"):
            shield_b = WalletShield(ShieldConfig(tenant_budget_micros=1_000, global_budget_micros=1_000))
            policy_b = PolicyEngine(POLICY_KEY, clock=lambda: 1_000.0)
            tok = policy_b.mint_scoped_token(
                subject="agent-evil",
                tenant_id="tenant-evil",
                scopes={"docs:read"},
                ttl_seconds=60,
                token_id="jti-live",
            )

            class FailingAuditLog(TamperEvidentAuditLog):
                def append(self, **kwargs: object) -> AuditEntry:  # type: ignore[override]
                    raise RuntimeError("Simulated audit sink failure")

            reg_b = CanaryTripwireRegistry(
                audit_log=FailingAuditLog(AUDIT_KEY),
                wallet_shield=shield_b,
                policy_engine=policy_b,
            )
            reg_b.register_canary("canary://keys/master", "Master key honey-token")

            with self.assertRaises(CanaryTripwireError):
                reg_b.check_resource_access(
                    resource_id="canary://keys/master",
                    tenant_id="tenant-evil",
                    actor="agent-evil",
                    token_id="jti-live",
                )

            with self.assertRaises(AuthorizationError):
                policy_b.authorize(token=tok, expected_tenant_id="tenant-evil", required_scope="docs:read")
            with self.assertRaises(KillSwitchTrippedError):
                with shield_b.guard_call("tenant-evil", 10):
                    pass

        with self.subTest(case="no_false_revoked_token_claim_when_policy_engine_is_none"):
            audit_c = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: 100.0)
            reg_c = CanaryTripwireRegistry(audit_log=audit_c, wallet_shield=None, policy_engine=None)
            reg_c.register_canary("canary://db/passwords", "Decoy DB")
            with self.assertRaises(CanaryTripwireError):
                reg_c.check_resource_access(
                    resource_id="canary://db/passwords",
                    tenant_id="tenant-c",
                    actor="agent-c",
                    token_id="jti-not-actually-revoked",
                )
            recorded = json.loads(audit_c.snapshot()[0].details_json)
            self.assertIsNone(
                recorded.get("revoked_token_id"),
                "Audit log must not claim a token_id was revoked when policy_engine is None.",
            )


class RedTeamSelfHealingContainmentTests(unittest.TestCase):
    """Adversarial attacks against SelfHealingCoordinator."""

    def test_40_thread_half_open_stampede_enforces_single_flight_probe(self) -> None:
        """Across 40 concurrent threads entering HALF_OPEN, at most 1 probe may run."""
        for with_fallback in (False, True):
            with self.subTest(with_fallback=with_fallback):
                now_box = [100.0]
                coord = SelfHealingCoordinator(
                    ContainmentConfig(
                        component_name="llm-gateway",
                        failure_threshold=2,
                        window_seconds=60.0,
                        cooldown_seconds=10.0,
                        recovery_success_threshold=1,
                    ),
                    clock=lambda: now_box[0],
                )
                for _ in range(2):
                    with self.assertRaises(RuntimeError):
                        coord.execute(lambda: (_ for _ in ()).throw(RuntimeError("boom")))
                self.assertEqual(coord.state, HealthState.OPEN)

                # Advance past cooldown so next 40 threads collide right at OPEN -> HALF_OPEN transition
                now_box[0] = 115.0
                barrier = threading.Barrier(40)
                active_probes = 0
                peak_probes = 0
                total_probes = 0
                shed_count = 0
                lock = threading.Lock()

                def probe_op() -> str:
                    nonlocal active_probes, peak_probes, total_probes
                    with lock:
                        active_probes += 1
                        total_probes += 1
                        peak_probes = max(peak_probes, active_probes)
                    time.sleep(0.05)
                    with lock:
                        active_probes -= 1
                    return "LIVE_OK"

                def worker() -> None:
                    nonlocal shed_count
                    barrier.wait(timeout=5.0)
                    if with_fallback:
                        res = coord.execute(probe_op, fallback=lambda: "DEGRADED_FALLBACK")
                        if res == "DEGRADED_FALLBACK":
                            with lock:
                                shed_count += 1
                    else:
                        try:
                            coord.execute(probe_op)
                        except ContainmentOpenError:
                            with lock:
                                shed_count += 1

                threads = [threading.Thread(target=worker) for _ in range(40)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=10.0)

                self.assertEqual(peak_probes, 1, "Single-flight HALF_OPEN violated!")
                self.assertEqual(total_probes, 1)
                self.assertEqual(shed_count, 39)
                self.assertEqual(coord.state, HealthState.CLOSED)

    def test_non_exception_base_exception_does_not_falsely_trip_or_reopen_circuit(self) -> None:
        """Control-flow BaseExceptions (e.g. KeyboardInterrupt) must release probe lock without tripping OPEN."""
        with self.subTest(case="closed_state_base_exception_does_not_count_or_trip_open"):
            coord_closed = SelfHealingCoordinator(
                ContainmentConfig(
                    component_name="tool-runner-closed",
                    failure_threshold=2,
                    window_seconds=60.0,
                    cooldown_seconds=30.0,
                    recovery_success_threshold=1,
                ),
                clock=lambda: 100.0,
            )
            for _ in range(3):
                with self.assertRaises(SimulatedInterrupt):
                    coord_closed.execute(
                        lambda: (_ for _ in ()).throw(SimulatedInterrupt("cancelled")),
                        fallback=lambda: "SHOULD_NOT_RUN",
                    )
            self.assertEqual(coord_closed.state, HealthState.CLOSED)
            self.assertEqual(len(coord_closed.incidents()), 0)

        with self.subTest(case="half_open_probe_base_exception_releases_slot_without_reopening"):
            now_box = [100.0]
            coord_ho = SelfHealingCoordinator(
                ContainmentConfig(
                    component_name="tool-runner-half-open",
                    failure_threshold=2,
                    window_seconds=60.0,
                    cooldown_seconds=30.0,
                    recovery_success_threshold=1,
                ),
                clock=lambda: now_box[0],
            )
            for _ in range(2):
                with self.assertRaises(RuntimeError):
                    coord_ho.execute(lambda: (_ for _ in ()).throw(RuntimeError("real-fault")))
            self.assertEqual(coord_ho.state, HealthState.OPEN)

            now_box[0] = 135.0
            with self.assertRaises(SimulatedInterrupt):
                coord_ho.execute(lambda: (_ for _ in ()).throw(SimulatedInterrupt("probe-cancelled")))

            # Probe slot must be released AND circuit must remain HALF_OPEN (not slammed back into 30s OPEN cooldown)
            self.assertEqual(coord_ho.state, HealthState.HALF_OPEN)
            self.assertEqual(coord_ho.execute(lambda: "RECOVERED"), "RECOVERED")
            self.assertEqual(coord_ho.state, HealthState.CLOSED)

    def test_fallback_exception_and_sliding_window_stale_failure_eviction(self) -> None:
        """Failing fallback must not wedge locks; HALF_OPEN reopen incident must not report expired failures."""
        now_box = [10.0]
        coord = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="search-backend",
                failure_threshold=2,
                window_seconds=10.0,
                cooldown_seconds=30.0,
                recovery_success_threshold=2,
            ),
            clock=lambda: now_box[0],
        )

        # failure_threshold - 1 (1 failure) followed by successes and window expiry must stay CLOSED
        with self.assertRaises(ValueError):
            coord.execute(lambda: (_ for _ in ()).throw(ValueError("transient-1")))
        self.assertEqual(coord.execute(lambda: "ok"), "ok")
        now_box[0] = 25.0  # > 10s window after t=10.0
        with self.assertRaises(ValueError):
            coord.execute(lambda: (_ for _ in ()).throw(ValueError("transient-2")))
        self.assertEqual(coord.state, HealthState.CLOSED)

        # Second failure inside window trips OPEN at t=26.0
        now_box[0] = 26.0
        with self.assertRaises(KeyError):
            coord.execute(
                lambda: (_ for _ in ()).throw(ValueError("trip-open")),
                fallback=lambda: (_ for _ in ()).throw(KeyError("fallback-also-crashed")),
            )
        self.assertEqual(coord.state, HealthState.OPEN)

        # Clock rollback mid-cooldown must NOT bypass 30s cooldown
        now_box[0] = 0.0
        self.assertEqual(coord.state, HealthState.OPEN)

        # Advance to t=60.0 (both cooldown=30s and window=10s since t=26.0 have long expired).
        # When HALF_OPEN probe fails at t=60.0, only 1 failure occurred in the [50.0, 60.0] window!
        now_box[0] = 60.0
        with self.assertRaises(RuntimeError):
            coord.execute(lambda: (_ for _ in ()).throw(RuntimeError("probe-failed")))
        latest_incident = coord.incidents()[-1]
        self.assertEqual(
            latest_incident.failure_count_in_window,
            1,
            f"Stale expired failures leaked into incident count: {latest_incident.failure_count_in_window}",
        )

    def test_nan_and_bool_containment_configs_rejected(self) -> None:
        bad_configs = [
            ContainmentConfig(component_name="", failure_threshold=3),
            ContainmentConfig(component_name="svc", failure_threshold=True),
            ContainmentConfig(component_name="svc", window_seconds=float("nan")),
            ContainmentConfig(component_name="svc", cooldown_seconds=float("inf")),
            ContainmentConfig(component_name="svc", recovery_success_threshold=False),
            ContainmentConfig(component_name="svc", tenant_anomaly_threshold=True),
            ContainmentConfig(component_name="svc", max_incident_history=True),
        ]
        for idx, cfg in enumerate(bad_configs):
            with self.subTest(idx=idx, cfg=cfg):
                with self.assertRaises((ValueError, TypeError)):
                    SelfHealingCoordinator(cfg)

    def test_spoofed_tenant_anomaly_flood_within_single_window_is_memory_bounded(self) -> None:
        """5,000 spoofed tenant IDs within a single window must not grow _tenant_anomalies unboundedly."""
        coord = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="api-edge",
                window_seconds=60.0,
                tenant_anomaly_threshold=3,
            ),
            clock=lambda: 10.0,
        )
        for i in range(5_000):
            coord.record_tenant_anomaly(f"spoofed-ephemeral-tenant-{i}", "single-shot-probe")

        self.assertLessEqual(
            len(coord._tenant_anomalies),
            1_024,
            f"Unbounded in-window _tenant_anomalies growth ({len(coord._tenant_anomalies)} keys) allows OOM!",
        )

    def test_already_quarantined_tenant_retry_flood_does_not_spam_incidents_or_audit_log(self) -> None:
        """Flooding retries for an already-quarantined tenant must not evict incident history or flood audit log."""
        audit = TamperEvidentAuditLog(AUDIT_KEY, clock=lambda: 50.0)
        shield = WalletShield(ShieldConfig(tenant_budget_micros=1_000, global_budget_micros=10_000))
        coord = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="billing-worker",
                failure_threshold=1,
                tenant_anomaly_threshold=3,
                max_incident_history=10,
            ),
            audit_log=audit,
            wallet_shield=shield,
            clock=lambda: 50.0,
        )

        # Record a critical component-level OPEN incident first
        with self.assertRaises(RuntimeError):
            coord.execute(lambda: (_ for _ in ()).throw(RuntimeError("db-primary-down")))
        self.assertEqual(len(coord.incidents()), 1)
        first_component_incident_id = coord.incidents()[0].incident_id

        # Flood 50 anomalies for the same tenant (crosses threshold=3 on call #3, then 47 redundant retries)
        results = [coord.record_tenant_anomaly("abusive-tenant", "prompt-injection-burst") for _ in range(50)]
        self.assertEqual(results[:2], [False, False])
        self.assertTrue(all(results[2:]))

        quarantine_audits = [e for e in audit.snapshot() if e.action == "TENANT_QUARANTINED"]
        self.assertEqual(
            len(quarantine_audits),
            1,
            f"Expected 1 TENANT_QUARANTINED audit event, got {len(quarantine_audits)} duplicate records!",
        )
        incident_ids = [inc.incident_id for inc in coord.incidents()]
        self.assertIn(
            first_component_incident_id,
            incident_ids,
            "Duplicate tenant quarantine spam evicted earlier component incident from ring buffer!",
        )


class RedTeamProofBundleGateTests(unittest.TestCase):
    """Adversarial attacks against scripts/proof_bundle_gate.py."""

    def _create_repo_fixture(self, root: Path) -> None:
        (root / "src").mkdir(parents=True, exist_ok=True)
        (root / "tests").mkdir(parents=True, exist_ok=True)
        (root / "src" / "mod.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
        (root / "tests" / "test_inv.py").write_text(
            "import unittest\n\n"
            "class InvTests(unittest.TestCase):\n"
            "    def test_real_invariant(self) -> None:\n"
            "        self.assertEqual(1 + 1, 2)\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_rt.py").write_text(
            "import unittest\n\n"
            "class RedTeamTests(unittest.TestCase):\n"
            "    def test_real_attack(self) -> None:\n"
            "        with self.assertRaises(ValueError):\n"
            "            raise ValueError('blocked')\n",
            encoding="utf-8",
        )

    def _valid_bundle_dict(self) -> dict[str, object]:
        return {
            "schema_version": "1.0",
            "blast_radius": {
                "summary": "Touches src/mod.py only; fails closed on invalid input without external side effects.",
                "fail_mode": "FAIL_CLOSED",
                "protected_modules": ["src/mod.py"],
            },
            "invariants": [
                {
                    "id": "INV-01",
                    "statement": "Arithmetic guard returns deterministic integer result under all valid inputs.",
                    "verified_by_tests": ["tests/test_inv.py::InvTests.test_real_invariant"],
                }
            ],
            "adversarial_findings": [
                {
                    "attack_vector": "Malformed negative input injection probe",
                    "mitigation": "Explicit ValueError raised before downstream state mutation occurs.",
                    "verified_by_tests": ["tests/test_rt.py::RedTeamTests.test_real_attack"],
                }
            ],
            "rollback_plan": {
                "max_recovery_seconds": 30,
                "commands": ["git revert --no-edit HEAD"],
            },
        }

    def _run_gate(self, root: Path, bundle_obj: dict[str, object]) -> list[str]:
        bundle_path = root / "PROOF_BUNDLE.json"
        bundle_path.write_text(json.dumps(bundle_obj), encoding="utf-8")
        return [v.field for v in validate_proof_bundle(bundle_path, root)]

    def test_baseline_fixture_passes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_repo_fixture(root)
            self.assertEqual(self._run_gate(root, self._valid_bundle_dict()), [])

    def test_path_traversal_symlink_tests_dir_and_absolute_paths_blocked(self) -> None:
        """Block '../../etc/passwd', file symlinks, symlinked tests/ dir escaping repo_root, and absolute paths."""
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside_tmp:
            root = Path(tmp)
            outside = Path(outside_tmp)
            self._create_repo_fixture(root)

            outside_test = outside / "test_escaped.py"
            outside_test.write_text(
                "import unittest\n"
                "class Escaped(unittest.TestCase):\n"
                "    def test_escape(self) -> None:\n"
                "        self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )
            os.symlink(outside_test, root / "tests" / "test_symlink_out.py")

            with self.subTest(case="dotdot_traversal_module"):
                b = self._valid_bundle_dict()
                b["blast_radius"]["protected_modules"] = ["../../etc/passwd"]  # type: ignore[index]
                self.assertTrue(self._run_gate(root, b))

            with self.subTest(case="file_symlink_outside_repo"):
                b = self._valid_bundle_dict()
                b["invariants"][0]["verified_by_tests"] = [  # type: ignore[index]
                    "tests/test_symlink_out.py::Escaped.test_escape"
                ]
                self.assertTrue(self._run_gate(root, b))

            with self.subTest(case="non_portable_absolute_path_in_bundle"):
                b = self._valid_bundle_dict()
                abs_test = str((root / "tests" / "test_inv.py").resolve())
                b["invariants"][0]["verified_by_tests"] = [  # type: ignore[index]
                    f"{abs_test}::InvTests.test_real_invariant"
                ]
                self.assertTrue(
                    self._run_gate(root, b),
                    "Proof bundle gate accepted an absolute machine path instead of a repo-relative path!",
                )

            with self.subTest(case="entire_tests_dir_is_symlink_outside_repo_root"):
                sym_repo = outside / "sym_repo"
                (sym_repo / "src").mkdir(parents=True)
                (sym_repo / "src" / "mod.py").write_text("x = 1\n", encoding="utf-8")
                external_tests = outside / "external_untrusted_tests"
                external_tests.mkdir()
                (external_tests / "test_inv.py").write_text(
                    (root / "tests" / "test_inv.py").read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
                (external_tests / "test_rt.py").write_text(
                    (root / "tests" / "test_rt.py").read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
                os.symlink(external_tests, sym_repo / "tests")
                self.assertTrue(
                    self._run_gate(sym_repo, self._valid_bundle_dict()),
                    "Symlinking repo_root/tests outside repo_root bypassed directory containment!",
                )

    def test_hollow_and_unexecuted_test_spoofing_blocked(self) -> None:
        """Tests with bare constants, dead assignments, `assert True`, `@skip`, or non-TestCase classes must fail."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_repo_fixture(root)
            (root / "tests" / "test_spoof.py").write_text(
                "import unittest\n\n"
                "class SpoofSuite(unittest.TestCase):\n"
                "    def test_two_strings(self) -> None:\n"
                '        """docstring"""\n'
                '        "second inert string literal"\n\n'
                "    def test_constant_one(self) -> None:\n"
                "        1\n\n"
                "    def test_dead_assignment(self) -> None:\n"
                "        x = 123\n"
                "        return None\n\n"
                "    def test_assert_true_tautology(self) -> None:\n"
                "        assert True\n\n"
                "    @unittest.skip('rubber-stamped skip')\n"
                "    def test_skipped_decorator(self) -> None:\n"
                "        self.assertEqual(1, 2)\n\n"
                "    async def test_unawaited_async_in_sync_testcase(self) -> None:\n"
                "        self.assertEqual(1, 2)\n\n"
                "class NotATestCase:\n"
                "    def test_never_discovered_by_unittest(self) -> None:\n"
                "        assert 1 == 2\n",
                encoding="utf-8",
            )

            spoof_refs = [
                "tests/test_spoof.py::SpoofSuite.test_two_strings",
                "tests/test_spoof.py::SpoofSuite.test_constant_one",
                "tests/test_spoof.py::SpoofSuite.test_dead_assignment",
                "tests/test_spoof.py::SpoofSuite.test_assert_true_tautology",
                "tests/test_spoof.py::SpoofSuite.test_skipped_decorator",
                "tests/test_spoof.py::SpoofSuite.test_unawaited_async_in_sync_testcase",
                "tests/test_spoof.py::NotATestCase.test_never_discovered_by_unittest",
            ]
            for ref in spoof_refs:
                with self.subTest(spoof_ref=ref):
                    b = self._valid_bundle_dict()
                    b["invariants"][0]["verified_by_tests"] = [ref]  # type: ignore[index]
                    violations = self._run_gate(root, b)
                    self.assertTrue(
                        violations,
                        f"Hollow or unexecuted spoofed test bypassed proof_bundle_gate: {ref}",
                    )

    def test_separation_of_powers_overlap_hardlink_and_bool_recovery_blocked(self) -> None:
        """Block subset file overlap, hardlink file aliasing, duplicate refs, and bool max_recovery_seconds."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_repo_fixture(root)

            with self.subTest(case="bool_max_recovery_seconds"):
                b = self._valid_bundle_dict()
                b["rollback_plan"]["max_recovery_seconds"] = True  # type: ignore[index]
                self.assertIn("rollback_plan.max_recovery_seconds", self._run_gate(root, b))

            with self.subTest(case="subset_file_overlap_bypasses_set_equality_check"):
                # Both suites cite tests/test_inv.py, plus red-team adds tests/test_rt.py so set1 != set2!
                b = self._valid_bundle_dict()
                b["adversarial_findings"][0]["verified_by_tests"] = [  # type: ignore[index]
                    "tests/test_inv.py::InvTests.test_real_invariant",
                    "tests/test_rt.py::RedTeamTests.test_real_attack",
                ]
                self.assertTrue(
                    self._run_gate(root, b),
                    "Separation-of-powers check bypassed via overlapping superset of test files!",
                )

            with self.subTest(case="hardlink_alias_to_same_inode"):
                hardlink_path = root / "tests" / "test_rt_hardlink.py"
                os.link(root / "tests" / "test_inv.py", hardlink_path)
                b = self._valid_bundle_dict()
                b["adversarial_findings"][0]["verified_by_tests"] = [  # type: ignore[index]
                    "tests/test_rt_hardlink.py::InvTests.test_real_invariant"
                ]
                self.assertTrue(
                    self._run_gate(root, b),
                    "Separation-of-powers check bypassed via hardlink pointing to the exact same test file inode!",
                )

            with self.subTest(case="duplicate_test_references_in_single_list"):
                b = self._valid_bundle_dict()
                b["invariants"][0]["verified_by_tests"] = [  # type: ignore[index]
                    "tests/test_inv.py::InvTests.test_real_invariant",
                    "tests/test_inv.py::InvTests.test_real_invariant",
                ]
                self.assertTrue(
                    self._run_gate(root, b),
                    "Duplicate identical test references inside verified_by_tests were not rejected!",
                )


if __name__ == "__main__":
    unittest.main()
