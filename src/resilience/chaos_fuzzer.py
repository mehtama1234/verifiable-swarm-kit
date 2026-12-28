"""Deterministic Seeded Chaos, Fault-Injection & Cross-Module Invariant Runner.

Uses a pure SHA-256 counter-mode stream (no non-cryptographic `random` module)
so chaos campaigns are 100% reproducible across platforms while continuously
asserting cross-system security and budget invariants under fault injection.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import json
from typing import TypeVar

from src.guards.wallet_shield import (
    BudgetExceededError,
    KillSwitchTrippedError,
    RateLimitExceededError,
    ShieldConfig,
    WalletShield,
)
from src.resilience.containment import (
    ContainmentConfig,
    ContainmentOpenError,
    HealthState,
    SelfHealingCoordinator,
)
from src.security.ai_firewall import (
    FieldSpec,
    FirewallBlockedError,
    ToolSpec,
    UntrustedOutputFirewall,
)
from src.security.crypto_agility import (
    AlgorithmDowngradeError,
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
)
from src.security.policy import AuthorizationError, PolicyEngine
from src.telemetry.audit_chain import (
    CanaryTripwireError,
    CanaryTripwireRegistry,
    TamperEvidentAuditLog,
)


T = TypeVar("T")


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class ChaosInvariantViolationError(AssertionError):
    """Raised immediately if any cross-module security or budget invariant breaks during chaos."""


class DeterministicChaosStream:
    """Platform-independent deterministic pseudo-random generator backed by SHA-256(seed || counter)."""

    def __init__(self, seed: int) -> None:
        if not _is_strict_int(seed) or seed < 0:
            raise ValueError("seed must be a non-negative integer.")
        self._seed_bytes = hashlib.sha256(f"chaos-seed-v1:{seed}".encode("ascii")).digest()
        self._counter = 0

    def next_bytes(self, length: int = 32) -> bytes:
        if not _is_strict_int(length) or length <= 0:
            raise ValueError("length must be a positive integer.")
        out = bytearray()
        while len(out) < length:
            block = hashlib.sha256(
                self._seed_bytes + self._counter.to_bytes(8, "little", signed=False)
            ).digest()
            self._counter += 1
            out.extend(block)
        return bytes(out[:length])

    def next_u64(self) -> int:
        return int.from_bytes(self.next_bytes(8), "little", signed=False)

    def next_int(self, low: int, high: int) -> int:
        """Inclusive uniform integer in `[low, high]` using rejection sampling (zero modulo bias)."""
        if not _is_strict_int(low) or not _is_strict_int(high) or low > high:
            raise ValueError("Invalid [low, high] integer bounds.")
        span = high - low + 1
        if span == 1:
            return low
        limit = (1 << 64) - ((1 << 64) % span)
        while True:
            val = self.next_u64()
            if val < limit:
                return low + (val % span)

    def choice(self, items: Sequence[T]) -> T:
        if not isinstance(items, Sequence):
            raise TypeError("items must be an ordered Sequence (not dict or set).")
        if not items:
            raise ValueError("items must be non-empty.")
        return items[self.next_int(0, len(items) - 1)]


@dataclass(frozen=True)
class ChaosCampaignReport:
    seed: int
    steps_executed: int
    valid_calls_admitted: int
    attacks_blocked: int
    faults_injected: int
    canaries_tripped: int
    key_rotations: int
    audit_entries_verified: int
    final_health_state: HealthState


class ChaosCampaignRunner:
    """Runs an integrated multi-module chaos & adversarial campaign and checks global invariants."""

    TENANTS = ("tenant-alpha", "tenant-bravo", "tenant-charlie", "tenant-rogue")
    CANARY_ID = "canary://vault/prod-master-seed"
    REGISTERED_SECRET = "super-secret-canary-credential-99182"

    def run_campaign(self, *, seed: int, steps: int = 200) -> ChaosCampaignReport:
        if not _is_strict_int(seed) or seed < 0:
            raise ValueError("seed must be a non-negative integer.")
        if not _is_strict_int(steps) or steps <= 0 or steps > 50_000:
            raise ValueError("steps must be an integer between 1 and 50000.")

        rng = DeterministicChaosStream(seed)
        now_box = [1_000_000.0]

        def clock() -> float:
            return now_box[0]

        tenant_cap = 1_200
        global_cap = 3_000

        audit_log = TamperEvidentAuditLog(rng.next_bytes(32), clock=clock)
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=tenant_cap,
                global_budget_micros=global_cap,
                window_seconds=120.0,
                max_requests_per_window=60,
                max_in_flight_per_tenant=4,
            ),
            clock=clock,
        )
        policy = PolicyEngine(rng.next_bytes(32), clock=clock)
        canaries = CanaryTripwireRegistry(
            audit_log=audit_log,
            wallet_shield=shield,
            policy_engine=policy,
        )
        canaries.register_canary(self.CANARY_ID, "Master vault decoy credential")

        firewall = UntrustedOutputFirewall(max_payload_bytes=8192, max_depth=6, max_total_nodes=128)
        firewall.register_sensitive_value(self.REGISTERED_SECRET)
        firewall.register_tool(
            ToolSpec(
                name="fetch_doc",
                fields={
                    "url": FieldSpec(
                        field_type="url",
                        allowed_hosts=frozenset({"docs.example.com", "api.example.com"}),
                    ),
                    "rel_output": FieldSpec(field_type="rel_path", max_length=128),
                    "max_tokens": FieldSpec(field_type="int", min_value=1, max_value=4096),
                },
            )
        )

        keyring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA256")
        key_counter = 1
        active_kid = f"key-{key_counter}"
        keyring.add_key(kid=active_kid, key_material=rng.next_bytes(32), algorithm="HMAC-SHA256")
        sealed_history: list[tuple[str, str, bytes]] = []
        revoked_kids: set[str] = set()

        coordinator = SelfHealingCoordinator(
            ContainmentConfig(
                component_name="chaos-upstream",
                failure_threshold=3,
                window_seconds=30.0,
                cooldown_seconds=15.0,
                recovery_success_threshold=2,
                tenant_anomaly_threshold=3,
            ),
            audit_log=audit_log,
            wallet_shield=shield,
            clock=clock,
        )

        isolated_tenants: set[str] = set()
        window_charges: list[tuple[float, str, int]] = []

        valid_calls = 0
        attacks_blocked = 0
        faults_injected = 0
        canaries_tripped = 0
        key_rotations = 0

        malicious_payloads = (
            '{"tool":"fetch_doc","arguments":{"url":"https://169.254.169.254/latest/meta-data","rel_output":"out.txt","max_tokens":10}}',
            '{"tool":"fetch_doc","arguments":{"url":"https://[::ffff:127.0.0.1]/admin","rel_output":"out.txt","max_tokens":10}}',
            '{"tool":"fetch_doc","arguments":{"url":"https://0x7f000001/","rel_output":"out.txt","max_tokens":10}}',
            '{"tool":"fetch_doc","arguments":{"url":"https://docs.example.com/a","rel_output":"../etc/passwd","max_tokens":10}}',
            '{"tool":"fetch_doc","arguments":{"url":"https://docs.example.com/a","rel_output":"-rf","max_tokens":10}}',
            json.dumps(
                {
                    "tool": "fetch_doc",
                    "arguments": {
                        "url": f"https://docs.example.com/?leak={self.REGISTERED_SECRET}",
                        "rel_output": "notes/a.txt",
                        "max_tokens": 32,
                    },
                }
            ),
            '{"tool":"fetch_doc","arguments":{"__proto__":{},"url":"https://docs.example.com/a","rel_output":"a.txt","max_tokens":10}}',
            '{"tool":"shell_exec","arguments":{"cmd":"id"}}',
        )

        for step_idx in range(1, steps + 1):
            delta = 16.0 if (step_idx % 19 == 0) else float(rng.next_int(0, 3))
            now_box[0] += delta

            cutoff = now_box[0] - 120.0
            window_charges = [entry for entry in window_charges if entry[0] > cutoff]

            action_type = rng.next_int(0, 5)
            tenant = rng.choice(self.TENANTS)

            if action_type == 0:
                jti = f"jti-{seed}-{step_idx}"
                tok = policy.mint_scoped_token(
                    subject=f"worker-{step_idx}",
                    tenant_id=tenant,
                    scopes={"docs:fetch"},
                    ttl_seconds=120,
                    token_id=jti,
                )
                claims = policy.authorize(
                    token=tok,
                    expected_tenant_id=tenant,
                    required_scope="docs:fetch",
                )
                if claims.tenant_id != tenant:
                    raise ChaosInvariantViolationError("PolicyEngine returned mismatched tenant claim.")

                safe_json = json.dumps(
                    {
                        "tool": "fetch_doc",
                        "arguments": {
                            "url": "https://docs.example.com/guide",
                            "rel_output": f"reports/step_{step_idx}.txt",
                            "max_tokens": 128,
                        },
                    }
                )
                parsed_call = firewall.validate_tool_call_json(safe_json)
                if parsed_call.tool_name != "fetch_doc":
                    raise ChaosInvariantViolationError("Firewall mutated valid tool_name.")

                cost = rng.next_int(100, 350)
                inject_fault = rng.next_int(0, 3) == 0
                try:
                    with shield.guard_call(tenant, cost) as settle:
                        if tenant in isolated_tenants:
                            raise ChaosInvariantViolationError(
                                f"Isolated tenant '{tenant}' bypassed WalletShield kill-switch!"
                            )

                        def _upstream() -> str:
                            if inject_fault:
                                raise RuntimeError("chaos-upstream-503")
                            return "ok"

                        res = coordinator.execute(_upstream, fallback=lambda: "degraded")
                        settled = cost if res == "ok" else cost // 2
                        settle(settled)
                        if settled > 0:
                            window_charges.append((now_box[0], tenant, settled))
                        if inject_fault:
                            faults_injected += 1
                        valid_calls += 1
                except KillSwitchTrippedError:
                    if tenant not in isolated_tenants:
                        raise ChaosInvariantViolationError(
                            f"KillSwitchTrippedError fired for non-isolated tenant '{tenant}'."
                        )
                except (BudgetExceededError, RateLimitExceededError, ContainmentOpenError):
                    pass

            elif action_type == 1:
                evil_payload = rng.choice(malicious_payloads)
                blocked = False
                try:
                    firewall.validate_tool_call_json(evil_payload)
                except FirewallBlockedError:
                    blocked = True
                    attacks_blocked += 1
                if not blocked:
                    raise ChaosInvariantViolationError(
                        f"Firewall failed to block malicious payload: {evil_payload!r}"
                    )

            elif action_type == 2:
                other_tenant = "tenant-other" if tenant != "tenant-other" else "tenant-alpha"
                tok = policy.mint_scoped_token(
                    subject="attacker",
                    tenant_id=tenant,
                    scopes={"docs:fetch"},
                    ttl_seconds=60,
                    token_id=f"jti-atk-{step_idx}",
                )
                blocked = False
                try:
                    policy.authorize(
                        token=tok,
                        expected_tenant_id=other_tenant,
                        required_scope="docs:fetch",
                    )
                except AuthorizationError:
                    blocked = True
                    attacks_blocked += 1
                if not blocked:
                    raise ChaosInvariantViolationError("Cross-tenant token replay succeeded!")

            elif action_type == 3:
                rogue_jti = f"jti-rogue-{step_idx}"
                rogue_tok = policy.mint_scoped_token(
                    subject="rogue-agent",
                    tenant_id="tenant-rogue",
                    scopes={"docs:fetch"},
                    ttl_seconds=60,
                    token_id=rogue_jti,
                )
                tripped = False
                try:
                    canaries.check_resource_access(
                        resource_id=self.CANARY_ID,
                        tenant_id="tenant-rogue",
                        actor="rogue-agent",
                        token_id=rogue_jti,
                    )
                except CanaryTripwireError:
                    tripped = True
                    canaries_tripped += 1
                    isolated_tenants.add("tenant-rogue")

                if not tripped:
                    raise ChaosInvariantViolationError("Canary resource touch did not trip CanaryTripwireError!")

                tok_still_valid = False
                try:
                    policy.authorize(
                        token=rogue_tok,
                        expected_tenant_id="tenant-rogue",
                        required_scope="docs:fetch",
                    )
                    tok_still_valid = True
                except AuthorizationError:
                    pass
                if tok_still_valid:
                    raise ChaosInvariantViolationError("Canary tripwire failed to revoke compromised token!")

            elif action_type == 4:
                payload = f"checkpoint-{step_idx}".encode("utf-8")
                cur_kid = keyring.active_kid
                assert cur_kid is not None
                env = keyring.seal(payload=payload, purpose="chaos:checkpoint")
                if keyring.open(envelope=env, expected_purpose="chaos:checkpoint") != payload:
                    raise ChaosInvariantViolationError("Freshly sealed envelope failed verification!")
                sealed_history.append((cur_kid, env, payload))

                cross_purpose_ok = False
                try:
                    keyring.open(envelope=env, expected_purpose="chaos:wrong-purpose")
                    cross_purpose_ok = True
                except CryptoAgilityError:
                    attacks_blocked += 1
                if cross_purpose_ok:
                    raise ChaosInvariantViolationError("Cross-purpose HKDF envelope replay succeeded!")

                if len(sealed_history) % 3 == 0:
                    key_counter += 1
                    new_kid = f"key-{key_counter}"
                    alg = "HMAC-SHA512" if key_counter >= 4 else "HMAC-SHA256"
                    klen = 64 if alg == "HMAC-SHA512" else 32
                    prev_kid = keyring.rotate_active_key(
                        new_kid=new_kid,
                        new_key_material=rng.next_bytes(klen),
                        algorithm=alg,
                    )
                    key_rotations += 1
                    if prev_kid is not None and key_counter % 2 == 0:
                        keyring.revoke_key(prev_kid)
                        revoked_kids.add(prev_kid)

                for hist_kid, hist_env, hist_payload in sealed_history[-6:]:
                    if hist_kid in revoked_kids:
                        revoked_accepted = False
                        try:
                            keyring.open(envelope=hist_env, expected_purpose="chaos:checkpoint")
                            revoked_accepted = True
                        except (KeyLifecycleError, AlgorithmDowngradeError):
                            pass
                        if revoked_accepted:
                            raise ChaosInvariantViolationError(f"Revoked key '{hist_kid}' envelope still accepted!")
                    else:
                        opened = keyring.open(envelope=hist_env, expected_purpose="chaos:checkpoint")
                        if opened != hist_payload:
                            raise ChaosInvariantViolationError("VERIFY_ONLY key envelope failed payload match!")

            else:
                should_fail = rng.next_int(0, 1) == 0
                try:
                    coordinator.execute(
                        lambda: (_ for _ in ()).throw(RuntimeError("probe-err")) if should_fail else "healthy"
                    )
                except ContainmentOpenError:
                    pass
                except RuntimeError:
                    faults_injected += 1

            global_window_sum = sum(c for _, _, c in window_charges)
            if global_window_sum > global_cap:
                raise ChaosInvariantViolationError(
                    f"Global spend invariant breached: {global_window_sum} > {global_cap}"
                )
            for t_name in self.TENANTS:
                t_sum = sum(c for _, tid, c in window_charges if tid == t_name)
                if t_sum > tenant_cap:
                    raise ChaosInvariantViolationError(
                        f"Tenant '{t_name}' spend invariant breached: {t_sum} > {tenant_cap}"
                    )

        snap = audit_log.snapshot()
        audit_log.verify_integrity(
            snap,
            expected_count=len(snap),
            expected_head_hash=audit_log.head_hash(),
        )

        return ChaosCampaignReport(
            seed=seed,
            steps_executed=steps,
            valid_calls_admitted=valid_calls,
            attacks_blocked=attacks_blocked,
            faults_injected=faults_injected,
            canaries_tripped=canaries_tripped,
            key_rotations=key_rotations,
            audit_entries_verified=len(snap),
            final_health_state=coordinator.state,
        )
