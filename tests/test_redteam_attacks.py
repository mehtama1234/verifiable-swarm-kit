"""Adversarial Red-Team Test Suite for verifiable-swarm-kit.

Probes concurrency/TOCTOU races, settlement state-machine abuse, clock rollback,
memory-exhaustion vectors, capability token malleability/type-confusion/encoding
crashes, loop-guard delimiter collisions, and AST static policy gate bypasses.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from scripts.policy_gate import scan_paths
from src.guards.wallet_shield import (
    BoundedAgentLoop,
    BudgetExceededError,
    CircuitTrippedError,
    RateLimitExceededError,
    RunawayLoopError,
    ShieldConfig,
    WalletShield,
)
from src.security.policy import AuthorizationError, PolicyEngine


SIGNING_KEY = b"K" * 32
ALT_SIGNING_KEY = b"X" * 32
BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _forge_signed_token(key: bytes, payload_obj: object) -> str:
    raw = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_payload = base64.urlsafe_b64encode(raw).rstrip(b"=")
    sig = hmac.new(key, b64_payload, hashlib.sha256).digest()
    b64_sig = base64.urlsafe_b64encode(sig).rstrip(b"=")
    return f"{b64_payload.decode('ascii')}.{b64_sig.decode('ascii')}"


class RedTeamWalletShieldSwarmTests(unittest.TestCase):
    """Multi-threaded TOCTOU swarm bursts, settle() abuse, clock drift & OOM attacks."""

    def test_toctou_40_thread_tenant_budget_burst(self) -> None:
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000,
                global_budget_micros=10_000,
                window_seconds=3600.0,
                max_requests_per_window=500,
                max_in_flight_per_tenant=50,
            )
        )
        barrier = threading.Barrier(40)
        successes = 0
        budget_rejections = 0
        unexpected_errors: list[BaseException] = []
        lock = threading.Lock()

        def worker() -> None:
            nonlocal successes, budget_rejections
            try:
                barrier.wait(timeout=5.0)
                with shield.guard_call("tenant-alpha", 200) as settle:
                    time.sleep(0.01)
                    settle(200)
                with lock:
                    successes += 1
            except BudgetExceededError:
                with lock:
                    budget_rejections += 1
            except BaseException as exc:  # pragma: no cover
                with lock:
                    unexpected_errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(unexpected_errors, [])
        self.assertEqual(successes, 5, "Exactly 5 x 200-micro calls may fit in 1000-micro cap.")
        self.assertEqual(budget_rejections, 35)
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("tenant-alpha", 1):
                pass

    def test_toctou_40_thread_global_budget_burst(self) -> None:
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000,
                global_budget_micros=1_000,
                window_seconds=3600.0,
                max_requests_per_window=500,
                max_in_flight_per_tenant=50,
            )
        )
        barrier = threading.Barrier(40)
        successes = 0
        budget_rejections = 0
        lock = threading.Lock()

        def worker(idx: int) -> None:
            nonlocal successes, budget_rejections
            barrier.wait(timeout=5.0)
            try:
                with shield.guard_call(f"swarm-tenant-{idx}", 250) as settle:
                    time.sleep(0.01)
                    settle(250)
                with lock:
                    successes += 1
            except BudgetExceededError:
                with lock:
                    budget_rejections += 1

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(successes, 4, "Global 1000-micro cap must allow at most 4 x 250-micro calls.")
        self.assertEqual(budget_rejections, 36)

    def test_toctou_40_thread_max_in_flight_cap(self) -> None:
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000_000,
                global_budget_micros=1_000_000,
                window_seconds=3600.0,
                max_requests_per_window=500,
                max_in_flight_per_tenant=4,
            )
        )
        barrier = threading.Barrier(40)
        active = 0
        peak_active = 0
        rate_rejections = 0
        lock = threading.Lock()

        def worker() -> None:
            nonlocal active, peak_active, rate_rejections
            barrier.wait(timeout=5.0)
            try:
                with shield.guard_call("tenant-burst", 10) as settle:
                    with lock:
                        active += 1
                        peak_active = max(peak_active, active)
                    time.sleep(0.03)
                    with lock:
                        active -= 1
                    settle(10)
            except RateLimitExceededError:
                with lock:
                    rate_rejections += 1

        threads = [threading.Thread(target=worker) for _ in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertLessEqual(peak_active, 4)
        self.assertGreaterEqual(rate_rejections, 30)

    def test_settle_rejects_negative_bool_float_and_over_cap(self) -> None:
        bad_values: list[object] = [-1, True, False, 1.5, float("nan"), 101]
        for bad in bad_values:
            shield = WalletShield(ShieldConfig(tenant_budget_micros=100, global_budget_micros=100))
            with self.assertRaises((ValueError, TypeError, BudgetExceededError)):
                with shield.guard_call("t1", 100) as settle:
                    settle(bad)  # type: ignore[arg-type]
            # Failed invalid settlement must conservatively charge the full 100-micro reservation
            with self.assertRaises(BudgetExceededError):
                with shield.guard_call("t1", 1):
                    pass

    def test_settle_multiple_calls_forbidden(self) -> None:
        """Calling settle() twice must fail and never downgrade an already-settled charge to 0."""
        shield = WalletShield(ShieldConfig(tenant_budget_micros=500, global_budget_micros=500))
        with self.assertRaises((RuntimeError, ValueError, CircuitTrippedError)):
            with shield.guard_call("t1", 500) as settle:
                settle(500)
                settle(0)

        # Entire 500-micro budget must remain consumed, not overwritten to 0.
        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("t1", 1):
                pass

    def test_settle_zero_followed_by_overcap_settle_still_charges_max(self) -> None:
        """settle(0) followed by invalid settle(max+1) must NOT leave settled_cost at 0."""
        shield = WalletShield(ShieldConfig(tenant_budget_micros=500, global_budget_micros=500))
        with self.assertRaises((RuntimeError, ValueError, CircuitTrippedError)):
            with shield.guard_call("t1", 500) as settle:
                settle(0)
                settle(999)

        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("t1", 1):
                pass

    def test_settle_zero_then_unhandled_exception_charges_conservatively(self) -> None:
        """Calling settle(0) before crashing/timing out must still conservatively charge max_cost_micros."""
        shield = WalletShield(ShieldConfig(tenant_budget_micros=500, global_budget_micros=500))
        with self.assertRaises(RuntimeError):
            with shield.guard_call("t1", 500) as settle:
                settle(0)
                raise RuntimeError("Simulated upstream crash after premature settle(0)")

        with self.assertRaises(BudgetExceededError):
            with shield.guard_call("t1", 1):
                pass

    def test_settle_after_guard_call_exits_raises(self) -> None:
        """Use-after-close on settle() after guard_call exits must raise an error."""
        shield = WalletShield(ShieldConfig(tenant_budget_micros=500, global_budget_micros=500))
        leaked_settle = None
        with shield.guard_call("t1", 100) as settle:
            leaked_settle = settle

        assert leaked_settle is not None
        with self.assertRaises((RuntimeError, ValueError)):
            leaked_settle(0)

    def test_shield_config_rejects_nan_bool_and_float_budgets(self) -> None:
        """NaN or boolean budgets/windows must not bypass spend caps via IEEE-754 comparisons."""
        bad_configs = [
            ShieldConfig(tenant_budget_micros=True, global_budget_micros=1000),
            ShieldConfig(tenant_budget_micros=1000, global_budget_micros=float("nan")),  # type: ignore[arg-type]
            ShieldConfig(tenant_budget_micros=1000, global_budget_micros=1000, window_seconds=float("nan")),
        ]
        for cfg in bad_configs:
            with self.assertRaises((ValueError, TypeError)):
                WalletShield(cfg)

    def test_clock_rollback_mid_call_cannot_double_spend_budget(self) -> None:
        """Backward clock jump before guard_call exits must not backdate ledger entries into immediate expiry."""
        now_box = [1_000.0]
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=1_000,
                global_budget_micros=1_000,
                window_seconds=100.0,
            ),
            clock=lambda: now_box[0],
        )

        # Call 1 reserves 1000 at t=1000.0; before exit, wall/custom clock steps back to t=0.0.
        try:
            with shield.guard_call("t1", 1_000) as settle:
                now_box[0] = 0.0
                settle(1_000)
        except (RuntimeError, ValueError):
            # Explicitly rejecting backward clock movement is also acceptable.
            return

        # Clock recovers to t=1000.1 (only 0.1s elapsed since Call 1 started!).
        # Tenant has already spent 1000/1000 in this window; another 1000-micro call MUST be blocked.
        now_box[0] = 1_000.1
        with self.assertRaises((BudgetExceededError, RuntimeError, ValueError)):
            with shield.guard_call("t1", 1_000) as settle:
                settle(1_000)

    def test_ephemeral_tenant_flood_does_not_exhaust_memory(self) -> None:
        """Rejected ephemeral tenants & expired idle tenants must not leak unbounded dict entries."""
        now_box = [0.0]
        shield = WalletShield(
            ShieldConfig(
                tenant_budget_micros=100,
                global_budget_micros=100,
                window_seconds=10.0,
                max_requests_per_window=100,
                max_in_flight_per_tenant=4,
            ),
            clock=lambda: now_box[0],
        )

        # Phase 1: Exhaust global budget, then flood 1,000 unique spoofed tenant IDs.
        with shield.guard_call("anchor-tenant", 100) as settle:
            settle(100)

        for i in range(1_000):
            with self.assertRaises(BudgetExceededError):
                with shield.guard_call(f"rejected-ephemeral-{i}", 10):
                    pass

        self.assertLessEqual(
            len(shield._tenant_ledgers),
            5,
            "Rejected calls must not allocate permanent ledger deques for nonexistent tenants.",
        )
        self.assertLessEqual(
            len(shield._tenant_requests),
            5,
            "Rejected calls must not allocate permanent request deques for nonexistent tenants.",
        )

        # Phase 2: 500 ephemeral tenants make 1 micro call each across rotating windows, then expire.
        for batch in range(5):
            now_box[0] = 100.0 + batch * 20.0
            for j in range(100):
                tid = f"transient-{batch}-{j}"
                with shield.guard_call(tid, 1) as settle:
                    settle(1)

        # Advance well past all prior windows; trigger housekeeping via a fresh request.
        now_box[0] = 500.0
        with shield.guard_call("fresh-tenant", 1) as settle:
            settle(1)

        self.assertLessEqual(len(shield._tenant_ledgers), 10)
        self.assertLessEqual(len(shield._tenant_requests), 10)
        self.assertLessEqual(len(shield._in_flight), 10)
        self.assertLessEqual(len(shield._reserved_tenant), 10)


class RedTeamPolicyAndLoopTests(unittest.TestCase):
    """Token forgery, signature malleability, non-ASCII confusion, type confusion & delimiter collision."""

    def test_token_forgery_tampering_replay_and_revocation(self) -> None:
        now_box = [1_000_000.0]
        engine = PolicyEngine(SIGNING_KEY, clock=lambda: now_box[0])
        other_engine = PolicyEngine(ALT_SIGNING_KEY, clock=lambda: now_box[0])

        wrong_key_tok = other_engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"tools:read"},
            ttl_seconds=60,
            token_id="jti-wrong-key",
        )
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=wrong_key_tok,
                expected_tenant_id="tenant-a",
                required_scope="tools:read",
            )

        valid_tok = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"tools:read"},
            ttl_seconds=60,
            token_id="jti-valid-1",
        )
        payload_b64, sig_b64 = valid_tok.split(".")

        # Tamper payload (escalate scope) while keeping original signature
        escalated_raw = json.dumps(
            {
                "sub": "agent-1",
                "tid": "tenant-a",
                "scp": ["tools:admin", "tools:read"],
                "iat": 1_000_000,
                "exp": 1_000_060,
                "jti": "jti-valid-1",
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        tampered_payload = base64.urlsafe_b64encode(escalated_raw).rstrip(b"=").decode("ascii")
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=f"{tampered_payload}.{sig_b64}",
                expected_tenant_id="tenant-a",
                required_scope="tools:admin",
            )

        # Empty signature / malformed envelopes
        for bad_tok in [f"{payload_b64}.", f".{sig_b64}", f"{valid_tok}.extra"]:
            with self.assertRaises(AuthorizationError):
                engine.authorize(
                    token=bad_tok,
                    expected_tenant_id="tenant-a",
                    required_scope="tools:read",
                )

        # Cross-tenant replay
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=valid_tok,
                expected_tenant_id="tenant-b",
                required_scope="tools:read",
            )

        # Revocation enforcement
        engine.revoke_token("jti-valid-1")
        with self.assertRaises(AuthorizationError):
            engine.authorize(
                token=valid_tok,
                expected_tenant_id="tenant-a",
                required_scope="tools:read",
            )

    def test_signature_padding_garbage_and_unused_bit_malleability_rejected(self) -> None:
        """Malleable signature variants (added '=', injected '$', or flipped trailing padding bits) must fail."""
        engine = PolicyEngine(SIGNING_KEY, clock=lambda: 1_000_000.0)
        tok = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-a",
            scopes={"tools:read"},
            ttl_seconds=60,
            token_id="jti-malleable",
        )
        payload_b64, sig_b64 = tok.split(".")

        # 32-byte digest -> 43 base64url chars (258 bits -> last 2 bits of 43rd char are unused padding bits).
        last_idx = BASE64URL_ALPHABET.index(sig_b64[-1])
        flipped_last_char = BASE64URL_ALPHABET[last_idx ^ 1]
        bit_malleated_tok = f"{payload_b64}.{sig_b64[:-1]}{flipped_last_char}"

        malleable_variants = [
            f"{tok}=",
            f"{tok}==",
            f"{tok}$$$$",
            f"{payload_b64}. {sig_b64} ",
            bit_malleated_tok,
        ]
        for idx, variant in enumerate(malleable_variants):
            with self.subTest(idx=idx, variant=variant):
                self.assertNotEqual(variant, tok)
                with self.assertRaises(
                    AuthorizationError,
                    msg=f"Malleable token variant unexpectedly accepted: {variant!r}",
                ):
                    engine.authorize(
                        token=variant,
                        expected_tenant_id="tenant-a",
                        required_scope="tools:read",
                    )

    def test_non_ascii_confusion_never_leaks_unhandled_exceptions(self) -> None:
        """Non-ASCII tokens or tenant IDs must not crash authorize() with UnicodeEncodeError or TypeError."""
        engine = PolicyEngine(SIGNING_KEY, clock=lambda: 1_000_000.0)
        ascii_tok = engine.mint_scoped_token(
            subject="agent-1",
            tenant_id="tenant-ascii",
            scopes={"tools:read"},
            ttl_seconds=60,
            token_id="jti-ascii",
        )

        # Non-ASCII payload/signature characters in raw token must raise AuthorizationError, not UnicodeEncodeError.
        for raw_non_ascii_token in ["é.aaaa", "aaaa.é", "αβγ.δεζ"]:
            with self.subTest(raw_token=raw_non_ascii_token):
                with self.assertRaises(AuthorizationError):
                    engine.authorize(
                        token=raw_non_ascii_token,
                        expected_tenant_id="tenant-ascii",
                        required_scope="tools:read",
                    )

        # Non-ASCII expected_tenant_id against ASCII token must raise AuthorizationError, not TypeError.
        with self.subTest(case="non_ascii_expected_tenant_against_ascii_token"):
            with self.assertRaises(AuthorizationError):
                engine.authorize(
                    token=ascii_tok,
                    expected_tenant_id="tenant-α",
                    required_scope="tools:read",
                )

        # Minting & authorizing a legitimate UTF-8 tenant_id must work consistently, never TypeError.
        with self.subTest(case="utf8_tenant_roundtrip_and_isolation"):
            utf8_tok = engine.mint_scoped_token(
                subject="agent-utf8",
                tenant_id="tenant-α",
                scopes={"tools:read"},
                ttl_seconds=60,
                token_id="jti-utf8",
            )
            claims = engine.authorize(
                token=utf8_tok,
                expected_tenant_id="tenant-α",
                required_scope="tools:read",
            )
            self.assertEqual(claims.tenant_id, "tenant-α")
            with self.assertRaises(AuthorizationError):
                engine.authorize(
                    token=utf8_tok,
                    expected_tenant_id="tenant-β",
                    required_scope="tools:read",
                )

    def test_type_confusion_payloads_ttl_bounds_and_mint_validation(self) -> None:
        """Reject bool/string claim confusion, over-TTL tokens, wildcard claims, and string-exploded scopes."""
        now = 1_000_000
        engine = PolicyEngine(SIGNING_KEY, clock=lambda: float(now))

        bad_signed_payloads: dict[str, object] = {
            "exp_bool_true": {"jti": "j1", "sub": "u", "tid": "t1", "iat": now, "exp": True, "scp": ["admin"]},
            "iat_bool_false": {"jti": "j2", "sub": "u", "tid": "t1", "iat": False, "exp": now + 60, "scp": ["admin"]},
            "scp_str_admin": {"jti": "j3", "sub": "u", "tid": "t1", "iat": now, "exp": now + 60, "scp": "admin"},
            "over_max_ttl": {"jti": "j4", "sub": "u", "tid": "t1", "iat": now, "exp": now + 86_400, "scp": ["admin"]},
            "empty_jti": {"jti": "", "sub": "u", "tid": "t1", "iat": now, "exp": now + 60, "scp": ["admin"]},
            "empty_sub": {"jti": "j6", "sub": "", "tid": "t1", "iat": now, "exp": now + 60, "scp": ["admin"]},
            "wildcard_scp": {"jti": "j7", "sub": "u", "tid": "t1", "iat": now, "exp": now + 60, "scp": ["*"]},
        }
        for label, payload in bad_signed_payloads.items():
            with self.subTest(payload_case=label):
                forged = _forge_signed_token(SIGNING_KEY, payload)
                with self.assertRaises(
                    AuthorizationError,
                    msg=f"Invalid payload ({label}) unexpectedly passed authorize(): {payload!r}",
                ):
                    engine.authorize(token=forged, expected_tenant_id="t1", required_scope="admin")

        with self.subTest(case="non_string_token_input"):
            with self.assertRaises(AuthorizationError):
                engine.authorize(token=12345, expected_tenant_id="t1", required_scope="admin")  # type: ignore[arg-type]

        with self.subTest(case="mint_str_scopes_explosion"):
            with self.assertRaises((ValueError, TypeError)):
                engine.mint_scoped_token(
                    subject="u",
                    tenant_id="t1",
                    scopes="admin",  # type: ignore[arg-type]
                    ttl_seconds=60,
                    token_id="j-str-scope",
                )

        for bad_ttl in [True, False, float("nan"), 60.5]:
            with self.subTest(bad_ttl=repr(bad_ttl)):
                with self.assertRaises((ValueError, TypeError)):
                    engine.mint_scoped_token(
                        subject="u",
                        tenant_id="t1",
                        scopes={"tools:read"},
                        ttl_seconds=bad_ttl,  # type: ignore[arg-type]
                        token_id="j-bad-ttl",
                    )

    def test_bounded_agent_loop_delimiter_type_and_thread_collisions(self) -> None:
        """Distinct (tool_name, canonical_args) pairs with embedded '\\x00' or ':' must never collide."""
        with self.subTest(case="null_and_colon_delimiter_collision"):
            loop = BoundedAgentLoop(max_steps=10, max_identical_actions=1)
            step1 = loop.record_step("search\x00alpha", "beta")
            step2 = loop.record_step("search", "alpha\x00beta")
            step3 = loop.record_step("search:alpha", "beta")
            step4 = loop.record_step("search", "alpha:beta")
            self.assertEqual((step1, step2, step3, step4), (1, 2, 3, 4))

        with self.subTest(case="non_string_arg_rejection"):
            type_loop = BoundedAgentLoop(max_steps=10, max_identical_actions=2)
            with self.assertRaises((TypeError, ValueError)):
                type_loop.record_step(None, "{}")  # type: ignore[arg-type]
            with self.assertRaises((TypeError, ValueError)):
                type_loop.record_step("search", 123)  # type: ignore[arg-type]

        with self.subTest(case="40_thread_max_steps_race"):
            shared_loop = BoundedAgentLoop(max_steps=10, max_identical_actions=10)
            barrier = threading.Barrier(40)
            allowed_steps: list[int] = []
            tripped = 0
            lock = threading.Lock()

            def worker(i: int) -> None:
                nonlocal tripped
                barrier.wait(timeout=5.0)
                try:
                    s = shared_loop.record_step(f"tool_{i}", "{}")
                    with lock:
                        allowed_steps.append(s)
                except RunawayLoopError:
                    with lock:
                        tripped += 1

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(sorted(allowed_steps), list(range(1, 11)))
            self.assertEqual(tripped, 30)


class RedTeamPolicyGateBypassTests(unittest.TestCase):
    """AST static gate bypasses against scripts/policy_gate.py."""

    def _scan_snippet(self, code: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "suspect.py"
            target.write_text(code, encoding="utf-8")
            return [v.rule for v in scan_paths([target])]

    def test_aliased_module_imports_blocked(self) -> None:
        snippets = {
            "aliased_os_system": 'import os as o\no.system("id")\n',
            "aliased_os_popen": 'import os as o\no.popen("id")\n',
            "aliased_hashlib_md5": 'import hashlib as h\nh.md5(b"x")\n',
            "aliased_pickle_loads": 'import pickle as p\np.loads(b"x")\n',
            "c_pickle_loads": 'import _pickle as cp\ncp.loads(b"x")\n',
        }
        for label, snippet in snippets.items():
            with self.subTest(bypass=label):
                rules = self._scan_snippet(snippet)
                self.assertTrue(rules, msg=f"Policy gate bypassed via {label}: {snippet!r}")

    def test_from_imports_and_aliased_symbols_blocked(self) -> None:
        snippets = {
            "from_os_system": 'from os import system\nsystem("id")\n',
            "from_hashlib_md5": 'from hashlib import md5\nmd5(b"x")\n',
            "from_hashlib_sha1_alias": 'from hashlib import sha1 as s1\ns1(b"x")\n',
            "from_pickle_loads": 'from pickle import loads\nloads(b"x")\n',
            "from_subprocess_shell_true": 'from subprocess import run\nrun("id", shell=True)\n',
        }
        for label, snippet in snippets.items():
            with self.subTest(bypass=label):
                rules = self._scan_snippet(snippet)
                self.assertTrue(rules, msg=f"Policy gate bypassed via {label}: {snippet!r}")

    def test_dynamic_import_reflection_and_builtins_bypass_blocked(self) -> None:
        snippets = {
            "dunder_import_os": '__import__("os").system("id")\n',
            "importlib_os": 'import importlib\nimportlib.import_module("os").system("id")\n',
            "getattr_os_system": 'import os\ngetattr(os, "system")("id")\n',
            "builtins_eval": 'import builtins\nbuiltins.eval("1 + 1")\n',
            "dunder_builtins_exec": '__builtins__.exec("x = 1")\n',
        }
        for label, snippet in snippets.items():
            with self.subTest(bypass=label):
                rules = self._scan_snippet(snippet)
                self.assertTrue(rules, msg=f"Policy gate bypassed via {label}: {snippet!r}")

    def test_yaml_load_without_safeloader_and_hashlib_new_blocked(self) -> None:
        unsafe_snippets = {
            "yaml_load_default": 'import yaml\nyaml.load("a: 1")\n',
            "yaml_load_unsafe_loader": 'import yaml\nyaml.load("a: 1", Loader=yaml.Loader)\n',
            "yaml_unsafe_load": 'import yaml\nyaml.unsafe_load("a: 1")\n',
            "from_yaml_load": 'from yaml import load\nload("a: 1")\n',
            "hashlib_new_md5": 'import hashlib\nhashlib.new("md5", b"x")\n',
        }
        for label, snippet in unsafe_snippets.items():
            with self.subTest(bypass=label):
                rules = self._scan_snippet(snippet)
                self.assertTrue(rules, msg=f"Policy gate bypassed via {label}: {snippet!r}")

        # Safe YAML loaders must remain allowed so the gate does not break safe code.
        safe_yaml = (
            'import yaml\n'
            'yaml.safe_load("a: 1")\n'
            'yaml.load("a: 1", Loader=yaml.SafeLoader)\n'
        )
        self.assertEqual(self._scan_snippet(safe_yaml), [])


if __name__ == "__main__":
    unittest.main()
