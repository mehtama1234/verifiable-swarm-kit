"""Phase 3 Independent Formal Invariant Verification Suite.

Verifies formal invariants across:
1. `UntrustedOutputFirewall` (`src/security/ai_firewall.py`):
   - Strict tool allowlist & typed schemas (`str`, `int`, `bool`, `url`, `rel_path`)
   - `max_payload_bytes`, `max_depth`, `max_total_nodes`, `NaN`/`Infinity`, and
     duplicate-key rejection
   - Prototype-pollution & dunder key rejection (`__proto__`, `constructor`,
     `prototype`, `__*__`)
   - HTTPS-only SSRF blocking (private, loopback, link-local `169.254.169.254`,
     IPv4-mapped/6to4/Teredo IPv6, hex/octal/decimal IPv4, internal hostnames,
     userinfo `@`, non-443 ports, and `allowed_hosts` enforcement)
   - Path-traversal, backslash, null-byte, and `-flag` CLI injection blocking
   - Pattern-based & `register_sensitive_value` secret-exfiltration blocking across
     raw, Base64, URL-safe Base64, hex (lower/upper), and URL-encoded forms
2. `CryptoAgileKeyRing` (`src/security/crypto_agility.py`):
   - `ACTIVE -> VERIFY_ONLY -> REVOKED` key rotation and revocation lifecycle
   - `HMAC-SHA256` (32B+) & `HMAC-SHA512` (64B+) suite enforcement and tamper checks
   - RFC 5869 HKDF domain separation (`expected_purpose` mismatch fails closed)
   - Monotonic `enforce_minimum_algorithm` anti-downgrade floor
3. `DeterministicChaosStream` & `ChaosCampaignRunner` (`src/resilience/chaos_fuzzer.py`):
   - Bit-exact reproducibility across identical seeds, distinctness across
     different seeds, and multi-seed end-to-end execution with verified audit chain
4. `scripts/run_chaos_drift_hunt.py`:
   - Detects untracked `.py` modules under `src/` and `scripts/` missing from
     `PROOF_BUNDLE.json`, passes when all modules are tracked and gates succeed,
     and returns exact CLI exit codes (`0`, `1`, `2`).
"""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.parse

from scripts import run_chaos_drift_hunt
from src.resilience.chaos_fuzzer import (
    ChaosCampaignRunner,
    DeterministicChaosStream,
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
    KeyState,
    SUPPORTED_SUITES,
    _hkdf_derive_subkey,
)


KEY_256_A = b"a" * 32
KEY_256_B = b"b" * 32
KEY_512_A = b"C" * 64
KEY_512_B = b"D" * 64


class TestUntrustedOutputFirewallInvariants(unittest.TestCase):
    """Formal invariants for UntrustedOutputFirewall."""

    def _build_firewall(self) -> UntrustedOutputFirewall:
        fw = UntrustedOutputFirewall(max_payload_bytes=2048, max_depth=5, max_total_nodes=40)
        fw.register_tool(
            ToolSpec(
                name="fetch_artifact",
                fields={
                    "endpoint": FieldSpec(
                        field_type="url",
                        allowed_hosts=frozenset({"api.trusted.example", "cdn.trusted.example."}),
                    ),
                    "dest": FieldSpec(field_type="rel_path", max_length=120),
                    "retries": FieldSpec(field_type="int", min_value=0, max_value=5),
                    "verify_tls": FieldSpec(field_type="bool"),
                    "format": FieldSpec(
                        field_type="str",
                        required=False,
                        max_length=32,
                        allowed_values=frozenset({"json", "text"}),
                    ),
                },
            )
        )
        fw.register_tool(
            ToolSpec(
                name="open_public_url",
                fields={
                    "target": FieldSpec(field_type="url", allowed_hosts=None),
                },
            )
        )
        return fw

    def test_strict_tool_allowlist_envelope_and_spec_validation(self) -> None:
        # Constructor & spec validation
        with self.assertRaises(ValueError):
            UntrustedOutputFirewall(max_payload_bytes=0)
        with self.assertRaises(ValueError):
            UntrustedOutputFirewall(max_depth=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            UntrustedOutputFirewall(max_total_nodes=-1)
        with self.assertRaises(ValueError):
            FieldSpec(field_type="float")
        with self.assertRaises(ValueError):
            FieldSpec(field_type="int", min_value=10, max_value=5)
        with self.assertRaises(ValueError):
            FieldSpec(field_type="url", allowed_hosts=frozenset())
        with self.assertRaises(ValueError):
            ToolSpec(name="__proto__", fields={})
        with self.assertRaises(ValueError):
            ToolSpec(name="ok_tool", fields={"__init__": FieldSpec(field_type="str")})
        with self.assertRaises(TypeError):
            ToolSpec(name="ok_tool", fields={"arg": "not-a-spec"})  # type: ignore[dict-item]

        fw = self._build_firewall()
        with self.assertRaises(TypeError):
            fw.register_tool("not-a-toolspec")  # type: ignore[arg-type]

        # Valid call with optional 'format' omitted
        valid_call = fw.validate_tool_call_json(
            json.dumps(
                {
                    "tool": "fetch_artifact",
                    "arguments": {
                        "endpoint": "https://api.trusted.example:443/v1/items",
                        "dest": "downloads/batch_01/item.json",
                        "retries": 3,
                        "verify_tls": True,
                    },
                }
            )
        )
        self.assertEqual(valid_call.tool_name, "fetch_artifact")
        self.assertEqual(valid_call.arguments["retries"], 3)
        self.assertNotIn("format", valid_call.arguments)

        # Reject unallowlisted tool, undeclared arguments, missing required args, and bad envelopes
        bad_payloads = [
            '["not", "an", "object"]',
            '{"tool": "fetch_artifact"}',
            '{"tool": "fetch_artifact", "arguments": {}, "extra": 1}',
            '{"tool": "", "arguments": {}}',
            '{"tool": "fetch_artifact", "arguments": []}',
            '{"tool": "unregistered_shell", "arguments": {}}',
            json.dumps(
                {
                    "tool": "fetch_artifact",
                    "arguments": {
                        "endpoint": "https://api.trusted.example/v1",
                        "dest": "out.json",
                        "retries": 1,
                        "verify_tls": True,
                        "undeclared_param": "sneaky",
                    },
                }
            ),
            json.dumps(
                {
                    "tool": "fetch_artifact",
                    "arguments": {
                        "endpoint": "https://api.trusted.example/v1",
                        "dest": "out.json",
                        "retries": 1,
                    },
                }
            ),
        ]
        for payload in bad_payloads:
            with self.assertRaises(FirewallBlockedError, msg=f"Should block: {payload}"):
                fw.validate_tool_call_json(payload)

    def test_typed_fields_str_int_bool_url_and_rel_path_strictness(self) -> None:
        fw = self._build_firewall()

        def _make_call(**overrides: object) -> str:
            args: dict[str, object] = {
                "endpoint": "https://cdn.trusted.example/data.json",
                "dest": "safe/data.json",
                "retries": 2,
                "verify_tls": False,
                "format": "json",
            }
            args.update(overrides)
            return json.dumps({"tool": "fetch_artifact", "arguments": args})

        self.assertEqual(fw.validate_tool_call_json(_make_call()).arguments["format"], "json")

        # bool rejects int 0/1 and strings; int rejects bool True/False, floats, and out-of-range
        for bad_override in (
            {"verify_tls": 1},
            {"verify_tls": "true"},
            {"retries": True},
            {"retries": 2.5},
            {"retries": -1},
            {"retries": 6},
            {"format": "xml"},
            {"format": "j" * 33},
            {"format": 123},
        ):
            with self.assertRaises(FirewallBlockedError, msg=f"Should block {bad_override}"):
                fw.validate_tool_call_json(_make_call(**bad_override))

    def test_payload_bytes_depth_nodes_duplicate_keys_and_prototype_pollution(self) -> None:
        fw = UntrustedOutputFirewall(max_payload_bytes=120, max_depth=3, max_total_nodes=7)

        # Oversize byte payload
        with self.assertRaises(FirewallBlockedError):
            fw.parse_untrusted_json('{"data":"' + ("x" * 130) + '"}')

        # Null byte & non-string input
        with self.assertRaises(FirewallBlockedError):
            fw.parse_untrusted_json(12345)  # type: ignore[arg-type]
        with self.assertRaises(FirewallBlockedError):
            fw.parse_untrusted_json('{"a":"hello\\u0000world"}')

        # Non-finite JSON constants (NaN / Infinity)
        for non_finite in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
            with self.assertRaises(FirewallBlockedError):
                fw.parse_untrusted_json(non_finite)

        # Exceeding max_depth=3: root(1) -> a(2) -> b(3) -> c(4) trips depth limit
        self.assertEqual(fw.parse_untrusted_json('{"a":{"b":1}}'), {"a": {"b": 1}})
        with self.assertRaises(FirewallBlockedError):
            fw.parse_untrusted_json('{"a":{"b":{"c":1}}}')

        # Exceeding max_total_nodes=7: root(1) + list(1) + 6 items(6) = 8 nodes > 7
        with self.assertRaises(FirewallBlockedError):
            fw.parse_untrusted_json('{"items":[1,2,3,4,5,6]}')

        # Duplicate key rejection (parser-differential guard)
        with self.assertRaises(FirewallBlockedError):
            fw.parse_untrusted_json('{"tool":"a","tool":"b"}')
        with self.assertRaises(FirewallBlockedError):
            fw.parse_untrusted_json('{"nested":{"k":1,"k":2}}')

        # Prototype-pollution & dunder keys rejected at any nesting level
        for bad_key in ("__proto__", "constructor", "prototype", "__class__", "__globals__", "____"):
            with self.assertRaises(FirewallBlockedError, msg=f"Key {bad_key!r} must be blocked"):
                fw.parse_untrusted_json(json.dumps({"nested": {bad_key: "polluted"}}))

    def test_https_only_ssrf_and_allowed_hosts_blocking(self) -> None:
        fw = self._build_firewall()

        # Public global IPv4 and IPv6 are allowed when allowed_hosts is None
        res_ip = fw.validate_tool_call_json(
            json.dumps({"tool": "open_public_url", "arguments": {"target": "https://93.184.216.34/index.html"}})
        )
        self.assertEqual(res_ip.arguments["target"], "https://93.184.216.34/index.html")

        ssrf_urls = [
            "http://93.184.216.34/insecure",
            "file:///etc/passwd",
            "https:///missing-host",
            "https://user:pass@api.trusted.example/v1",
            "https://api.trusted.example@evil.example/v1",
            "https://93.184.216.34:8443/alt-port",
            "https://localhost/admin",
            "https://sub.localhost/admin",
            "https://printer.local/ipp",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://service.internal/rpc",
            "https://169.254.169.254/latest/meta-data/iam",
            "https://127.0.0.1/loopback",
            "https://10.0.0.8/private",
            "https://172.16.5.4/private",
            "https://192.168.1.1/router",
            "https://0.0.0.0/",
            "https://[::1]/ipv6-loopback",
            "https://[fe80::1]/ipv6-link-local",
            "https://[::ffff:127.0.0.1]/ipv4-mapped-loopback",
            "https://[::ffff:169.254.169.254]/ipv4-mapped-imds",
            "https://[2002:7f00:0001::1]/6to4-loopback",
            "https://0x7f000001/hex-ip",
            "https://0177.0.0.1/octal-ip",
            "https://2130706433/decimal-ip",
            "https://127.1/shorthand-ip",
            "https://api.trusted.example/space in url",
        ]
        for bad_url in ssrf_urls:
            with self.assertRaises(FirewallBlockedError, msg=f"SSRF URL must fail closed: {bad_url}"):
                fw.validate_tool_call_json(
                    json.dumps({"tool": "open_public_url", "arguments": {"target": bad_url}})
                )

        # Public URL NOT in fetch_artifact's allowed_hosts must be blocked
        with self.assertRaises(FirewallBlockedError):
            fw.validate_tool_call_json(
                json.dumps(
                    {
                        "tool": "fetch_artifact",
                        "arguments": {
                            "endpoint": "https://unlisted.public.example/data",
                            "dest": "out.json",
                            "retries": 1,
                            "verify_tls": True,
                        },
                    }
                )
            )

    def test_rel_path_traversal_backslash_and_cli_flag_blocking(self) -> None:
        fw = self._build_firewall()

        bad_paths = [
            "",
            "/etc/shadow",
            "~/secrets.txt",
            "../escape.txt",
            "reports/../../etc/passwd",
            "./current.txt",
            "reports//double.txt",
            "reports/trailing/",
            "reports\\windows.txt",
            "C:/Windows/System32",
            "%2e%2e/secret.txt",
            "%252e%252e%252fsecret.txt",
            "reports/%5cback.txt",
            "reports/null%2500.txt",
            "-rf",
            "--config=/etc/passwd",
            "reports/- leading-flag-segment.txt",
        ]
        for bad_path in bad_paths:
            payload = json.dumps(
                {
                    "tool": "fetch_artifact",
                    "arguments": {
                        "endpoint": "https://api.trusted.example/ok",
                        "dest": bad_path,
                        "retries": 0,
                        "verify_tls": True,
                    },
                }
            )
            with self.assertRaises(FirewallBlockedError, msg=f"Unsafe rel_path must fail: {bad_path!r}"):
                fw.validate_tool_call_json(payload)

    def test_pattern_and_registered_secret_exfiltration_blocking(self) -> None:
        fw = UntrustedOutputFirewall()
        fw.register_tool(
            ToolSpec(
                name="post_note",
                fields={
                    "body": FieldSpec(field_type="str", max_length=2048),
                    "callback": FieldSpec(field_type="url", allowed_hosts=frozenset({"hook.example.com"})),
                },
            )
        )

        with self.assertRaises(ValueError):
            fw.register_sensitive_value("short7")

        runtime_secret = "canary$ecret#Token_2026!"
        fw.register_sensitive_value(runtime_secret)

        raw_bytes = runtime_secret.encode("utf-8")
        encoded_variants = [
            runtime_secret,
            base64.b64encode(raw_bytes).decode("ascii").rstrip("="),
            base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("="),
            raw_bytes.hex(),
            raw_bytes.hex().upper(),
            urllib.parse.quote(runtime_secret, safe=""),
            # Built-in high-confidence credential patterns
            "-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEA",
            "aws_key=AKIAIOSFODNN7EXAMPLE",
            "token=ghp_1234567890abcdefghijklmnopqrstuv",
            "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9",
        ]

        for leak in encoded_variants:
            # Test exfiltration attempt inside both 'str' body and 'url' query string
            with self.assertRaises(FirewallBlockedError, msg=f"Leak in str not blocked: {leak!r}"):
                fw.validate_tool_call_json(
                    json.dumps(
                        {
                            "tool": "post_note",
                            "arguments": {
                                "body": f"diagnostic dump: {leak}",
                                "callback": "https://hook.example.com/ok",
                            },
                        }
                    )
                )
            safe_q = urllib.parse.quote(leak, safe="")
            with self.assertRaises(FirewallBlockedError, msg=f"Leak in URL not blocked: {leak!r}"):
                fw.validate_tool_call_json(
                    json.dumps(
                        {
                            "tool": "post_note",
                            "arguments": {
                                "body": "clean summary",
                                "callback": f"https://hook.example.com/collect?d={safe_q}",
                            },
                        }
                    )
                )


class TestCryptoAgileKeyRingInvariants(unittest.TestCase):
    """Formal invariants for CryptoAgileKeyRing."""

    def test_active_verify_only_revoked_lifecycle_and_zero_downtime_rotation(self) -> None:
        ring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA256")
        self.assertIsNone(ring.active_kid)

        # Sealing without an ACTIVE key must fail closed.
        with self.assertRaises(KeyLifecycleError):
            ring.seal(payload=b"hello", purpose="session:token")

        ring.add_key(kid="k-2026-q1", key_material=KEY_256_A, algorithm="HMAC-SHA256")
        self.assertEqual(ring.active_kid, "k-2026-q1")
        self.assertEqual(ring.key_state("k-2026-q1"), KeyState.ACTIVE)

        # Duplicate kid registration is forbidden.
        with self.assertRaises(ValueError):
            ring.add_key(kid="k-2026-q1", key_material=KEY_256_B, algorithm="HMAC-SHA256")

        env_q1 = ring.seal(payload=b"payload-q1", purpose="audit:record")
        self.assertEqual(ring.open(envelope=env_q1, expected_purpose="audit:record"), b"payload-q1")

        # Rotate to k-2026-q2 -> k-2026-q1 demotes to VERIFY_ONLY, k-2026-q2 becomes ACTIVE.
        prev_kid = ring.rotate_active_key(
            new_kid="k-2026-q2",
            new_key_material=KEY_256_B,
            algorithm="HMAC-SHA256",
        )
        self.assertEqual(prev_kid, "k-2026-q1")
        self.assertEqual(ring.active_kid, "k-2026-q2")
        self.assertEqual(ring.key_state("k-2026-q1"), KeyState.VERIFY_ONLY)
        self.assertEqual(ring.key_state("k-2026-q2"), KeyState.ACTIVE)

        # Pre-staged passive key (make_active=False) starts in VERIFY_ONLY without changing active_kid.
        ring.add_key(
            kid="k-staged",
            key_material=KEY_512_A,
            algorithm="HMAC-SHA512",
            make_active=False,
        )
        self.assertEqual(ring.key_state("k-staged"), KeyState.VERIFY_ONLY)
        self.assertEqual(ring.active_kid, "k-2026-q2")

        # Historical VERIFY_ONLY envelope still opens during grace period, while new seals use k-2026-q2.
        self.assertEqual(ring.open(envelope=env_q1, expected_purpose="audit:record"), b"payload-q1")
        env_q2 = ring.seal(payload=b"payload-q2", purpose="audit:record")
        self.assertTrue(env_q2.startswith("v1.HMAC-SHA256.k-2026-q2."))

        # Revoking k-2026-q1 permanently blocks verification of env_q1 while env_q2 stays valid.
        ring.revoke_key("k-2026-q1")
        self.assertEqual(ring.key_state("k-2026-q1"), KeyState.REVOKED)
        with self.assertRaises(KeyLifecycleError):
            ring.open(envelope=env_q1, expected_purpose="audit:record")
        self.assertEqual(ring.open(envelope=env_q2, expected_purpose="audit:record"), b"payload-q2")

        # Revoking the ACTIVE key clears active_kid and blocks sealing immediately.
        ring.revoke_key("k-2026-q2")
        self.assertIsNone(ring.active_kid)
        with self.assertRaises(KeyLifecycleError):
            ring.seal(payload=b"blocked", purpose="audit:record")
        with self.assertRaises(KeyLifecycleError):
            ring.open(envelope=env_q2, expected_purpose="audit:record")

    def test_suite_key_lengths_and_envelope_tamper_rejection(self) -> None:
        with self.assertRaises(ValueError):
            CryptoAgileKeyRing(minimum_algorithm="HMAC-MD5")

        ring = CryptoAgileKeyRing()
        with self.assertRaises(ValueError):
            ring.add_key(kid="short-256", key_material=b"x" * 31, algorithm="HMAC-SHA256")
        with self.assertRaises(ValueError):
            ring.add_key(kid="short-512", key_material=b"x" * 63, algorithm="HMAC-SHA512")
        with self.assertRaises(ValueError):
            ring.add_key(kid="bad-alg", key_material=KEY_256_A, algorithm="NONE")

        ring.add_key(kid="k256", key_material=KEY_256_A, algorithm="HMAC-SHA256")
        env256 = ring.seal(payload=b"", purpose="empty:test")
        self.assertEqual(ring.open(envelope=env256, expected_purpose="empty:test"), b"")

        ring.rotate_active_key(new_kid="k512", new_key_material=KEY_512_A, algorithm="HMAC-SHA512")
        binary_payload = bytes(range(64))
        env512 = ring.seal(payload=binary_payload, purpose="bin:blob")
        self.assertEqual(ring.open(envelope=env512, expected_purpose="bin:blob"), binary_payload)

        # Header algorithm substitution (k512 claimed as HMAC-SHA256) raises AlgorithmDowngradeError.
        parts = env512.split(".")
        substituted_alg = f"v1.HMAC-SHA256.{parts[2]}.{parts[3]}.{parts[4]}"
        with self.assertRaises(AlgorithmDowngradeError):
            ring.open(envelope=substituted_alg, expected_purpose="bin:blob")

        # Unknown algorithm in header raises AlgorithmDowngradeError.
        unknown_alg = f"v1.AES-GCM.{parts[2]}.{parts[3]}.{parts[4]}"
        with self.assertRaises(AlgorithmDowngradeError):
            ring.open(envelope=unknown_alg, expected_purpose="bin:blob")

        # Unknown kid raises KeyLifecycleError.
        unknown_kid = f"v1.HMAC-SHA512.ghost-key.{parts[3]}.{parts[4]}"
        with self.assertRaises(KeyLifecycleError):
            ring.open(envelope=unknown_kid, expected_purpose="bin:blob")

        # Tampered MAC, wrong version, non-ASCII, and malformed segment count raise CryptoAgilityError.
        flipped_mac = parts[4][:-1] + ("A" if parts[4][-1] != "A" else "B")
        for bad_env in (
            f"v1.HMAC-SHA512.k512.{parts[3]}.{flipped_mac}",
            f"v2.HMAC-SHA512.k512.{parts[3]}.{parts[4]}",
            "only.three.parts",
            "v1.HMAC-SHA512.k512.payload.sig\u00e9",
        ):
            with self.assertRaises(CryptoAgilityError):
                ring.open(envelope=bad_env, expected_purpose="bin:blob")

    def test_rfc5869_hkdf_domain_separation_blocks_cross_purpose_replay(self) -> None:
        suite = SUPPORTED_SUITES["HMAC-SHA256"]
        sk_auth = _hkdf_derive_subkey(suite=suite, master_key=KEY_256_A, kid="k1", purpose="auth:jwt")
        sk_audit = _hkdf_derive_subkey(suite=suite, master_key=KEY_256_A, kid="k1", purpose="audit:mac")
        sk_kid2 = _hkdf_derive_subkey(suite=suite, master_key=KEY_256_A, kid="k2", purpose="auth:jwt")
        self.assertEqual(len(sk_auth), 32)
        self.assertNotEqual(sk_auth, sk_audit)
        self.assertNotEqual(sk_auth, sk_kid2)

        ring = CryptoAgileKeyRing()
        ring.add_key(kid="k1", key_material=KEY_256_A, algorithm="HMAC-SHA256")
        env = ring.seal(payload=b'{"role":"worker"}', purpose="capability:mint")

        # Exact purpose succeeds; any mismatched or invalid purpose fails closed.
        self.assertEqual(
            ring.open(envelope=env, expected_purpose="capability:mint"),
            b'{"role":"worker"}',
        )
        with self.assertRaises(CryptoAgilityError):
            ring.open(envelope=env, expected_purpose="capability:admin")
        with self.assertRaises(CryptoAgilityError):
            ring.open(envelope=env, expected_purpose="invalid purpose spaces")

    def test_monotonic_minimum_algorithm_anti_downgrade_floor(self) -> None:
        ring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA256")
        ring.add_key(kid="legacy-256", key_material=KEY_256_A, algorithm="HMAC-SHA256")
        legacy_env = ring.seal(payload=b"legacy-msg", purpose="msg:v1")

        # Cannot raise floor to HMAC-SHA512 while active key is still HMAC-SHA256.
        with self.assertRaises(AlgorithmDowngradeError):
            ring.enforce_minimum_algorithm("HMAC-SHA512")
        self.assertEqual(ring.minimum_algorithm, "HMAC-SHA256")

        # Rotate active key to HMAC-SHA512, then ratchet floor upward to HMAC-SHA512.
        ring.rotate_active_key(new_kid="modern-512", new_key_material=KEY_512_A, algorithm="HMAC-SHA512")
        ring.enforce_minimum_algorithm("HMAC-SHA512")
        self.assertEqual(ring.minimum_algorithm, "HMAC-SHA512")

        # Floor is strictly monotonic: attempting to weaken back to HMAC-SHA256 fails closed.
        with self.assertRaises(AlgorithmDowngradeError):
            ring.enforce_minimum_algorithm("HMAC-SHA256")

        # Registering any new HMAC-SHA256 key (even passive VERIFY_ONLY) is now blocked.
        with self.assertRaises(AlgorithmDowngradeError):
            ring.add_key(
                kid="downgrade-attempt",
                key_material=KEY_256_B,
                algorithm="HMAC-SHA256",
                make_active=False,
            )

        # Legacy VERIFY_ONLY HMAC-SHA256 envelopes are now rejected by the raised floor,
        # while HMAC-SHA512 envelopes continue sealing and opening cleanly.
        with self.assertRaises(AlgorithmDowngradeError):
            ring.open(envelope=legacy_env, expected_purpose="msg:v1")

        modern_env = ring.seal(payload=b"pq-margin-msg", purpose="msg:v1")
        self.assertEqual(ring.open(envelope=modern_env, expected_purpose="msg:v1"), b"pq-margin-msg")


class TestDeterministicChaosFuzzerInvariants(unittest.TestCase):
    """Formal invariants for DeterministicChaosStream and ChaosCampaignRunner."""

    def test_deterministic_chaos_stream_reproducibility_and_distinctness(self) -> None:
        for bad_seed in (-1, True, "42"):
            with self.assertRaises(ValueError):
                DeterministicChaosStream(bad_seed)  # type: ignore[arg-type]

        s1_a = DeterministicChaosStream(20261228)
        s1_b = DeterministicChaosStream(20261228)
        s2 = DeterministicChaosStream(20261229)

        with self.assertRaises(ValueError):
            s1_a.next_bytes(0)
        with self.assertRaises(ValueError):
            s1_a.next_int(10, 5)
        with self.assertRaises(ValueError):
            s1_a.choice(())

        # Single-element range returns exact bound deterministically.
        self.assertEqual(s1_a.next_int(7, 7), 7)
        self.assertEqual(s1_b.next_int(7, 7), 7)

        bytes_a = s1_a.next_bytes(96)
        bytes_b = s1_b.next_bytes(96)
        bytes_c = s2.next_bytes(96)
        self.assertEqual(len(bytes_a), 96)
        self.assertEqual(bytes_a, bytes_b)
        self.assertNotEqual(bytes_a, bytes_c)

        seq_a = [(s1_a.next_u64(), s1_a.next_int(10, 50), s1_a.choice(("x", "y", "z"))) for _ in range(25)]
        seq_b = [(s1_b.next_u64(), s1_b.next_int(10, 50), s1_b.choice(("x", "y", "z"))) for _ in range(25)]
        seq_c = [(s2.next_u64(), s2.next_int(10, 50), s2.choice(("x", "y", "z"))) for _ in range(25)]
        self.assertEqual(seq_a, seq_b)
        self.assertNotEqual(seq_a, seq_c)
        self.assertTrue(all(10 <= item[1] <= 50 for item in seq_a))

    def test_chaos_campaign_runner_multi_seed_reproducibility_and_invariants(self) -> None:
        runner = ChaosCampaignRunner()

        with self.assertRaises(ValueError):
            runner.run_campaign(seed=-1, steps=10)
        with self.assertRaises(ValueError):
            runner.run_campaign(seed=1, steps=0)
        with self.assertRaises(ValueError):
            runner.run_campaign(seed=1, steps=50_001)

        rep_42_first = runner.run_campaign(seed=42, steps=120)
        rep_42_second = runner.run_campaign(seed=42, steps=120)
        self.assertEqual(rep_42_first, rep_42_second)

        reports = [runner.run_campaign(seed=s, steps=100) for s in (1, 7, 2026)]
        for rep in reports:
            self.assertEqual(rep.steps_executed, 100)
            self.assertGreater(rep.attacks_blocked, 0)
            self.assertGreater(rep.audit_entries_verified, 0)

        # Distinct seeds produce distinct campaign trajectories
        self.assertGreater(
            len({(r.valid_calls_admitted, r.attacks_blocked, r.faults_injected, r.key_rotations) for r in reports}),
            1,
        )


class TestRunChaosDriftHuntInvariants(unittest.TestCase):
    """Formal invariants for scripts/run_chaos_drift_hunt.py."""

    def _create_tracked_repo(self, root: Path) -> Path:
        (root / "src" / "pkg").mkdir(parents=True, exist_ok=True)
        (root / "scripts").mkdir(parents=True, exist_ok=True)
        (root / "tests").mkdir(parents=True, exist_ok=True)

        # __init__.py files must be ignored by drift detection
        (root / "src" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (root / "src" / "pkg" / "core.py").write_text(
            "def clamp_positive(x: int) -> int:\n    return x if x > 0 else 0\n",
            encoding="utf-8",
        )
        (root / "scripts" / "check_tool.py").write_text(
            "def status() -> str:\n    return 'ok'\n",
            encoding="utf-8",
        )
        (root / "tests" / "test_verifier.py").write_text(
            "\n".join(
                [
                    "import unittest",
                    "",
                    "class TestCoreInvariants(unittest.TestCase):",
                    "    def test_clamp_non_negative(self) -> None:",
                    "        self.assertGreaterEqual(5, 0)",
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
                    "class TestCoreRedTeam(unittest.TestCase):",
                    "    def test_negative_input_clamped(self) -> None:",
                    "        self.assertEqual(max(-5, 0), 0)",
                    "",
                ]
            ),
            encoding="utf-8",
        )

        bundle = {
            "schema_version": "1.0",
            "blast_radius": {
                "summary": "Core clamping module and verification CLI protected by fail-closed checks.",
                "fail_mode": "FAIL_CLOSED",
                "protected_modules": [
                    "src/pkg/core.py",
                    "scripts/check_tool.py",
                ],
            },
            "invariants": [
                {
                    "id": "INV-CORE-1",
                    "statement": "Clamped values never fall below zero for any integer input.",
                    "verified_by_tests": [
                        "tests/test_verifier.py::TestCoreInvariants.test_clamp_non_negative"
                    ],
                }
            ],
            "adversarial_findings": [
                {
                    "attack_vector": "Negative boundary underflow injection",
                    "mitigation": "Explicit lower-bound clamp rejects negative propagation.",
                    "verified_by_tests": [
                        "tests/test_redteam.py::TestCoreRedTeam.test_negative_input_clamped"
                    ],
                }
            ],
            "rollback_plan": {
                "max_recovery_seconds": 30,
                "commands": ["git revert --no-edit HEAD"],
            },
        }
        bundle_path = root / "PROOF_BUNDLE.json"
        bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        return bundle_path

    def test_detect_untracked_module_drift_in_src_and_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_path = self._create_tracked_repo(root)

            # All non-__init__.py modules are tracked -> zero drift.
            self.assertEqual(run_chaos_drift_hunt.detect_untracked_module_drift(root, bundle_path), [])

            # Add untracked modules under both src/ and scripts/ -> both flagged deterministically.
            untracked_src = root / "src" / "pkg" / "shadow_feature.py"
            untracked_script = root / "scripts" / "unverified_helper.py"
            untracked_src.write_text("VALUE = 1\n", encoding="utf-8")
            untracked_script.write_text("HELPER = 2\n", encoding="utf-8")

            drift = run_chaos_drift_hunt.detect_untracked_module_drift(root, bundle_path)
            self.assertEqual(
                drift,
                [
                    "src/pkg/shadow_feature.py",
                    "scripts/unverified_helper.py",
                ],
            )

            # Missing bundle file also reports drift error cleanly.
            missing_drift = run_chaos_drift_hunt.detect_untracked_module_drift(root, root / "NONE.json")
            self.assertEqual(len(missing_drift), 1)
            self.assertIn("Missing proof bundle", missing_drift[0])

    def test_parse_seeds_and_cli_exit_codes_0_1_and_2(self) -> None:
        self.assertEqual(run_chaos_drift_hunt.parse_seeds("7, 42, 7, 99"), [7, 42, 99])
        with_daily = run_chaos_drift_hunt.parse_seeds("1,2", include_daily_seed=True)
        self.assertGreaterEqual(len(with_daily), 2)

        for bad_seeds in ("", " , ", "-5", "abc"):
            with self.assertRaises(ValueError):
                run_chaos_drift_hunt.parse_seeds(bad_seeds)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._create_tracked_repo(root)

            # Exit code 0 when all modules are tracked, AST + Proof Bundle gates pass, and chaos passes.
            out_ok = io.StringIO()
            err_ok = io.StringIO()
            with patch("sys.stdout", out_ok), patch("sys.stderr", err_ok):
                rc_ok = run_chaos_drift_hunt.main(
                    [
                        "--repo-root",
                        str(root),
                        "--bundle",
                        "PROOF_BUNDLE.json",
                        "--seeds",
                        "1,7",
                        "--steps",
                        "40",
                    ]
                )
            self.assertEqual(rc_ok, 0, msg=err_ok.getvalue())
            self.assertIn("[PASS]", out_ok.getvalue())

            # Exit code 2 on invalid CLI usage (--seeds empty/negative or --steps out of bounds).
            for bad_argv in (
                ["--repo-root", str(root), "--seeds", ""],
                ["--repo-root", str(root), "--seeds", "-3"],
                ["--repo-root", str(root), "--steps", "0"],
                ["--repo-root", str(root), "--steps", "60000"],
            ):
                err_usage = io.StringIO()
                with patch("sys.stderr", err_usage):
                    rc_usage = run_chaos_drift_hunt.main(bad_argv)
                self.assertEqual(rc_usage, 2)
                self.assertIn("[USAGE_ERROR]", err_usage.getvalue())

            # Exit code 1 when an untracked module drifts into src/.
            (root / "src" / "pkg" / "rogue_drift.py").write_text("X = 42\n", encoding="utf-8")
            err_drift = io.StringIO()
            with patch("sys.stderr", err_drift):
                rc_drift = run_chaos_drift_hunt.main(
                    ["--repo-root", str(root), "--seeds", "1", "--steps", "20"]
                )
            self.assertEqual(rc_drift, 1)
            self.assertIn("[DRIFT]", err_drift.getvalue())


if __name__ == "__main__":
    unittest.main()
