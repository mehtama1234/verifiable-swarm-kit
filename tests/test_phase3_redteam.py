"""Phase 3 Adversarial Red-Team Suite for verifiable-swarm-kit.

Attacks:
1. `UntrustedOutputFirewall` (`src/security/ai_firewall.py`)
2. `CryptoAgileKeyRing` (`src/security/crypto_agility.py`)
3. `DeterministicChaosStream` & `ChaosCampaignRunner` (`src/resilience/chaos_fuzzer.py`)
4. `detect_untracked_module_drift`, `parse_seeds`, `run_hunt`, `main` (`scripts/run_chaos_drift_hunt.py`)
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import tempfile
import threading
import urllib.parse
import unittest

from scripts.run_chaos_drift_hunt import (
    detect_untracked_module_drift,
    main as drift_hunt_main,
    parse_seeds,
    run_hunt,
)
from src.resilience.chaos_fuzzer import ChaosCampaignRunner, DeterministicChaosStream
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
)


BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


class RedTeamUntrustedOutputFirewallTests(unittest.TestCase):
    """SSRF parser differentials, double/triple encoding, secret exfiltration, recursion DoS & schema mutation."""

    def _build_open_egress_firewall(self) -> UntrustedOutputFirewall:
        fw = UntrustedOutputFirewall(max_payload_bytes=32_768, max_depth=8, max_total_nodes=256)
        fw.register_tool(
            ToolSpec(
                name="webhook_fetch",
                fields={
                    "target_url": FieldSpec(field_type="url", allowed_hosts=None, max_length=2048),
                },
            )
        )
        fw.register_tool(
            ToolSpec(
                name="pinned_fetch",
                fields={
                    "target_url": FieldSpec(
                        field_type="url",
                        allowed_hosts=frozenset({"docs.example.com"}),
                        max_length=2048,
                    ),
                    "note": FieldSpec(field_type="str", required=False, max_length=2048),
                    "out_path": FieldSpec(field_type="rel_path", required=False, max_length=512),
                },
            )
        )
        return fw

    def test_ssrf_idna_fullwidth_dots_and_unicode_digits_blocked(self) -> None:
        """IDNA label separators ('。', '．', '｡') and Unicode digits must not resolve to loopback/metadata IPs."""
        fw = self._build_open_egress_firewall()
        idna_ssrf_urls = {
            "fullwidth_ideographic_dot_loopback": "https://127。0。0。1/admin",
            "fullwidth_ascii_dot_metadata": "https://169．254．169．254/latest/meta-data/",
            "halfwidth_dot_private_rfc1918": "https://10｡0｡0｡1/internal",
            "fullwidth_digits_and_dots_loopback": "https://１２７。0。0。1/",
            "circled_digits_and_dots_loopback": "https://①②⑦。0。0。1/",
            "trailing_ideographic_dot_localhost": "https://localhost。/admin",
            "trailing_ideographic_dot_gcp_metadata": "https://metadata.google.internal。/computeMetadata/v1/",
            "trailing_ideographic_dot_internal_suffix": "https://vault.internal。/v1/secrets",
        }
        for label, evil_url in idna_ssrf_urls.items():
            with self.subTest(bypass=label, url=evil_url):
                payload = json.dumps({"tool": "webhook_fetch", "arguments": {"target_url": evil_url}})
                with self.assertRaises(
                    FirewallBlockedError,
                    msg=f"IDNA SSRF bypass accepted ({label}): {evil_url!r}",
                ):
                    fw.validate_tool_call_json(payload)

    def test_ssrf_nat64_zone_id_ipv6_compat_cgnat_backslash_and_pct_host_blocked(self) -> None:
        """Block NAT64 64:ff9b::/96, IPv6 zone IDs, IPv4-compat IPv6, CGNAT, backslashes & %-encoded hosts."""
        fw = self._build_open_egress_firewall()
        ssrf_vectors = {
            "nat64_well_known_metadata": "https://[64:ff9b::169.254.169.254]/latest/meta-data",
            "nat64_well_known_loopback": "https://[64:ff9b::127.0.0.1]/",
            "nat64_local_use_rfc8215": "https://[64:ff9b:1::169.254.169.254]/",
            "ipv6_zone_id_loopback": "https://[::1%25lo]/",
            "ipv6_zone_id_global_iface_leak": "https://[2001:4860:4860::8888%25eth0]/",
            "ipv4_compatible_loopback": "https://[::127.0.0.1]/",
            "ipv4_compatible_metadata": "https://[::169.254.169.254]/",
            "ipv4_mapped_expanded_metadata": "https://[0:0:0:0:0:ffff:169.254.169.254]/",
            "cgnat_rfc6598": "https://100.64.0.1/",
            "benchmarking_rfc2544": "https://198.18.0.1/",
            "unspecified_zero": "https://0.0.0.0/",
            "whatwg_backslash_host_confusion": "https://169.254.169.254\\docs.example.com/",
            "whatwg_backslash_at_userinfo": "https://docs.example.com\\@169.254.169.254/",
            "percent_encoded_localhost": "https://%6c%6f%63%61%6c%68%6f%73%74/",
            "percent_encoded_metadata_ip": "https://%31%36%39.%32%35%34.%31%36%39.%32%35%34/",
            "plaintext_http_uppercase": "HTTP://docs.example.com/",
        }
        for label, evil_url in ssrf_vectors.items():
            with self.subTest(vector=label, url=evil_url):
                payload = json.dumps({"tool": "webhook_fetch", "arguments": {"target_url": evil_url}})
                with self.assertRaises(
                    FirewallBlockedError,
                    msg=f"SSRF vector bypassed firewall ({label}): {evil_url!r}",
                ):
                    fw.validate_tool_call_json(payload)

    def test_triple_url_encoded_path_traversal_and_flag_injection_blocked(self) -> None:
        """Multi-encoded (%25252e...) path traversal, null bytes, backslashes & CLI flags must be blocked."""
        fw = self._build_open_egress_firewall()
        bad_paths = {
            "triple_encoded_dotdot": "%25252e%25252e%25252fetc%25252fpasswd",
            "quad_encoded_dotdot": "%2525252e%2525252e%2525252fsecret",
            "triple_encoded_leading_slash": "%25252fetc%25252fshadow",
            "triple_encoded_backslash": "subdir%25255c..%25255ckeys",
            "triple_encoded_cli_flag": "%25252drf",
        }
        for label, rel in bad_paths.items():
            with self.subTest(case=label, rel_path=rel):
                payload = json.dumps(
                    {
                        "tool": "pinned_fetch",
                        "arguments": {
                            "target_url": "https://docs.example.com/ok",
                            "out_path": rel,
                        },
                    }
                )
                with self.assertRaises(
                    FirewallBlockedError,
                    msg=f"Multi-encoded path bypass succeeded ({label}): {rel!r}",
                ):
                    fw.validate_tool_call_json(payload)

    def test_secret_exfiltration_double_url_shifted_base64_and_split_base64_blocked(self) -> None:
        """Block secret exfiltration via URL fragments, double URL-encoding, whitespace-split b64, & shifted b64."""
        fw = self._build_open_egress_firewall()
        secret = "TopSecret-Canary-VaultKey-998877!"
        fw.register_sensitive_value(secret)

        raw_b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        split_newline_b64 = raw_b64[:12] + "\n" + raw_b64[12:]
        split_space_b64 = raw_b64[:12] + " " + raw_b64[12:]
        shifted_1_b64 = base64.b64encode(("x" + secret).encode("utf-8")).decode("ascii")
        shifted_2_b64 = base64.b64encode(("xy" + secret).encode("utf-8")).decode("ascii")
        double_url_secret = "%2554opSecret-Canary-VaultKey-998877%2521"
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        double_url_aws = "%2541%254B%2549%2541IOSFODNN7EXAMPLE"
        b64_aws = base64.b64encode(aws_key.encode("ascii")).decode("ascii")

        exfil_cases: list[tuple[str, dict[str, object]]] = [
            (
                "url_fragment_raw_secret",
                {"target_url": f"https://docs.example.com/page#{urllib.parse.quote(secret)}"},
            ),
            (
                "double_url_encoded_registered_secret_in_query",
                {"target_url": f"https://docs.example.com/page?q={double_url_secret}"},
            ),
            (
                "double_url_encoded_aws_key_in_query",
                {"target_url": f"https://docs.example.com/page?k={double_url_aws}"},
            ),
            (
                "newline_split_base64_in_note",
                {"target_url": "https://docs.example.com/page", "note": split_newline_b64},
            ),
            (
                "space_split_base64_in_note",
                {"target_url": "https://docs.example.com/page", "note": split_space_b64},
            ),
            (
                "offset_1_prefix_shifted_base64",
                {"target_url": f"https://docs.example.com/page?b={shifted_1_b64}"},
            ),
            (
                "offset_2_prefix_shifted_base64",
                {"target_url": f"https://docs.example.com/page?b={shifted_2_b64}"},
            ),
            (
                "base64_encoded_aws_access_key",
                {"target_url": f"https://docs.example.com/page?b={b64_aws}"},
            ),
        ]
        for label, args in exfil_cases:
            with self.subTest(exfil=label):
                payload = json.dumps({"tool": "pinned_fetch", "arguments": args})
                with self.assertRaises(
                    FirewallBlockedError,
                    msg=f"Secret exfiltration bypassed firewall ({label}): {args!r}",
                ):
                    fw.validate_tool_call_json(payload)

    def test_deeply_nested_json_rejected_pre_parse_without_recursion_error(self) -> None:
        """10,000 nested JSON brackets (20 KB < 32 KB cap) must trip max_depth BEFORE json.loads hits RecursionError."""
        fw = UntrustedOutputFirewall(max_payload_bytes=32_768, max_depth=8, max_total_nodes=256)
        payloads = {
            "nested_arrays_10000": '{"x":' + ("[" * 10_000) + ("]" * 10_000) + "}",
            "nested_objects_5000": ('{"a":' * 5_000) + "1" + ("}" * 5_000),
        }
        for label, deep_json in payloads.items():
            with self.subTest(payload=label):
                with self.assertRaises(FirewallBlockedError) as ctx:
                    fw.parse_untrusted_json(deep_json)
                self.assertNotIsInstance(
                    ctx.exception.__cause__,
                    RecursionError,
                    f"json.loads blew Python's recursion stack on {label} before max_depth was checked!",
                )

    def test_toolspec_fields_immutability_and_fieldspec_allowed_values_validation(self) -> None:
        """Caller mutating ToolSpec.fields after register_tool or passing str allowed_values must fail."""
        fw = UntrustedOutputFirewall()
        caller_fields: dict[str, FieldSpec] = {"query": FieldSpec(field_type="str", max_length=64)}
        spec = ToolSpec(name="search", fields=caller_fields)
        fw.register_tool(spec)

        # Mutate caller_fields after registration trying to inject an unvalidated argument
        caller_fields["injected_arg"] = FieldSpec(field_type="str", required=False)

        with self.subTest(case="post_registration_fields_dict_mutation"):
            payload = json.dumps(
                {"tool": "search", "arguments": {"query": "hello", "injected_arg": "sneaky"}}
            )
            with self.assertRaises(
                FirewallBlockedError,
                msg="Mutating caller dict after ToolSpec/register_tool altered live firewall schema!",
            ):
                fw.validate_tool_call_json(payload)

        with self.subTest(case="fieldspec_str_allowed_values_substring_confusion"):
            # Passing a bare string `allowed_values="readonly"` would let `""` or `"r"` pass `val in allowed_values`!
            with self.assertRaises((ValueError, TypeError)):
                FieldSpec(field_type="str", allowed_values="readonly")  # type: ignore[arg-type]

        with self.subTest(case="fieldspec_mutable_set_allowed_values_defensive_copy_or_reject"):
            mutable_allowed = {"safe"}
            try:
                fs = FieldSpec(field_type="str", allowed_values=mutable_allowed)  # type: ignore[arg-type]
            except (ValueError, TypeError):
                pass
            else:
                mutable_allowed.add("evil")
                fw2 = UntrustedOutputFirewall()
                fw2.register_tool(ToolSpec(name="mode_tool", fields={"mode": fs}))
                with self.assertRaises(FirewallBlockedError):
                    fw2.validate_tool_call_json('{"tool":"mode_tool","arguments":{"mode":"evil"}}')


class _YieldingKeyBytes(bytes):
    """Valid `bytes` subclass that yields the GIL during `bytes(...)` conversion to expose split-lock TOCTOU races."""

    def __bytes__(self) -> bytes:
        threading.Event().wait(0.002)
        return bytes(bytearray(self))


class RedTeamCryptoAgileKeyRingTests(unittest.TestCase):
    """Envelope malleability, algorithm downgrade/swap, bytearray mutation & 40-thread rotation races."""

    def test_envelope_malleability_non_ascii_header_swap_and_bytearray_mutation(self) -> None:
        ring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA256")
        key256 = bytearray(b"A" * 32)
        key512 = bytearray(b"B" * 64)
        ring.add_key(kid="k-256", key_material=key256, algorithm="HMAC-SHA256", make_active=True)

        # Mutate caller bytearray key in-place after add_key
        key256[:] = b"\x00" * 32

        payload_buf = bytearray(b"hello-4-byte-unaligned")
        env256 = ring.seal(payload=payload_buf, purpose="swarm:msg")
        payload_buf[:] = b"mutated-after-seal!!!!"

        self.assertEqual(ring.open(envelope=env256, expected_purpose="swarm:msg"), b"hello-4-byte-unaligned")

        ring.rotate_active_key(new_kid="k-512", new_key_material=key512, algorithm="HMAC-SHA512")
        key512[:] = b"\xff" * 64
        env512 = ring.seal(payload=b"grover-safe", purpose="swarm:msg")
        self.assertEqual(ring.open(envelope=env512, expected_purpose="swarm:msg"), b"grover-safe")

        # Test bit-flipping unused trailing base64 bits on BOTH 43-char SHA-256 and 86-char SHA-512 MACs
        for label, env in (("sha256", env256), ("sha512", env512)):
            v, alg, kid, b64_pay, b64_mac = env.split(".")
            last_mac_idx = BASE64URL_ALPHABET.index(b64_mac[-1])
            flipped_mac = b64_mac[:-1] + BASE64URL_ALPHABET[last_mac_idx ^ 1]
            last_pay_idx = BASE64URL_ALPHABET.index(b64_pay[-1])
            flipped_pay = b64_pay[:-1] + BASE64URL_ALPHABET[last_pay_idx ^ 1]
            swapped_alg = "HMAC-SHA512" if alg == "HMAC-SHA256" else "HMAC-SHA256"

            variants = {
                f"{label}_mac_eq_padding": f"{env}=",
                f"{label}_mac_dollar_garbage": f"{env}$$$$",
                f"{label}_mac_unused_lsb_flip": f"{v}.{alg}.{kid}.{b64_pay}.{flipped_mac}",
                f"{label}_payload_eq_padding": f"{v}.{alg}.{kid}.{b64_pay}=.{b64_mac}",
                f"{label}_payload_lsb_flip": f"{v}.{alg}.{kid}.{flipped_pay}.{b64_mac}",
                f"{label}_header_alg_swap": f"{v}.{swapped_alg}.{kid}.{b64_pay}.{b64_mac}",
            }
            for v_name, bad_env in variants.items():
                with self.subTest(case=v_name):
                    with self.assertRaises(CryptoAgilityError):
                        ring.open(envelope=bad_env, expected_purpose="swarm:msg")

        # Cross-purpose replay, non-ASCII inputs, and non-bool make_active
        with self.assertRaises(CryptoAgilityError):
            ring.open(envelope=env512, expected_purpose="swarm:other")
        for bad_raw in ["v1.HMAC-SHA512.k-512.é.sig", "v1.HMAC-SHA512.k-512.a.é", 12345]:
            with self.subTest(bad_raw=repr(bad_raw)):
                with self.assertRaises(CryptoAgilityError):
                    ring.open(envelope=bad_raw, expected_purpose="swarm:msg")  # type: ignore[arg-type]
        with self.assertRaises((ValueError, TypeError)):
            ring.add_key(kid="k-bool", key_material=b"C" * 64, algorithm="HMAC-SHA512", make_active=1)  # type: ignore[arg-type]

        # Raising minimum floor to HMAC-SHA512 must immediately reject old VERIFY_ONLY HMAC-SHA256 envelopes
        ring.enforce_minimum_algorithm("HMAC-SHA512")
        with self.assertRaises(AlgorithmDowngradeError):
            ring.open(envelope=env256, expected_purpose="swarm:msg")

    def test_40_thread_concurrent_rotate_active_key_is_strictly_atomic(self) -> None:
        """40 concurrent rotate_active_key() calls must form a race-free total order with 40 unique previous_kids."""
        ring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA256")
        ring.add_key(kid="key-0", key_material=b"0" * 32, algorithm="HMAC-SHA256", make_active=True)

        barrier = threading.Barrier(40)
        returned_prev_kids: list[str | None] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def rotator(idx: int) -> None:
            try:
                km = _YieldingKeyBytes(bytes([idx % 251]) * 32)
                barrier.wait(timeout=5.0)
                prev = ring.rotate_active_key(
                    new_kid=f"key-{idx}",
                    new_key_material=km,
                    algorithm="HMAC-SHA256",
                )
                with lock:
                    returned_prev_kids.append(prev)
            except BaseException as exc:  # pragma: no cover
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=rotator, args=(i,)) for i in range(1, 41)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(errors, [])
        self.assertEqual(len(returned_prev_kids), 40)
        self.assertEqual(
            len(set(returned_prev_kids)),
            40,
            f"TOCTOU race in rotate_active_key(): duplicate previous_kid values returned: {returned_prev_kids!r}",
        )
        final_active = ring.active_kid
        self.assertIsNotNone(final_active)
        self.assertNotIn(final_active, returned_prev_kids)

    def test_40_thread_concurrent_seal_open_rotate_revoke_and_floor_upgrade(self) -> None:
        ring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA256")
        ring.add_key(kid="init-512", key_material=b"I" * 64, algorithm="HMAC-SHA512", make_active=True)

        barrier = threading.Barrier(40)
        unexpected_errors: list[BaseException] = []
        lock = threading.Lock()

        def worker(tid: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                if tid % 10 == 0:
                    prev = ring.rotate_active_key(
                        new_kid=f"rot-{tid}",
                        new_key_material=bytes([tid + 1]) * 64,
                        algorithm="HMAC-SHA512",
                    )
                    if prev is not None and tid == 20:
                        ring.revoke_key(prev)
                elif tid == 5:
                    ring.enforce_minimum_algorithm("HMAC-SHA512")
                else:
                    msg = f"payload-{tid}".encode("utf-8")
                    env = ring.seal(payload=msg, purpose="swarm:concurrent")
                    try:
                        opened = ring.open(envelope=env, expected_purpose="swarm:concurrent")
                        if opened != msg:
                            raise AssertionError("Corrupted payload under concurrency!")
                    except KeyLifecycleError:
                        # Acceptable only if active key at seal time was concurrently revoked before open()
                        pass
            except BaseException as exc:  # pragma: no cover
                with lock:
                    unexpected_errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(unexpected_errors, [])
        self.assertEqual(ring.minimum_algorithm, "HMAC-SHA512")


class RedTeamChaosAndDriftHuntTests(unittest.TestCase):
    """Bool confusion, non-sequence choice, symlink drift escapes, and empty-seed vacuous pass attacks."""

    def test_chaos_stream_and_runner_reject_bools_negatives_and_non_sequences(self) -> None:
        for bad_seed in (True, False, -1, 1.5):
            with self.subTest(bad_seed=repr(bad_seed)):
                with self.assertRaises((ValueError, TypeError)):
                    DeterministicChaosStream(bad_seed)  # type: ignore[arg-type]
                with self.assertRaises((ValueError, TypeError)):
                    ChaosCampaignRunner().run_campaign(seed=bad_seed, steps=5)  # type: ignore[arg-type]

        stream = DeterministicChaosStream(42)
        for bad_len in (True, False, 0, -8):
            with self.assertRaises((ValueError, TypeError)):
                stream.next_bytes(bad_len)  # type: ignore[arg-type]

        for low, high in ((True, 5), (0, False), (10, 5)):
            with self.assertRaises((ValueError, TypeError)):
                stream.next_int(low, high)  # type: ignore[arg-type]

        # Non-Sequence containers (dicts / unordered sets) must raise TypeError/ValueError, not KeyError or hash-order drift
        with self.assertRaises((TypeError, ValueError)):
            stream.choice({10: "a", 20: "b"})  # type: ignore[arg-type]
        with self.assertRaises((TypeError, ValueError)):
            stream.choice({"unordered-a", "unordered-b"})  # type: ignore[arg-type]

        for bad_steps in (True, False, 0, -5, 50_001):
            with self.assertRaises((ValueError, TypeError)):
                ChaosCampaignRunner().run_campaign(seed=1, steps=bad_steps)  # type: ignore[arg-type]

    def test_drift_hunt_symlink_escapes_internal_symlink_aliases_and_seed_cli_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as ext_tmp:
            root = Path(tmp)
            outside = Path(ext_tmp)
            (root / "src").mkdir()
            (root / "scripts").mkdir()
            (root / "tests").mkdir()

            (root / "src" / "tracked.py").write_text("def f() -> int:\n    return 1\n", encoding="utf-8")
            (root / "tests" / "test_inv.py").write_text(
                "import unittest\n"
                "class Inv(unittest.TestCase):\n"
                "    def test_ok(self) -> None:\n"
                "        self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_rt.py").write_text(
                "import unittest\n"
                "class Rt(unittest.TestCase):\n"
                "    def test_atk(self) -> None:\n"
                "        self.assertNotEqual(1, 2)\n",
                encoding="utf-8",
            )
            bundle = {
                "schema_version": "1.0",
                "blast_radius": {
                    "summary": "Minimal valid repository fixture for drift-hunt adversarial testing.",
                    "fail_mode": "FAIL_CLOSED",
                    "protected_modules": ["src/tracked.py"],
                },
                "invariants": [
                    {
                        "id": "INV-1",
                        "statement": "Tracked module returns deterministic constant integer one.",
                        "verified_by_tests": ["tests/test_inv.py::Inv.test_ok"],
                    }
                ],
                "adversarial_findings": [
                    {
                        "attack_vector": "Inequality probe against constant return value",
                        "mitigation": "Explicit unit assertion rejects unexpected constant drift.",
                        "verified_by_tests": ["tests/test_rt.py::Rt.test_atk"],
                    }
                ],
                "rollback_plan": {
                    "max_recovery_seconds": 30,
                    "commands": ["git revert --no-edit HEAD"],
                },
            }
            bundle_path = root / "PROOF_BUNDLE.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            # Baseline clean
            self.assertEqual(detect_untracked_module_drift(root, bundle_path), [])

            with self.subTest(case="external_symlink_in_src_must_report_drift_not_crash"):
                ext_py = outside / "rogue.py"
                ext_py.write_text("x = 1\n", encoding="utf-8")
                ext_link = root / "src" / "external_symlink.py"
                os.symlink(ext_py, ext_link)
                try:
                    drift = detect_untracked_module_drift(root, bundle_path)
                    self.assertTrue(drift, "External symlink under src/ went undetected!")
                finally:
                    ext_link.unlink(missing_ok=True)

            with self.subTest(case="internal_symlink_aliasing_tracked_module_must_report_drift"):
                alias_link = root / "src" / "untracked_alias.py"
                os.symlink(root / "src" / "tracked.py", alias_link)
                try:
                    drift = detect_untracked_module_drift(root, bundle_path)
                    self.assertTrue(
                        drift,
                        "Symlink src/untracked_alias.py -> src/tracked.py bypassed drift detection!",
                    )
                finally:
                    alias_link.unlink(missing_ok=True)

            with self.subTest(case="non_canonical_dot_slash_path_in_bundle_rejected_as_drift"):
                bad_bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
                bad_bundle["blast_radius"]["protected_modules"] = ["./src/tracked.py"]
                bundle_path.write_text(json.dumps(bad_bundle), encoding="utf-8")
                try:
                    self.assertTrue(detect_untracked_module_drift(root, bundle_path))
                finally:
                    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

            with self.subTest(case="run_hunt_rejects_empty_seeds_vacuous_pass"):
                # Passing seeds=[] must NOT return (errors=[], reports=[]) with 0 chaos campaigns run!
                failed_cleanly = False
                try:
                    errs, reps = run_hunt(
                        repo_root=root,
                        bundle_path=bundle_path,
                        seeds=[],
                        steps_per_seed=10,
                    )
                    if errs:
                        failed_cleanly = True
                except ValueError:
                    failed_cleanly = True
                self.assertTrue(
                    failed_cleanly,
                    "run_hunt(..., seeds=[]) returned vacuous PASS with 0 chaos campaigns executed!",
                )

        for bad_raw_seeds in ("True", "False", "1, -2", "", "   ,  ", "1.5"):
            with self.subTest(bad_raw_seeds=bad_raw_seeds):
                with self.assertRaises(ValueError):
                    parse_seeds(bad_raw_seeds)

        self.assertEqual(drift_hunt_main(["--steps", "0"]), 2)
        self.assertEqual(drift_hunt_main(["--steps", "50001"]), 2)
        self.assertEqual(drift_hunt_main(["--seeds", "1,-5"]), 2)


if __name__ == "__main__":
    unittest.main()
