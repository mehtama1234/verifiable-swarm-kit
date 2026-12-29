"""Phase 19 (North Star 10.0 / `v10.0.0`) Adversarial Red-Team Exploit Regression Suite.

Attempts and verifies fail-closed blocking of concrete attacks against `INV-ATTEST-CAUSAL-WATERMARK-24`:
1. `CryptographicEnclaveAttestationVerifier`:
   - HKDF `tcb_svn` header-tampering privilege escalation, vendor-family re-binding, policy
     re-registration attempting to lower `min_tcb_svn`, enable `allow_debug_mode=True`, widen
     `PCR0/1/2/MRSIGNER` allowlists, or relax `max_quote_age_ms`.
   - Orchestrator cross-tool, cross-argument, cross-actor, and debug-policy enclave proof splicing.
   - Forged quote MAC MITM DoS non-burn, post-attestation platform revocation, live TCB ratchet,
     endorsement epoch rotation, platform handle TTL expiry, and proof `max_quote_age_ms` staleness.
2. `ByzantineCausalOrderingGuard`:
   - Phantom root-parent (`sum(V)==1`), non-root parent omission (`sum(V)>1` with `parents=()`),
     and over-cardinality wormholes (`|parents| > sum(V) - 1`), selective-omission eclipse attacks,
     per-sender holdback flooding starvation defense, and poisoned holdback peer non-griefing.
   - Post-holdback-TTL silent sender equivocation slashing vs honest identical retransmission.
3. `CryptographicProvenanceWatermarkGuard`, Proof Watermarks & 29-Engine Sanitization:
   - Single-sentence 3x repetition quorum forgery, trailing dummy `(ref-0000000000000000)` shadowing,
     `"; "` semicolon tag-joining, multi-recipient collage collusion detection (`WatermarkCollusionDetectedError`),
     pre-tagged/pre-bannered plaintext rejection, boilerplate-diluted & `>2,048`-word-prefixed
     tag-stripped Ouroboros self-ingestion blocking, `>512`-issuance cache-eviction ledger fallback
     attribution, 29-engine `kv_bucket` split secrets/worms & `owner_tenant` bleed, and `8,192`-eviction
     monotonic `_evicted_proof_seq_watermark` across all 3 engines.
"""

from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
import json
import secrets
import unittest

from src.runtime.causal_ordering_guard import (
    CAUSAL_DELIVERY_PROOF_PURPOSE,
    CausalDeliveryProofError,
    CausalDeliveryStatus,
    CausalEquivocationError,
    CausalHoldbackOverflowError,
    CausalOrderingError,
    CausalWormholeOrOmissionError,
    sign_causal_event_envelope,
)
from src.runtime.secure_gateway import RegisteredToolBinding
from src.runtime.shadow_verifier import ShadowInvariantSpec
from src.runtime.sovereign_swarm_orchestrator import GovernedToolRegistration, SovereignSwarmOrchestrator
from src.runtime.swarm_consensus import SwarmRole
from src.security.ai_firewall import FieldSpec, ToolSpec
from src.security.human_approval_gate import BlastRadiusTier, HumanReceiptVerificationError
from src.security.remote_enclave_attestation import (
    ENCLAVE_ATTESTATION_PROOF_PURPOSE,
    EnclaveAttestationProofError,
    EnclaveDebugModeForbiddenError,
    EnclaveMeasurementMismatchError,
    EnclaveMeasurementPolicy,
    EnclaveTcbRollbackError,
    RemoteEnclaveAttestationError,
    compute_governed_workload_manifest_sha256,
)
from src.telemetry.provenance_watermark_guard import (
    WATERMARK_ATTRIBUTION_PROOF_PURPOSE,
    OuroborosSelfIngestionError,
    ProvenanceWatermarkError,
    WatermarkAttributionInconclusiveError,
    WatermarkCollusionDetectedError,
    WatermarkProofError,
)


def _build_redteam_v10_orchestrator(sim_clock: list[float]) -> SovereignSwarmOrchestrator:
    orch = SovereignSwarmOrchestrator(
        local_federation_domain="phase19-redteam.swarm.example",
        local_proof_bundle_sha256="b" * 64,
        local_invariant_count=24,
        local_redteam_suite_count=20,
        policy_secret=secrets.token_bytes(32),
        keyring_secret_512=secrets.token_bytes(64),
        audit_secret=secrets.token_bytes(32),
        agent_identity_secret_512=secrets.token_bytes(64),
        human_root_secret_512=secrets.token_bytes(64),
        threshold_custody_secret_512=secrets.token_bytes(64),
        enclave_hardware_secret_512=secrets.token_bytes(64),
        watermark_root_secret_512=secrets.token_bytes(64),
        dns_resolver=lambda host, port: ("93.184.216.34",),
        clock=lambda: sim_clock[0],
        per_tenant_budget_micros=500_000,
        global_budget_micros=2_000_000,
    )
    orch.containment._config = replace(orch.containment._config, tenant_anomaly_threshold=80)
    orch.shield._config = replace(orch.shield._config, max_requests_per_window=4_096)
    return orch


class TestPhase19RemoteEnclaveRedTeam(unittest.TestCase):
    """Adversarial exploits against `CryptographicEnclaveAttestationVerifier`."""

    def test_enclave_blocks_tcb_header_forgery_vendor_rebinding_policy_downgrade_and_mitm_challenge_burn(
        self,
    ) -> None:
        clock_now = [1_965_000_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-enclave-1"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-rt-enc-1",
            subject="rt-enc-op",
            tenant_id=tenant,
            scopes={"enclave:admin", "enclave:attest"},
            ttl_seconds=600,
        )

        h0 = hashlib.sha256(b"img-1").hexdigest()
        h1 = hashlib.sha256(b"krn-1").hexdigest()
        h2 = hashlib.sha256(b"app-1").hexdigest()
        ms = hashlib.sha256(b"sig-1").hexdigest()
        ch_k = hashlib.sha256(b"chan-1").hexdigest()
        wk_m = hashlib.sha256(b"work-1").hexdigest()

        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="tdx-strict-v1",
                tenant_id=tenant,
                vendor_family="TDX",
                allowed_pcr0_sha256=frozenset({h0}),
                allowed_pcr1_sha256=frozenset({h1}),
                allowed_pcr2_sha256=frozenset({h2}),
                allowed_mrsigner_sha256=frozenset({ms}),
                min_tcb_svn=5,
                allow_debug_mode=False,
            ),
        )

        # 1. Re-registering policy to lower min_tcb_svn (5 -> 2) or enable debug_mode MUST fail closed!
        with self.assertRaises(EnclaveTcbRollbackError):
            orch.enclave_attestation.register_measurement_policy(
                capability_token=tok,
                expected_tenant_id=tenant,
                policy=EnclaveMeasurementPolicy(
                    policy_id="tdx-strict-v1",
                    tenant_id=tenant,
                    vendor_family="TDX",
                    allowed_pcr0_sha256=frozenset({h0}),
                    allowed_pcr1_sha256=frozenset({h1}),
                    allowed_pcr2_sha256=frozenset({h2}),
                    allowed_mrsigner_sha256=frozenset({ms}),
                    min_tcb_svn=2,
                    allow_debug_mode=False,
                ),
            )
        with self.assertRaises(EnclaveDebugModeForbiddenError):
            orch.enclave_attestation.register_measurement_policy(
                capability_token=tok,
                expected_tenant_id=tenant,
                policy=EnclaveMeasurementPolicy(
                    policy_id="tdx-strict-v1",
                    tenant_id=tenant,
                    vendor_family="TDX",
                    allowed_pcr0_sha256=frozenset({h0}),
                    allowed_pcr1_sha256=frozenset({h1}),
                    allowed_pcr2_sha256=frozenset({h2}),
                    allowed_mrsigner_sha256=frozenset({ms}),
                    min_tcb_svn=5,
                    allow_debug_mode=True,
                ),
            )

        # 2. Vendor-family re-binding (`TDX` -> `NITRO_ENCLAVE`) on existing platform_id MUST fail closed!
        low_handle = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="tdx-node-7",
            vendor_family="TDX",
            tcb_svn=3,
        )
        with self.assertRaises(RemoteEnclaveAttestationError):
            orch.enclave_attestation.issue_platform_signing_handle(
                capability_token=tok,
                expected_tenant_id=tenant,
                platform_id="TDX-NODE-7",
                vendor_family="NITRO_ENCLAVE",
                tcb_svn=6,
            )

        # 3. Compromised tcb_svn=3 handle forging a header claiming tcb_svn=6 MUST fail HKDF MAC verification
        #    WITHOUT burning the pending challenge!
        chall = orch.enclave_attestation.issue_attestation_challenge(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy_id="tdx-strict-v1",
            expected_channel_pubkey_sha256=ch_k,
            expected_workload_manifest_sha256=wk_m,
        )
        raw_q = low_handle.generate_hardware_quote(
            challenge_nonce=chall.challenge_nonce,
            pcr0_sha256=h0,
            pcr1_sha256=h1,
            pcr2_sha256=h2,
            mrsigner_sha256=ms,
            ephemeral_channel_pubkey_sha256=ch_k,
            workload_manifest_sha256=wk_m,
            quote_timestamp_ms=int(clock_now[0] * 1000),
        )
        _, b64_hdr, b64_mac = raw_q.split(".")
        pad = "=" * ((4 - len(b64_hdr) % 4) % 4)
        hdr_doc = json.loads(base64.urlsafe_b64decode(b64_hdr + pad).decode("utf-8"))
        hdr_doc["tcb_svn"] = 6
        forged_b64_hdr = (
            base64.urlsafe_b64encode(json.dumps(hdr_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"))
            .rstrip(b"=")
            .decode("ascii")
        )
        with self.assertRaises(RemoteEnclaveAttestationError):
            orch.enclave_attestation.verify_remote_enclave_quote(
                capability_token=tok,
                expected_tenant_id=tenant,
                challenge_id=chall.challenge_id,
                raw_quote=f"eq1.{forged_b64_hdr}.{b64_mac}",
            )

        # Upgrade platform endorsement to tcb_svn=6; challenge is STILL intact and succeeds!
        up_handle = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="tdx-node-7",
            vendor_family="TDX",
            tcb_svn=6,
        )
        valid_q = up_handle.generate_hardware_quote(
            challenge_nonce=chall.challenge_nonce,
            pcr0_sha256=h0,
            pcr1_sha256=h1,
            pcr2_sha256=h2,
            mrsigner_sha256=ms,
            ephemeral_channel_pubkey_sha256=ch_k,
            workload_manifest_sha256=wk_m,
            quote_timestamp_ms=int(clock_now[0] * 1000),
        )
        att = orch.enclave_attestation.verify_remote_enclave_quote(
            capability_token=tok,
            expected_tenant_id=tenant,
            challenge_id=chall.challenge_id,
            raw_quote=valid_q,
        )
        self.assertEqual(att.tcb_svn, 6)

    def test_enclave_post_attestation_revocation_or_tcb_ratchet_invalidates_unconsumed_proof_and_prehandler_non_burn(
        self,
    ) -> None:
        clock_now = [1_965_010_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-enclave-2"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-rt-enc-2",
            subject="rt-enc-worker",
            tenant_id=tenant,
            scopes={"enclave:admin", "enclave:attest", "gateway:invoke", "tool:high_tee", "human:request"},
            ttl_seconds=600,
        )

        h = hashlib.sha256(b"m-1").hexdigest()
        wk_high = compute_governed_workload_manifest_sha256(
            tenant_id=tenant,
            tool_name="high_tee",
            arguments={"x": 7},
        )
        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="nitro-high-v1",
                tenant_id=tenant,
                vendor_family="NITRO_ENCLAVE",
                allowed_pcr0_sha256=frozenset({h}),
                allowed_pcr1_sha256=frozenset({h}),
                allowed_pcr2_sha256=frozenset({h}),
                allowed_mrsigner_sha256=frozenset({h}),
                min_tcb_svn=2,
            ),
        )
        p1 = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="nitro-p1",
            vendor_family="NITRO_ENCLAVE",
            tcb_svn=3,
        )
        p2 = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="nitro-p2",
            vendor_family="NITRO_ENCLAVE",
            tcb_svn=5,
        )

        def _mint_att(handle):
            ch = orch.enclave_attestation.issue_attestation_challenge(
                capability_token=tok,
                expected_tenant_id=tenant,
                policy_id="nitro-high-v1",
                expected_channel_pubkey_sha256=h,
                expected_workload_manifest_sha256=wk_high,
            )
            q = handle.generate_hardware_quote(
                challenge_nonce=ch.challenge_nonce,
                pcr0_sha256=h,
                pcr1_sha256=h,
                pcr2_sha256=h,
                mrsigner_sha256=h,
                ephemeral_channel_pubkey_sha256=h,
                workload_manifest_sha256=wk_high,
                quote_timestamp_ms=int(clock_now[0] * 1000),
            )
            return orch.enclave_attestation.verify_remote_enclave_quote(
                capability_token=tok,
                expected_tenant_id=tenant,
                challenge_id=ch.challenge_id,
                raw_quote=q,
            )

        att_p1 = _mint_att(p1)
        att_p2 = _mint_att(p2)

        # 1. Ratcheting min_tcb_svn 2 -> 4 immediately invalidates unconsumed att_p1 (tcb_svn=3)!
        orch.enclave_attestation.advance_min_tcb_svn_floor(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy_id="nitro-high-v1",
            new_min_tcb_svn=4,
        )
        with self.assertRaises(EnclaveTcbRollbackError):
            orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=att_p1.sealed_attestation_proof,
                expected_tenant_id=tenant,
                expected_policy_id="nitro-high-v1",
                consume_once=True,
            )

        # 2. Pre-handler missing HumanApprovalReceipt on HIGH_BLAST_RADIUS tool MUST NOT burn att_p2!
        orch.register_governed_tool(
            GovernedToolRegistration(
                binding=RegisteredToolBinding(
                    spec=ToolSpec(
                        name="high_tee",
                        fields={"x": FieldSpec(field_type="int", min_value=1, max_value=100, required=True)},
                    ),
                    required_scope="tool:high_tee",
                    max_cost_micros=100,
                    handler=lambda a, tid: ({"ok": True, "tenant_id": tid, "x": a["x"]}, 20),
                ),
                blast_radius_tier=BlastRadiusTier.HIGH_BLAST_RADIUS,
                shadow_spec=ShadowInvariantSpec(
                    tool_name="high_tee",
                    required_output_keys=frozenset({"ok", "tenant_id", "x"}),
                ),
                enclave_policy_id="nitro-high-v1",
            )
        )
        with self.assertRaises(HumanReceiptVerificationError):
            orch.execute_governed_tool(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-enc-nb",
                request_id="req-no-human",
                tool_name="high_tee",
                arguments={"x": 7},
                sealed_enclave_attestation_proof=att_p2.sealed_attestation_proof,
            )

        # Revoking nitro-p2 before consumption ALSO invalidates att_p2 fail-closed!
        orch.enclave_attestation.revoke_platform_id(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="nitro-p2",
            reason="Host compromise alert",
        )
        with self.assertRaises(EnclaveAttestationProofError):
            orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=att_p2.sealed_attestation_proof,
                expected_tenant_id=tenant,
                expected_policy_id="nitro-high-v1",
                consume_once=True,
            )

    def test_orchestrator_blocks_enclave_proof_splicing_across_tools_arguments_actors_and_debug_policies(self) -> None:
        clock_now = [1_965_012_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        orch.require_enclave_attestations = True
        tenant = "tenant-rt-splice"
        tok_alice = orch.policy.mint_scoped_token(
            token_id="tok-alice",
            subject="alice-worker",
            tenant_id=tenant,
            scopes={"enclave:admin", "enclave:attest", "gateway:invoke", "tool:t_one", "tool:t_two"},
            ttl_seconds=600,
        )
        tok_bob = orch.policy.mint_scoped_token(
            token_id="tok-bob",
            subject="bob-worker",
            tenant_id=tenant,
            scopes={"gateway:invoke", "tool:t_one", "tool:t_two"},
            ttl_seconds=600,
        )
        h = hashlib.sha256(b"splice-pcr").hexdigest()
        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok_alice,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="prod-pol",
                tenant_id=tenant,
                vendor_family="TDX",
                allowed_pcr0_sha256=frozenset({h}),
                allowed_pcr1_sha256=frozenset({h}),
                allowed_pcr2_sha256=frozenset({h}),
                allowed_mrsigner_sha256=frozenset({h}),
                min_tcb_svn=2,
                allow_debug_mode=False,
            ),
        )
        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok_alice,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="dev-debug-pol",
                tenant_id=tenant,
                vendor_family="TDX",
                allowed_pcr0_sha256=frozenset({h}),
                allowed_pcr1_sha256=frozenset({h}),
                allowed_pcr2_sha256=frozenset({h}),
                allowed_mrsigner_sha256=frozenset({h}),
                min_tcb_svn=1,
                allow_debug_mode=True,
            ),
        )
        for t_name, pol_id in (("t_one", "prod-pol"), ("t_two", None)):
            orch.register_governed_tool(
                GovernedToolRegistration(
                    binding=RegisteredToolBinding(
                        spec=ToolSpec(
                            name=t_name,
                            fields={"k": FieldSpec(field_type="str", max_length=32, required=True)},
                        ),
                        required_scope=f"tool:{t_name}",
                        max_cost_micros=80,
                        handler=lambda a, tid: ({"k": a["k"], "tenant_id": tid}, 15),
                    ),
                    blast_radius_tier=BlastRadiusTier.READ_ONLY,
                    shadow_spec=ShadowInvariantSpec(
                        tool_name=t_name,
                        required_output_keys=frozenset({"k", "tenant_id"}),
                    ),
                    enclave_policy_id=pol_id,
                )
            )

        ph = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok_alice,
            expected_tenant_id=tenant,
            platform_id="tdx-splice-1",
            vendor_family="TDX",
            tcb_svn=3,
        )
        wk_t1_a = compute_governed_workload_manifest_sha256(
            tenant_id=tenant, tool_name="t_one", arguments={"k": "alpha"}
        )
        ch = orch.enclave_attestation.issue_attestation_challenge(
            capability_token=tok_alice,
            expected_tenant_id=tenant,
            policy_id="prod-pol",
            expected_channel_pubkey_sha256=h,
            expected_workload_manifest_sha256=wk_t1_a,
        )
        att_t1 = orch.enclave_attestation.verify_remote_enclave_quote(
            capability_token=tok_alice,
            expected_tenant_id=tenant,
            challenge_id=ch.challenge_id,
            raw_quote=ph.generate_hardware_quote(
                challenge_nonce=ch.challenge_nonce,
                pcr0_sha256=h,
                pcr1_sha256=h,
                pcr2_sha256=h,
                mrsigner_sha256=h,
                ephemeral_channel_pubkey_sha256=h,
                workload_manifest_sha256=wk_t1_a,
                quote_timestamp_ms=int(clock_now[0] * 1000),
            ),
        )

        # 1. Cross-argument splice ({"k": "beta"}), cross-tool splice ("t_two"), and cross-actor splice (Bob) ALL fail closed without burning att_t1!
        with self.assertRaises(EnclaveAttestationProofError):
            orch.execute_governed_tool(
                capability_token=tok_alice,
                expected_tenant_id=tenant,
                session_id="s-sp",
                request_id="r-arg-splice",
                tool_name="t_one",
                arguments={"k": "beta"},
                sealed_enclave_attestation_proof=att_t1.sealed_attestation_proof,
            )
        with self.assertRaises(EnclaveAttestationProofError):
            orch.execute_governed_tool(
                capability_token=tok_alice,
                expected_tenant_id=tenant,
                session_id="s-sp",
                request_id="r-tool-splice",
                tool_name="t_two",
                arguments={"k": "alpha"},
                sealed_enclave_attestation_proof=att_t1.sealed_attestation_proof,
            )
        with self.assertRaises(EnclaveAttestationProofError):
            orch.execute_governed_tool(
                capability_token=tok_bob,
                expected_tenant_id=tenant,
                session_id="s-sp",
                request_id="r-actor-splice",
                tool_name="t_one",
                arguments={"k": "alpha"},
                sealed_enclave_attestation_proof=att_t1.sealed_attestation_proof,
            )

        # Genuine bound execution by Alice on t_one({"k": "alpha"}) still succeeds!
        ok_out = orch.execute_governed_tool(
            capability_token=tok_alice,
            expected_tenant_id=tenant,
            session_id="s-sp",
            request_id="r-legit",
            tool_name="t_one",
            arguments={"k": "alpha"},
            sealed_enclave_attestation_proof=att_t1.sealed_attestation_proof,
        )
        self.assertEqual(ok_out.frozen_output["k"], "alpha")

        # 2. A debug_mode=True proof minted under dev-debug-pol CANNOT satisfy require_enclave_attestations on t_two (enclave_policy_id=None)!
        wk_t2 = compute_governed_workload_manifest_sha256(
            tenant_id=tenant, tool_name="t_two", arguments={"k": "alpha"}
        )
        ch_dbg = orch.enclave_attestation.issue_attestation_challenge(
            capability_token=tok_alice,
            expected_tenant_id=tenant,
            policy_id="dev-debug-pol",
            expected_channel_pubkey_sha256=h,
            expected_workload_manifest_sha256=wk_t2,
        )
        att_dbg = orch.enclave_attestation.verify_remote_enclave_quote(
            capability_token=tok_alice,
            expected_tenant_id=tenant,
            challenge_id=ch_dbg.challenge_id,
            raw_quote=ph.generate_hardware_quote(
                challenge_nonce=ch_dbg.challenge_nonce,
                pcr0_sha256=h,
                pcr1_sha256=h,
                pcr2_sha256=h,
                mrsigner_sha256=h,
                ephemeral_channel_pubkey_sha256=h,
                workload_manifest_sha256=wk_t2,
                quote_timestamp_ms=int(clock_now[0] * 1000),
                debug_mode=True,
            ),
        )
        with self.assertRaises(EnclaveDebugModeForbiddenError):
            orch.execute_governed_tool(
                capability_token=tok_alice,
                expected_tenant_id=tenant,
                session_id="s-sp",
                request_id="r-dbg-splice",
                tool_name="t_two",
                arguments={"k": "alpha"},
                sealed_enclave_attestation_proof=att_dbg.sealed_attestation_proof,
            )

    def test_enclave_policy_update_blocks_pcr_mrsigner_widening_and_quote_age_relaxation(self) -> None:
        clock_now = [1_965_014_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-pol-narrow"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-pol-n",
            subject="pol-admin",
            tenant_id=tenant,
            scopes={"enclave:admin"},
            ttl_seconds=600,
        )
        h_a = hashlib.sha256(b"pcr-a").hexdigest()
        h_b = hashlib.sha256(b"pcr-b").hexdigest()
        h_rogue = hashlib.sha256(b"pcr-rogue-backdoor").hexdigest()

        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="narrow-only-v1",
                tenant_id=tenant,
                vendor_family="SEV_SNP",
                allowed_pcr0_sha256=frozenset({h_a, h_b}),
                allowed_pcr1_sha256=frozenset({h_a}),
                allowed_pcr2_sha256=frozenset({h_a}),
                allowed_mrsigner_sha256=frozenset({h_a}),
                min_tcb_svn=3,
                max_quote_age_ms=30_000,
            ),
        )
        # Widening PCR0 or MRSIGNER or relaxing max_quote_age_ms MUST fail closed!
        with self.assertRaises(EnclaveMeasurementMismatchError):
            orch.enclave_attestation.register_measurement_policy(
                capability_token=tok,
                expected_tenant_id=tenant,
                policy=EnclaveMeasurementPolicy(
                    policy_id="narrow-only-v1",
                    tenant_id=tenant,
                    vendor_family="SEV_SNP",
                    allowed_pcr0_sha256=frozenset({h_a, h_b, h_rogue}),
                    allowed_pcr1_sha256=frozenset({h_a}),
                    allowed_pcr2_sha256=frozenset({h_a}),
                    allowed_mrsigner_sha256=frozenset({h_a}),
                    min_tcb_svn=3,
                    max_quote_age_ms=30_000,
                ),
            )
        with self.assertRaises(RemoteEnclaveAttestationError):
            orch.enclave_attestation.register_measurement_policy(
                capability_token=tok,
                expected_tenant_id=tenant,
                policy=EnclaveMeasurementPolicy(
                    policy_id="narrow-only-v1",
                    tenant_id=tenant,
                    vendor_family="SEV_SNP",
                    allowed_pcr0_sha256=frozenset({h_a}),
                    allowed_pcr1_sha256=frozenset({h_a}),
                    allowed_pcr2_sha256=frozenset({h_a}),
                    allowed_mrsigner_sha256=frozenset({h_a}),
                    min_tcb_svn=3,
                    max_quote_age_ms=120_000,
                ),
            )
        # Monotonic subset narrowing ({h_a, h_b} -> {h_a}, max_quote_age_ms 30_000 -> 15_000) succeeds!
        narrowed = orch.enclave_attestation.register_measurement_policy(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="narrow-only-v1",
                tenant_id=tenant,
                vendor_family="SEV_SNP",
                allowed_pcr0_sha256=frozenset({h_a}),
                allowed_pcr1_sha256=frozenset({h_a}),
                allowed_pcr2_sha256=frozenset({h_a}),
                allowed_mrsigner_sha256=frozenset({h_a}),
                min_tcb_svn=4,
                max_quote_age_ms=15_000,
            ),
        )
        self.assertEqual(narrowed.allowed_pcr0_sha256, frozenset({h_a}))

    def test_enclave_proof_invalidated_by_epoch_rotation_platform_ttl_expiry_and_proof_max_age(self) -> None:
        clock_now = [1_965_016_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-enc-ttl"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-enc-ttl",
            subject="ttl-op",
            tenant_id=tenant,
            scopes={"enclave:admin", "enclave:attest"},
            ttl_seconds=600,
        )
        h = hashlib.sha256(b"ttl-pcr").hexdigest()
        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="ttl-pol-1",
                tenant_id=tenant,
                vendor_family="NITRO_ENCLAVE",
                allowed_pcr0_sha256=frozenset({h}),
                allowed_pcr1_sha256=frozenset({h}),
                allowed_pcr2_sha256=frozenset({h}),
                allowed_mrsigner_sha256=frozenset({h}),
                min_tcb_svn=1,
                max_quote_age_ms=10_000,
            ),
        )
        ph_short = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="plat-short-ttl",
            vendor_family="NITRO_ENCLAVE",
            tcb_svn=2,
            ttl_ms=5_000,
        )

        def _mint(handle):
            ch = orch.enclave_attestation.issue_attestation_challenge(
                capability_token=tok,
                expected_tenant_id=tenant,
                policy_id="ttl-pol-1",
                expected_channel_pubkey_sha256=h,
                expected_workload_manifest_sha256=h,
            )
            q = handle.generate_hardware_quote(
                challenge_nonce=ch.challenge_nonce,
                pcr0_sha256=h,
                pcr1_sha256=h,
                pcr2_sha256=h,
                mrsigner_sha256=h,
                ephemeral_channel_pubkey_sha256=h,
                workload_manifest_sha256=h,
                quote_timestamp_ms=int(clock_now[0] * 1000),
            )
            return orch.enclave_attestation.verify_remote_enclave_quote(
                capability_token=tok,
                expected_tenant_id=tenant,
                challenge_id=ch.challenge_id,
                raw_quote=q,
            )

        att_ttl = _mint(ph_short)
        # Advance 6s -> platform handle TTL (5s) expired -> live proof check rejects!
        clock_now[0] += 6.0
        with self.assertRaises(EnclaveAttestationProofError):
            orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=att_ttl.sealed_attestation_proof,
                expected_tenant_id=tenant,
                consume_once=True,
            )

        # Issue long-TTL platform (60s), mint proof, advance 12s (> max_quote_age_ms=10s) -> stale proof rejected!
        ph_long = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="plat-long-ttl",
            vendor_family="NITRO_ENCLAVE",
            tcb_svn=2,
            ttl_ms=60_000,
        )
        att_age = _mint(ph_long)
        clock_now[0] += 12.0
        with self.assertRaises(EnclaveAttestationProofError):
            orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=att_age.sealed_attestation_proof,
                expected_tenant_id=tenant,
                consume_once=True,
            )

        # Mint fresh proof in epoch 1, rotate_endorsement_epoch(invalidate_previous_epochs=True) -> epoch-1 proof rejected!
        att_ep1 = _mint(ph_long)
        orch.enclave_attestation.rotate_endorsement_epoch(invalidate_previous_epochs=True)
        with self.assertRaises(EnclaveAttestationProofError):
            orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=att_ep1.sealed_attestation_proof,
                expected_tenant_id=tenant,
                consume_once=True,
            )


class TestPhase19CausalOrderingRedTeam(unittest.TestCase):
    """Adversarial exploits against `ByzantineCausalOrderingGuard`."""

    def test_causal_blocks_phantom_wormholes_per_sender_holdback_flood_and_poisoned_holdback_griefing(self) -> None:
        clock_now = [1_965_020_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-causal"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-rt-causal",
            subject="rt-causal-bus",
            tenant_id=tenant,
            scopes={"causal:manage", "causal:deliver"},
            ttl_seconds=600,
        )

        a_cred = orch.identity_broker.issue_credential(agent_id="c-honest-a", role=SwarmRole.BUILDER)
        b_cred = orch.identity_broker.issue_credential(agent_id="c-attacker-b", role=SwarmRole.ADVERSARIAL_REDTEAM)

        man = orch.causal_guard.open_causal_session(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-rt-causal-1",
            participant_agents=("c-honest-a", "c-attacker-b"),
            max_holdback_events=6,  # per_sender_cap = 6 // 2 = 3!
        )
        nonce = man.session_signing_nonce

        # 1. Root event (`sum(V) == 1`) claiming a phantom parent OR non-root event omitting parents MUST fail closed!
        phantom_root = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-rt-causal-1",
            event_id="ev-phantom-root",
            event_kind="WORMHOLE",
            vector_clock={"c-honest-a": 0, "c-attacker-b": 1},
            parent_event_hashes=("d" * 64,),
            payload={"bad": True},
            session_signing_nonce=nonce,
        )
        with self.assertRaises(CausalWormholeOrOmissionError):
            orch.causal_guard.ingest_causal_event(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-rt-causal-1",
                signed_event=phantom_root,
            )
        with self.assertRaises(CausalWormholeOrOmissionError):
            sign_causal_event_envelope(
                sender_credential=b_cred,
                tenant_id=tenant,
                session_id="sess-rt-causal-1",
                event_id="ev-omitted-parents",
                event_kind="OMIT",
                vector_clock={"c-honest-a": 1, "c-attacker-b": 1},
                parent_event_hashes=(),
                payload={"bad": True},
                session_signing_nonce=nonce,
            )

        ev_a1 = sign_causal_event_envelope(
            sender_credential=a_cred,
            tenant_id=tenant,
            session_id="sess-rt-causal-1",
            event_id="ev-a-honest-1",
            event_kind="HONEST",
            vector_clock={"c-honest-a": 1, "c-attacker-b": 0},
            parent_event_hashes=(),
            payload={"ok": True},
            session_signing_nonce=nonce,
        )

        # 2. Attacker B buffers a poisoned future wormhole at V={A:1, B:1} with nonexistent parent hash,
        #    and tries to flood holdback past B's per-sender share cap (3)!
        poison_hb = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-rt-causal-1",
            event_id="ev-b-poison-1",
            event_kind="POISON_HB",
            vector_clock={"c-honest-a": 1, "c-attacker-b": 1},
            parent_event_hashes=("c" * 64,),
            payload={"step": 1},
            session_signing_nonce=nonce,
        )
        orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-rt-causal-1",
            signed_event=poison_hb,
        )
        for seq_b in (2, 3):
            ev_b_fill = sign_causal_event_envelope(
                sender_credential=b_cred,
                tenant_id=tenant,
                session_id="sess-rt-causal-1",
                event_id=f"ev-b-fill-{seq_b}",
                event_kind="FILL",
                vector_clock={"c-honest-a": 1, "c-attacker-b": seq_b},
                parent_event_hashes=(ev_a1.event_hash,),
                payload={"step": seq_b},
                session_signing_nonce=nonce,
            )
            orch.causal_guard.ingest_causal_event(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-rt-causal-1",
                signed_event=ev_b_fill,
            )

        # 4th holdback event from B hits B's per-sender cap (3) while leaving room for honest A!
        ev_b_overflow = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-rt-causal-1",
            event_id="ev-b-overflow-4",
            event_kind="FLOOD",
            vector_clock={"c-honest-a": 1, "c-attacker-b": 4},
            parent_event_hashes=(ev_a1.event_hash,),
            payload={"step": 4},
            session_signing_nonce=nonce,
        )
        with self.assertRaises(CausalHoldbackOverflowError):
            orch.causal_guard.ingest_causal_event(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-rt-causal-1",
                signed_event=ev_b_overflow,
            )

        # 3. Honest A's ev_a1 arrives: it delivers cleanly without being griefed by B's poisoned holdback wormhole!
        out_a1 = orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-rt-causal-1",
            signed_event=ev_a1,
        )
        self.assertEqual([r.event_id for r in out_a1.delivered_records], ["ev-a-honest-1"])

        # 4. When B later equivocates at coordinate 5 vs 5, B is slashed and revoked!
        ev_b_ok = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-rt-causal-1",
            event_id="ev-b-legit-1",
            event_kind="LEGIT",
            vector_clock={"c-honest-a": 1, "c-attacker-b": 5},
            parent_event_hashes=(ev_a1.event_hash,),
            payload={"v": 1},
            session_signing_nonce=nonce,
        )
        orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-rt-causal-1",
            signed_event=ev_b_ok,
        )
        ev_b_lie = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-rt-causal-1",
            event_id="ev-b-lie-1",
            event_kind="LIE",
            vector_clock={"c-honest-a": 1, "c-attacker-b": 5},
            parent_event_hashes=(ev_a1.event_hash,),
            payload={"v": 2},
            session_signing_nonce=nonce,
        )
        with self.assertRaises(CausalEquivocationError):
            orch.causal_guard.ingest_causal_event(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-rt-causal-1",
                signed_event=ev_b_lie,
            )
        self.assertTrue(orch.identity_broker.is_agent_revoked("c-attacker-b"))

    def test_causal_holdback_ttl_expiry_still_slashes_post_expiry_sender_equivocation(self) -> None:
        clock_now = [1_965_022_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-post-ttl-eq"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-pttl-eq",
            subject="pttl-router",
            tenant_id=tenant,
            scopes={"causal:manage", "causal:deliver"},
            ttl_seconds=600,
        )
        a_cred = orch.identity_broker.issue_credential(agent_id="pt-a", role=SwarmRole.BUILDER)
        b_cred = orch.identity_broker.issue_credential(agent_id="pt-b", role=SwarmRole.ADVERSARIAL_REDTEAM)
        man = orch.causal_guard.open_causal_session(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-pttl-1",
            participant_agents=("pt-a", "pt-b"),
            holdback_ttl_ms=2_000,
        )
        e_a1 = sign_causal_event_envelope(
            sender_credential=a_cred,
            tenant_id=tenant,
            session_id="sess-pttl-1",
            event_id="pt-a1",
            event_kind="INIT",
            vector_clock={"pt-a": 1, "pt-b": 0},
            parent_event_hashes=(),
            payload={"step": 1},
            session_signing_nonce=man.session_signing_nonce,
        )
        # B submits Fork 1 into holdback (waiting on pt-a1)
        b_fork1 = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-pttl-1",
            event_id="pt-b1-v1",
            event_kind="CMD",
            vector_clock={"pt-a": 1, "pt-b": 1},
            parent_event_hashes=(e_a1.event_hash,),
            payload={"action": "transfer_to_escrow"},
            session_signing_nonce=man.session_signing_nonce,
        )
        b_fork2 = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-pttl-1",
            event_id="pt-b1-v2",
            event_kind="CMD",
            vector_clock={"pt-a": 1, "pt-b": 1},
            parent_event_hashes=(e_a1.event_hash,),
            payload={"action": "drain_to_attacker"},
            session_signing_nonce=man.session_signing_nonce,
        )
        r1 = orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-pttl-1",
            signed_event=b_fork1,
        )
        self.assertEqual(r1.status, CausalDeliveryStatus.BUFFERED_HOLDBACK)

        # Advance clock past holdback_ttl_ms (5s > 2s), deliver e_a1, then B tries to submit Fork 2 at (pt-b, 1)!
        clock_now[0] += 5.0
        orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-pttl-1",
            signed_event=e_a1,
        )
        with self.assertRaises(CausalEquivocationError):
            orch.causal_guard.ingest_causal_event(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-pttl-1",
                signed_event=b_fork2,
            )
        self.assertTrue(orch.identity_broker.is_agent_revoked("pt-b"))

    def test_causal_honest_retransmit_after_holdback_ttl_succeeds_while_modified_payload_slashes(self) -> None:
        clock_now = [1_965_024_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-retransmit"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-retx",
            subject="retx-router",
            tenant_id=tenant,
            scopes={"causal:manage", "causal:deliver"},
            ttl_seconds=600,
        )
        a_cred = orch.identity_broker.issue_credential(agent_id="rx-a", role=SwarmRole.BUILDER)
        b_cred = orch.identity_broker.issue_credential(agent_id="rx-b", role=SwarmRole.INDEPENDENT_VERIFIER)
        man = orch.causal_guard.open_causal_session(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-retx-1",
            participant_agents=("rx-a", "rx-b"),
            holdback_ttl_ms=2_000,
        )
        e_a1 = sign_causal_event_envelope(
            sender_credential=a_cred,
            tenant_id=tenant,
            session_id="sess-retx-1",
            event_id="rx-a1",
            event_kind="INIT",
            vector_clock={"rx-a": 1, "rx-b": 0},
            parent_event_hashes=(),
            payload={"ok": 1},
            session_signing_nonce=man.session_signing_nonce,
        )
        e_b1 = sign_causal_event_envelope(
            sender_credential=b_cred,
            tenant_id=tenant,
            session_id="sess-retx-1",
            event_id="rx-b1",
            event_kind="FOLLOW",
            vector_clock={"rx-a": 1, "rx-b": 1},
            parent_event_hashes=(e_a1.event_hash,),
            payload={"ok": 2},
            session_signing_nonce=man.session_signing_nonce,
        )
        # e_b1 buffered, then expires after 3s
        orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-retx-1",
            signed_event=e_b1,
        )
        clock_now[0] += 3.0
        orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-retx-1",
            signed_event=e_a1,
        )
        # Honest retransmission of the IDENTICAL signed e_b1 succeeds cleanly!
        retx_out = orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-retx-1",
            signed_event=e_b1,
        )
        self.assertEqual([r.event_id for r in retx_out.delivered_records], ["rx-b1"])
        self.assertFalse(orch.identity_broker.is_agent_revoked("rx-b"))


class TestPhase19WatermarkAndSanitizationRedTeam(unittest.TestCase):
    """Adversarial exploits against `CryptographicProvenanceWatermarkGuard`, proof watermarks & sanitization."""

    def test_watermark_blocks_repeated_sentence_quorum_forgery_cross_tenant_ouroboros_and_unanchored_framing(
        self,
    ) -> None:
        clock_now = [1_965_030_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        t_alpha = "tenant-wm-alpha"
        t_beta = "tenant-wm-beta"

        tok_a = orch.policy.mint_scoped_token(
            token_id="tok-wma",
            subject="wm-alpha-op",
            tenant_id=t_alpha,
            scopes={"watermark:issue", "watermark:verify", "watermark:attribute"},
            ttl_seconds=600,
        )
        tok_b = orch.policy.mint_scoped_token(
            token_id="tok-wmb",
            subject="wm-beta-op",
            tenant_id=t_beta,
            scopes={"watermark:verify"},
            ttl_seconds=600,
        )

        # 1. Duplicate repeated sentence cannot satisfy distinct-segment quorum at issuance!
        dup_text = (
            "Identical repeated financial projection sentence across all three lines.\n"
            "Identical repeated financial projection sentence across all three lines.\n"
            "Identical repeated financial projection sentence across all three lines."
        )
        with self.assertRaises(ValueError):
            orch.watermark_guard.issue_watermarked_artifact(
                capability_token=tok_a,
                expected_tenant_id=t_alpha,
                artifact_id="dup-art-bad",
                recipient_id="vendor-1",
                plaintext_content=dup_text,
            )

        valid_doc = (
            "Primary custody keys remain split across five geographically isolated hardware vaults.\n"
            "Automated egress brokers reject unpinned DNS responses before opening outbound sockets.\n"
            "Differential privacy noise draws exclusively from rational integer rejection samplers.\n"
            "Post quantum checkpoint signatures burn each one time Lamport leaf atomically."
        )
        rel = orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok_a,
            expected_tenant_id=t_alpha,
            artifact_id="sec-posture-doc-1",
            recipient_id="partner-suspect-1",
            plaintext_content=valid_doc,
        )

        # 2. Repeating ONLY 1 leaked tagged sentence 4 times to fake `min_matched_segments=3` MUST fail closed!
        one_line = rel.watermarked_text.splitlines()[1]
        repeated_one_line_excerpt = "\n".join([one_line, one_line, one_line, one_line])
        with self.assertRaises(WatermarkAttributionInconclusiveError):
            orch.watermark_guard.attribute_leaked_excerpt(
                capability_token=tok_a,
                expected_tenant_id=t_alpha,
                leaked_excerpt_text=repeated_one_line_excerpt,
            )

        # 3. Cross-tenant tag-stripped Ouroboros self-ingestion is blocked WITHOUT leaking t_alpha's artifact_id!
        stripped_cross = (
            "PRIMARY CUSTODY KEYS REMAIN SPLIT ACROSS FIVE GEOGRAPHICALLY ISOLATED HARDWARE VAULTS! "
            "Automated egress brokers reject unpinned DNS responses before opening outbound sockets."
        )
        with self.assertRaises(OuroborosSelfIngestionError) as ctx:
            orch.watermark_guard.guard_against_self_ingestion(
                capability_token=tok_b,
                expected_tenant_id=t_beta,
                candidate_external_text=stripped_cross,
                source_label="cross-feed",
            )
        self.assertNotIn("sec-posture-doc-1", str(ctx.exception))
        self.assertNotIn(t_alpha, str(ctx.exception))

    def test_watermark_attribution_resists_trailing_dummy_ref_tag_shadowing_and_semicolon_joining(self) -> None:
        clock_now = [1_965_032_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-wm-shadow"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-wm-sh",
            subject="wm-inv",
            tenant_id=tenant,
            scopes={"watermark:issue", "watermark:attribute"},
            ttl_seconds=600,
        )
        prose = (
            "Regional settlement corridors maintained deterministic sub millisecond latency budgets.\n"
            "Enclave attestation policies blocked every unapproved microcode revision automatically.\n"
            "Causal vector barriers prevented out of order execution across partitioned replicas.\n"
            "Threshold custody shards rotated cleanly without exposing raw prime field secrets."
        )
        rel = orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok,
            expected_tenant_id=tenant,
            artifact_id="brief-shadow-1",
            recipient_id="leaker-delta",
            plaintext_content=prose,
        )
        lines = rel.watermarked_text.splitlines()[1:4]

        # 1. Attacker appends dummy `(ref-0000000000000000)` after every genuine tag to shadow `tag_matches[-1]`!
        shadowed_excerpt = "\n".join(f"{ln[:-1]} (ref-0000000000000000)." for ln in lines)
        v_shadow = orch.watermark_guard.attribute_leaked_excerpt(
            capability_token=tok,
            expected_tenant_id=tenant,
            leaked_excerpt_text=shadowed_excerpt,
        )
        self.assertEqual(v_shadow.attributed_recipient_id, "leaker-delta")
        self.assertEqual(v_shadow.matched_segment_count, 3)

        # 2. Attacker strips periods/newlines and joins all 3 tagged sentences with `"; "` onto one line!
        semicolon_joined = "; ".join(ln.rstrip(".") for ln in lines)
        v_semi = orch.watermark_guard.attribute_leaked_excerpt(
            capability_token=tok,
            expected_tenant_id=tenant,
            leaked_excerpt_text=semicolon_joined,
        )
        self.assertEqual(v_semi.attributed_recipient_id, "leaker-delta")
        self.assertEqual(v_semi.matched_segment_count, 3)

    def test_watermark_attribution_handles_multi_recipient_collage_splicing_and_pretagged_issuance(self) -> None:
        clock_now = [1_965_034_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-wm-collage"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-wm-col",
            subject="wm-col-op",
            tenant_id=tenant,
            scopes={"watermark:issue", "watermark:attribute"},
            ttl_seconds=600,
        )

        # 1. Pre-tagged or pre-bannered plaintext at issuance MUST fail closed!
        with self.assertRaises(ProvenanceWatermarkError):
            orch.watermark_guard.issue_watermarked_artifact(
                capability_token=tok,
                expected_tenant_id=tenant,
                artifact_id="pretagged-bad",
                recipient_id="rec-a",
                plaintext_content=(
                    "First sentence with smuggled anchor (ref-deadbeefcafebabe).\n"
                    "Second clean sentence describing sovereign runtime controls.\n"
                    "Third clean sentence describing deterministic ledger proofs."
                ),
            )

        prose = (
            "Sentence one covering isolated hardware root key derivation invariants.\n"
            "Sentence two covering strict causal vector clock delivery preconditions.\n"
            "Sentence three covering zero float rational differential privacy bounds.\n"
            "Sentence four covering post quantum Lamport leaf one time burn rules.\n"
            "Sentence five covering multi witness transparency split view detection.\n"
            "Sentence six covering atomic two phase human escalation receipt safety."
        )
        rel_a = orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok,
            expected_tenant_id=tenant,
            artifact_id="shared-memo-1",
            recipient_id="colluder-one",
            plaintext_content=prose,
        )
        rel_b = orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok,
            expected_tenant_id=tenant,
            artifact_id="shared-memo-1",
            recipient_id="colluder-two",
            plaintext_content=prose,
        )
        # 2. Collage splicing 3 sentences from colluder-one + 3 sentences from colluder-two raises
        #    WatermarkCollusionDetectedError naming BOTH colluders!
        collage = "\n".join(rel_a.watermarked_text.splitlines()[1:4] + rel_b.watermarked_text.splitlines()[4:7])
        with self.assertRaises(WatermarkCollusionDetectedError) as col_ctx:
            orch.watermark_guard.attribute_leaked_excerpt(
                capability_token=tok,
                expected_tenant_id=tenant,
                leaked_excerpt_text=collage,
            )
        self.assertEqual(col_ctx.exception.attributed_recipients, ("colluder-one", "colluder-two"))

    def test_ouroboros_guard_blocks_boilerplate_diluted_and_2100_word_prefixed_synthetic_prose(self) -> None:
        clock_now = [1_965_036_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-ouroboros"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-ouro",
            subject="rag-ingestor",
            tenant_id=tenant,
            scopes={"watermark:issue", "watermark:verify"},
            ttl_seconds=600,
        )
        prose = (
            "Sovereign enclave workers bind ephemeral channel public keys directly inside hardware quotes.\n"
            "Vector clock barriers buffer out of order network arrivals inside quota isolated queues.\n"
            "Provenance micro anchors enable deterministic leak attribution across partial document excerpts."
        )
        orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok,
            expected_tenant_id=tenant,
            artifact_id="ouro-source-1",
            recipient_id="reader-1",
            plaintext_content=prose,
        )
        # Take ONE tag-stripped sentence (so segment_overlap == 1 < 2, forcing the 5-word shingle path!)
        one_stripped_sentence = (
            "Sovereign enclave workers bind ephemeral channel public keys directly inside hardware quotes"
        )
        # Pad with 2,200 distinct non-repeating unrelated prefix words (defeating both 35% candidate-denominator
        # dilution AND the old 2,048-shingle prefix truncation!).
        prefix_words = " ".join(f" meteorologystation{i} barometricreading{i}" for i in range(1_150))
        padded_attack_doc = f"{prefix_words}. {one_stripped_sentence}."

        with self.assertRaises(OuroborosSelfIngestionError):
            orch.watermark_guard.guard_against_self_ingestion(
                capability_token=tok,
                expected_tenant_id=tenant,
                candidate_external_text=padded_attack_doc,
                source_label="padded-web-scrape",
            )

    def test_watermark_ledger_fallback_attributes_leak_after_512_issuance_cache_pressure(self) -> None:
        clock_now = [1_965_038_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        tenant = "tenant-rt-wm-lru"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-wm-lru",
            subject="wm-lru-op",
            tenant_id=tenant,
            scopes={"watermark:issue", "watermark:verify", "watermark:attribute"},
            ttl_seconds=600,
        )
        early_doc = (
            "Early archival intelligence report covering cross border liquidity reserve ratios.\n"
            "Hardware attested settlement engines enforced deterministic zero float margin checks.\n"
            "Multi custodian threshold quorums authorized emergency circuit breaker recovery steps."
        )
        early_rel = orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok,
            expected_tenant_id=tenant,
            artifact_id="early-art-000",
            recipient_id="early-leaker-0",
            plaintext_content=early_doc,
        )

        # Issue 520 subsequent artifacts in the same tenant to evict `early-art-000` from the 512-entry in-memory cache!
        filler_doc = (
            "Routine operational status bulletin confirming nominal telemetry across all regional clusters.\n"
            "Scheduled key rotation ceremonies completed within standard maintenance window budgets.\n"
            "Zero anomalous egress connection attempts were recorded across perimeter firewall logs."
        )
        for idx in range(1, 521):
            orch.watermark_guard.issue_watermarked_artifact(
                capability_token=tok,
                expected_tenant_id=tenant,
                artifact_id=f"filler-art-{idx:04d}",
                recipient_id=" benign-reader",
                plaintext_content=filler_doc,
            ) if False else orch.watermark_guard.issue_watermarked_artifact(
                capability_token=tok,
                expected_tenant_id=tenant,
                artifact_id=f"filler-art-{idx:04d}",
                recipient_id="benign-reader",
                plaintext_content=filler_doc,
            )

        self.assertNotIn(
            ("early-art-000", "early-leaker-0", 1),
            orch.watermark_guard._issuances[tenant],
        )

        # 1. Ouroboros guard STILL blocks tag-stripped prose from evicted `early-art-000` via `_archived_shingles`!
        with self.assertRaises(OuroborosSelfIngestionError):
            orch.watermark_guard.guard_against_self_ingestion(
                capability_token=tok,
                expected_tenant_id=tenant,
                candidate_external_text=early_doc,
                source_label="post-eviction-rag",
            )

        # 2. Leak attribution STILL attributes & mints a valid proof for `early-leaker-0` via TamperEvidentAuditLog fallback!
        verdict = orch.watermark_guard.attribute_leaked_excerpt(
            capability_token=tok,
            expected_tenant_id=tenant,
            leaked_excerpt_text="\n".join(early_rel.watermarked_text.splitlines()[1:]),
        )
        self.assertEqual(verdict.attributed_recipient_id, "early-leaker-0")
        orch.watermark_guard.verify_watermark_attribution_proof(
            sealed_attribution_proof=verdict.sealed_attribution_proof,
            expected_tenant_id=tenant,
            expected_artifact_id="early-art-000",
            expected_recipient_id="early-leaker-0",
            consume_once=True,
        )

    def test_phase19_kv_split_secrets_worms_cf_base64_and_8192_proof_watermark_across_all_three_engines(
        self,
    ) -> None:
        clock_now = [1_965_040_000.0]
        orch = _build_redteam_v10_orchestrator(clock_now)
        sec = "v10_kv_split_secret_662299"
        orch.register_runtime_secret(sec)
        tenant = "tenant-rt-v10-san"
        tok = orch.policy.mint_scoped_token(
            token_id="tok-v10-san",
            subject="v10-san-op",
            tenant_id=tenant,
            scopes={
                "enclave:admin",
                "enclave:attest",
                "causal:manage",
                "causal:deliver",
                "watermark:issue",
                "watermark:attribute",
            },
            ttl_seconds=600,
        )

        # 1. Key+value split secret, owner_tenant bleed, Cf/BiDi & >16KB padded Base64 AKIA blocked!
        a1 = orch.identity_broker.issue_credential(agent_id="san-a1", role=SwarmRole.BUILDER)
        a2 = orch.identity_broker.issue_credential(agent_id="san-a2", role=SwarmRole.INDEPENDENT_VERIFIER)
        cm = orch.causal_guard.open_causal_session(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-san-v10",
            participant_agents=("san-a1", "san-a2"),
        )
        ev_kv_sec = sign_causal_event_envelope(
            sender_credential=a1,
            tenant_id=tenant,
            session_id="sess-san-v10",
            event_id="ev-kv-sec",
            event_kind="TEST",
            vector_clock={"san-a1": 1, "san-a2": 0},
            parent_event_hashes=(),
            payload={sec[:12]: sec[12:]},
            session_signing_nonce=cm.session_signing_nonce,
        )
        with self.assertRaises(CausalOrderingError):
            orch.causal_guard.ingest_causal_event(
                capability_token=tok,
                expected_tenant_id=tenant,
                session_id="sess-san-v10",
                signed_event=ev_kv_sec,
            )
        with self.assertRaises(CausalOrderingError):
            sign_causal_event_envelope(
                sender_credential=a1,
                tenant_id=tenant,
                session_id="sess-san-v10",
                event_id="ev-bleed",
                event_kind="TEST",
                vector_clock={"san-a1": 1, "san-a2": 0},
                parent_event_hashes=(),
                payload={"owner_tenant": "victim-org"},
                session_signing_nonce=cm.session_signing_nonce,
            )
        with self.assertRaises(CausalOrderingError):
            sign_causal_event_envelope(
                sender_credential=a1,
                tenant_id=tenant,
                session_id="sess-san-v10",
                event_id="ev-bidi",
                event_kind="TEST",
                vector_clock={"san-a1": 1, "san-a2": 0},
                parent_event_hashes=(),
                payload={"note": "hidden \u202e bidi"},
                session_signing_nonce=cm.session_signing_nonce,
            )

        huge_b64_akia = base64.b64encode(("Z" * 14_000 + " key AKIAIOSFODNN7EXAMPLE end").encode("utf-8")).decode(
            "ascii"
        )
        with self.assertRaises(ProvenanceWatermarkError):
            orch.watermark_guard.issue_watermarked_artifact(
                capability_token=tok,
                expected_tenant_id=tenant,
                artifact_id="art-b64-akia",
                recipient_id="rec-1",
                plaintext_content=(
                    f"First paragraph carrying encoded blob {huge_b64_akia}.\n"
                    "Second paragraph with normal operational text for testing.\n"
                    "Third paragraph with normal operational text for testing."
                ),
            )
        with self.assertRaises((ValueError, RemoteEnclaveAttestationError)):
            orch.enclave_attestation.revoke_platform_id(
                capability_token=tok,
                expected_tenant_id=tenant,
                platform_id="plat-1",
                reason="hidden \u202e bidi control",
            )

        # 2. Forged non-header proof claims & >8,192 monotonic watermark eviction replay blocked in ALL 3 engines!
        h = hashlib.sha256(b"wm-enc").hexdigest()
        orch.enclave_attestation.register_measurement_policy(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy=EnclaveMeasurementPolicy(
                policy_id="pol-wm-1",
                tenant_id=tenant,
                vendor_family="TDX",
                allowed_pcr0_sha256=frozenset({h}),
                allowed_pcr1_sha256=frozenset({h}),
                allowed_pcr2_sha256=frozenset({h}),
                allowed_mrsigner_sha256=frozenset({h}),
                min_tcb_svn=1,
            ),
        )
        ph = orch.enclave_attestation.issue_platform_signing_handle(
            capability_token=tok,
            expected_tenant_id=tenant,
            platform_id="plat-wm-1",
            vendor_family="TDX",
            tcb_svn=2,
        )
        ech = orch.enclave_attestation.issue_attestation_challenge(
            capability_token=tok,
            expected_tenant_id=tenant,
            policy_id="pol-wm-1",
            expected_channel_pubkey_sha256=h,
            expected_workload_manifest_sha256=h,
        )
        eq = ph.generate_hardware_quote(
            challenge_nonce=ech.challenge_nonce,
            pcr0_sha256=h,
            pcr1_sha256=h,
            pcr2_sha256=h,
            mrsigner_sha256=h,
            ephemeral_channel_pubkey_sha256=h,
            workload_manifest_sha256=h,
            quote_timestamp_ms=int(clock_now[0] * 1000),
        )
        enc_att = orch.enclave_attestation.verify_remote_enclave_quote(
            capability_token=tok,
            expected_tenant_id=tenant,
            challenge_id=ech.challenge_id,
            raw_quote=eq,
        )
        enc_doc = dict(
            orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=enc_att.sealed_attestation_proof,
                expected_tenant_id=tenant,
                expected_policy_id="pol-wm-1",
                consume_once=True,
            )
        )

        ev_ok = sign_causal_event_envelope(
            sender_credential=a1,
            tenant_id=tenant,
            session_id="sess-san-v10",
            event_id="ev-ok-wm",
            event_kind="OK",
            vector_clock={"san-a1": 1, "san-a2": 0},
            parent_event_hashes=(),
            payload={"clean": 1},
            session_signing_nonce=cm.session_signing_nonce,
        )
        c_out = orch.causal_guard.ingest_causal_event(
            capability_token=tok,
            expected_tenant_id=tenant,
            session_id="sess-san-v10",
            signed_event=ev_ok,
        )
        c_proof = c_out.delivered_records[0].sealed_causal_proof
        c_doc = dict(
            orch.causal_guard.verify_causal_delivery_proof(
                sealed_causal_proof=c_proof,
                expected_tenant_id=tenant,
                expected_session_id="sess-san-v10",
                expected_event_id="ev-ok-wm",
                expected_event_hash=ev_ok.event_hash,
                consume_once=True,
            )
        )

        wm_rel = orch.watermark_guard.issue_watermarked_artifact(
            capability_token=tok,
            expected_tenant_id=tenant,
            artifact_id="wm-art-proof-1",
            recipient_id="rec-wm-1",
            plaintext_content=(
                "Alpha segment describing deterministic verification across swarm layers.\n"
                "Bravo segment describing isolated key derivation across hardware roots.\n"
                "Charlie segment describing monotonic audit sequence watermark guards."
            ),
        )
        wm_verd = orch.watermark_guard.attribute_leaked_excerpt(
            capability_token=tok,
            expected_tenant_id=tenant,
            leaked_excerpt_text=wm_rel.watermarked_text,
        )
        wm_doc = dict(
            orch.watermark_guard.verify_watermark_attribution_proof(
                sealed_attribution_proof=wm_verd.sealed_attribution_proof,
                expected_tenant_id=tenant,
                expected_artifact_id="wm-art-proof-1",
                expected_recipient_id="rec-wm-1",
                consume_once=True,
            )
        )

        # Forged non-header claims re-sealed under active keyring MUST fail ledger_details cross-checks!
        forged_enc = orch.keyring.seal(
            purpose=ENCLAVE_ATTESTATION_PROOF_PURPOSE,
            payload=json.dumps(dict(enc_doc, tcb_svn=999), separators=(",", ":"), sort_keys=True).encode("utf-8"),
        )
        with self.assertRaises(EnclaveAttestationProofError):
            orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=forged_enc,
                expected_tenant_id=tenant,
                consume_once=False,
            )

        forged_c = orch.keyring.seal(
            purpose=CAUSAL_DELIVERY_PROOF_PURPOSE,
            payload=json.dumps(dict(c_doc, sender_seq=99), separators=(",", ":"), sort_keys=True).encode("utf-8"),
        )
        with self.assertRaises(CausalDeliveryProofError):
            orch.causal_guard.verify_causal_delivery_proof(
                sealed_causal_proof=forged_c,
                expected_tenant_id=tenant,
                expected_session_id="sess-san-v10",
                expected_event_id="ev-ok-wm",
                expected_event_hash=ev_ok.event_hash,
                consume_once=False,
            )

        forged_wm = orch.keyring.seal(
            purpose=WATERMARK_ATTRIBUTION_PROOF_PURPOSE,
            payload=json.dumps(dict(wm_doc, matched_segment_count=99), separators=(",", ":"), sort_keys=True).encode(
                "utf-8"
            ),
        )
        with self.assertRaises(WatermarkProofError):
            orch.watermark_guard.verify_watermark_attribution_proof(
                sealed_attribution_proof=forged_wm,
                expected_tenant_id=tenant,
                expected_artifact_id="wm-art-proof-1",
                expected_recipient_id="rec-wm-1",
                consume_once=False,
            )

        # Simulate >8,192 subsequent proof consumptions and confirm monotonic watermark STILL blocks replay!
        orch.enclave_attestation._evicted_proof_seq_watermark = int(enc_doc["audit_seq"]) + 10_000
        orch.enclave_attestation._consumed_proof_seqs.clear()
        orch.causal_guard._evicted_proof_seq_watermark = int(c_doc["audit_seq"]) + 10_000
        orch.causal_guard._consumed_proof_seqs.clear()
        orch.watermark_guard._evicted_proof_seq_watermark = int(wm_doc["audit_seq"]) + 10_000
        orch.watermark_guard._consumed_proof_seqs.clear()

        with self.assertRaises(EnclaveAttestationProofError):
            orch.enclave_attestation.verify_enclave_attestation_proof(
                sealed_attestation_proof=enc_att.sealed_attestation_proof,
                expected_tenant_id=tenant,
                consume_once=True,
            )
        with self.assertRaises(CausalDeliveryProofError):
            orch.causal_guard.verify_causal_delivery_proof(
                sealed_causal_proof=c_proof,
                expected_tenant_id=tenant,
                expected_session_id="sess-san-v10",
                expected_event_id="ev-ok-wm",
                expected_event_hash=ev_ok.event_hash,
                consume_once=True,
            )
        with self.assertRaises(WatermarkProofError):
            orch.watermark_guard.verify_watermark_attribution_proof(
                sealed_attribution_proof=wm_verd.sealed_attribution_proof,
                expected_tenant_id=tenant,
                expected_artifact_id="wm-art-proof-1",
                expected_recipient_id="rec-wm-1",
                consume_once=True,
            )


if __name__ == "__main__":
    unittest.main()
