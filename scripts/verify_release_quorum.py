#!/usr/bin/env python3
"""End-to-End Deterministic Pre-Deploy Release Quorum Gate.

Ties the complete 6-phase North Star verification stack into an unforgeable
pre-deploy ceremony:
1. Computes a canonical, symlink-rejecting SHA-256 tree digest over ALL governed
   repository surfaces (`AGENTS.md`, `requirements*.txt`, `.github/`, `src/`,
   `scripts/`, `tests/`, `requirements/`).
2. Executes all four deterministic static & architectural gates (`policy_gate`,
   `supply_chain_gate`, `proof_bundle_gate`, `detect_untracked_module_drift`).
3. Verifies zero-shared-secret per-agent `asig1.*` signatures + one-time ceremony
   `challenge_nonce` via `AgentIdentityBroker` and evaluates BFT Separation-of-Powers
   quorum + highest-precedence `REJECT` veto rules via `VerificationQuorumGate`.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import hashlib
import os
from pathlib import Path
import secrets
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.supply_chain_gate import scan_supply_chain
from src.runtime.swarm_consensus import (
    AttestationVerdict,
    QuorumReleaseDecision,
    SwarmConsensusError,
    SwarmRole,
    VerificationQuorumGate,
)
from src.security.agent_identity import (
    AgentIdentityBroker,
    AgentIdentityError,
    VerifiedAgentAttestation,
)
from src.security.crypto_agility import CryptoAgileKeyRing
from src.telemetry.audit_chain import TamperEvidentAuditLog


class ReleaseGateError(PermissionError):
    """Raised when any static gate, tree-integrity check, or brokered BFT quorum check fails."""


def _check_no_symlink_ancestors(target: Path, label: str) -> Path:
    probe = target if target.is_absolute() else (Path.cwd() / target)
    if probe.is_symlink():
        raise ReleaseGateError(f"Symlinked {label} forbidden: {target}")
    checked = Path(probe.anchor)
    for part in probe.parts[1:]:
        checked = checked / part
        if checked.is_symlink():
            raise ReleaseGateError(f"{label} traverses symlinked directory: {checked}")
    return probe


def compute_governed_tree_sha256(repo_root: Path) -> str:
    """Compute canonical length-prefixed SHA-256 tree digest across all governed repo surfaces."""
    if not isinstance(repo_root, Path):
        raise TypeError("repo_root must be a Path.")
    safe_root_probe = _check_no_symlink_ancestors(repo_root, "repo_root")
    resolved_root = safe_root_probe.resolve()
    if not resolved_root.is_dir():
        raise ReleaseGateError(f"Repository root directory not found: {repo_root}")

    file_records: list[tuple[str, str]] = []

    # Top-level governed files (`AGENTS.md`, `LICENSE`, `README.md`, `SECURITY.md`, `pyproject.toml`, and `requirements*.txt`)
    for top_item in sorted(resolved_root.iterdir()):
        is_governed_top = top_item.name in (
            "AGENTS.md",
            "LICENSE",
            "README.md",
            "SECURITY.md",
            "pyproject.toml",
        ) or (
            top_item.name.startswith("requirements") and top_item.suffix == ".txt"
        )
        if not is_governed_top:
            continue
        if top_item.is_symlink():
            raise ReleaseGateError(f"Symlinked top-level governed file forbidden: {top_item.name}")
        if top_item.is_file():
            file_records.append((top_item.name, hashlib.sha256(top_item.read_bytes()).hexdigest()))

    # Hash full `.github` (workflows + composite actions), `src`, `scripts`, `tests`, and `requirements/`
    governed_dirs = (".github", "src", "scripts", "tests", "requirements")
    for rel_dir in governed_dirs:
        cur = resolved_root / rel_dir
        if cur.is_symlink():
            raise ReleaseGateError(f"Symlinked governed directory forbidden: {rel_dir}")
        if not cur.exists() or not cur.is_dir():
            continue

        for walk_root_str, dirnames, filenames in os.walk(cur, followlinks=False):
            walk_root = Path(walk_root_str)
            dirnames.sort()
            kept_dirs: list[str] = []
            for dname in dirnames:
                dp = walk_root / dname
                if dp.is_symlink():
                    rel_d = dp.relative_to(resolved_root).as_posix()
                    raise ReleaseGateError(f"Symlinked subdirectory forbidden under governed surface: {rel_d}")
                if dname == "__pycache__":
                    for pyc_child in sorted(dp.iterdir()):
                        rel_c = pyc_child.relative_to(resolved_root).as_posix()
                        if pyc_child.is_symlink() or not pyc_child.is_file() or pyc_child.suffix != ".pyc":
                            raise ReleaseGateError(f"Unauthorized non-bytecode entry inside __pycache__: {rel_c}")
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fp = walk_root / fname
                rel_f = fp.relative_to(resolved_root).as_posix()
                if fp.is_symlink() or not fp.is_file():
                    raise ReleaseGateError(f"Non-regular or symlinked file forbidden in governed tree: {rel_f}")
                digest = hashlib.sha256(fp.read_bytes()).hexdigest()
                file_records.append((rel_f, digest))

    if not file_records:
        raise ReleaseGateError("No governed files found to hash in repository root.")

    file_records.sort(key=lambda item: item[0])
    tree_hasher = hashlib.sha256()
    tree_hasher.update(b"governed-tree-v1\n")
    for rel_posix, sha_hex in file_records:
        entry = f"{len(rel_posix)}:{rel_posix}={sha_hex}\n".encode("utf-8")
        tree_hasher.update(entry)
    return tree_hasher.hexdigest()


def evaluate_brokered_quorum(
    *,
    proposal_id: str,
    challenge_nonce: str,
    expected_artifact_sha256: str,
    expected_proof_bundle_sha256: str,
    agent_attestations: Sequence[str],
    identity_broker: AgentIdentityBroker,
    quorum_gate: VerificationQuorumGate,
    min_verifiers: int = 1,
    min_redteam: int = 1,
) -> QuorumReleaseDecision:
    """Verify isolated per-agent `asig1.*` credentials + one-time ceremony nonce, preserving veto precedence."""
    if not isinstance(identity_broker, AgentIdentityBroker):
        raise TypeError("identity_broker must be an AgentIdentityBroker.")
    if not isinstance(quorum_gate, VerificationQuorumGate):
        raise TypeError("quorum_gate must be a VerificationQuorumGate.")
    if not isinstance(agent_attestations, Sequence) or isinstance(agent_attestations, (str, bytes)):
        raise TypeError("agent_attestations must be a Sequence of asig1 attestation strings.")
    if not agent_attestations:
        raise SwarmConsensusError("No agent attestations supplied.")
    if len(agent_attestations) > VerificationQuorumGate.MAX_ATTESTATIONS_PER_QUORUM:
        raise SwarmConsensusError(
            f"Attestation batch ({len(agent_attestations)}) exceeds MAX_ATTESTATIONS_PER_QUORUM."
        )

    bridged_envelopes: list[str] = []
    verified_records: list[VerifiedAgentAttestation] = []
    first_identity_error: AgentIdentityError | None = None
    has_target_bound_veto = False

    for raw_sig in agent_attestations:
        try:
            verified = identity_broker.verify_agent_attestation(
                signed_attestation=raw_sig,
                expected_proposal_id=proposal_id,
                expected_challenge_nonce=challenge_nonce,
            )
        except AgentIdentityError as exc:
            if first_identity_error is None:
                first_identity_error = exc
            continue

        verified_records.append(verified)
        if (
            verified.verdict == AttestationVerdict.REJECT
            and verified.proposal_id == proposal_id
            and verified.artifact_sha256 == expected_artifact_sha256
            and verified.proof_bundle_sha256 == expected_proof_bundle_sha256
        ):
            has_target_bound_veto = True

        bridged_envelopes.append(
            quorum_gate.sign_attestation(
                proposal_id=verified.proposal_id,
                agent_id=verified.agent_id,
                role=verified.role,
                verdict=verified.verdict,
                artifact_sha256=verified.artifact_sha256,
                proof_bundle_sha256=verified.proof_bundle_sha256,
                evidence_summary=verified.evidence_summary,
            )
        )

    # If a valid target-bound REJECT veto exists, let VerificationQuorumGate audit & raise QuorumVetoError first!
    if has_target_bound_veto:
        quorum_gate.evaluate_quorum(
            proposal_id=proposal_id,
            expected_artifact_sha256=expected_artifact_sha256,
            expected_proof_bundle_sha256=expected_proof_bundle_sha256,
            sealed_attestations=bridged_envelopes,
            min_verifiers=min_verifiers,
            min_redteam=min_redteam,
        )

    if first_identity_error is not None:
        raise first_identity_error

    decision = quorum_gate.evaluate_quorum(
        proposal_id=proposal_id,
        expected_artifact_sha256=expected_artifact_sha256,
        expected_proof_bundle_sha256=expected_proof_bundle_sha256,
        sealed_attestations=bridged_envelopes,
        min_verifiers=min_verifiers,
        min_redteam=min_redteam,
    )

    # Burn the ceremony challenge_nonce atomically once a valid release certificate is approved
    identity_broker.consume_challenge_nonce(
        expected_challenge_nonce=challenge_nonce,
        expected_proposal_id=proposal_id,
    )
    return decision


def verify_repository_release(
    *,
    repo_root: Path,
    bundle_path: Path,
    proposal_id: str,
    challenge_nonce: str,
    agent_attestations: Sequence[str],
    identity_broker: AgentIdentityBroker,
    quorum_gate: VerificationQuorumGate,
    min_verifiers: int = 1,
    min_redteam: int = 1,
) -> QuorumReleaseDecision:
    """Run all 4 static/drift gates, hash live governed tree & proof bundle, and verify brokered quorum."""
    safe_root = _check_no_symlink_ancestors(repo_root, "repo_root").resolve()
    safe_bundle = _check_no_symlink_ancestors(bundle_path, "bundle_path").resolve()
    if not safe_bundle.is_relative_to(safe_root) or not safe_bundle.is_file():
        raise ReleaseGateError(f"Proof bundle must be a regular file inside repo_root: {bundle_path}")

    # 1. Deterministic AST Policy Gate
    ast_targets = [safe_root / d for d in ("src", "scripts", "tests") if (safe_root / d).exists()]
    ast_v = scan_paths(ast_targets)
    if ast_v:
        raise ReleaseGateError(f"AST policy gate failed at {ast_v[0].path}:{ast_v[0].line} [{ast_v[0].rule}].")

    # 2. Supply-Chain & Workflow Hardening Gate
    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise ReleaseGateError(f"Supply-chain gate failed at {sc_v[0].path}:{sc_v[0].line} [{sc_v[0].rule}].")

    # 3. Mechanical Proof-Bundle AST Gate
    pb_v = validate_proof_bundle(safe_bundle, safe_root)
    if pb_v:
        raise ReleaseGateError(f"Proof-Bundle gate failed [{pb_v[0].field}]: {pb_v[0].detail}")

    # 4. Architectural Untracked Module Drift Check
    drift = detect_untracked_module_drift(safe_root, safe_bundle)
    if drift:
        raise ReleaseGateError(f"Untracked module drift detected: {drift[0]}")

    # 5. Compute live governed tree & proof bundle SHA-256 digests
    live_tree_sha256 = compute_governed_tree_sha256(safe_root)
    live_bundle_sha256 = hashlib.sha256(safe_bundle.read_bytes()).hexdigest()

    # 6. Verify isolated per-agent cryptographic quorum bound to live digests
    try:
        return evaluate_brokered_quorum(
            proposal_id=proposal_id,
            challenge_nonce=challenge_nonce,
            expected_artifact_sha256=live_tree_sha256,
            expected_proof_bundle_sha256=live_bundle_sha256,
            agent_attestations=agent_attestations,
            identity_broker=identity_broker,
            quorum_gate=quorum_gate,
            min_verifiers=min_verifiers,
            min_redteam=min_redteam,
        )
    except (AgentIdentityError, SwarmConsensusError) as exc:
        raise ReleaseGateError(f"Brokered BFT quorum rejected release: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify pre-deploy repository gates and brokered BFT swarm quorum.")
    parser.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root directory.")
    parser.add_argument("--bundle", default="PROOF_BUNDLE.json", help="Relative or absolute PROOF_BUNDLE.json path.")
    parser.add_argument("--proposal-id", default="release-ceremony-v1", help="Release proposal identifier.")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Execute an end-to-end live repository ceremony check with ephemeral isolated agent credentials.",
    )
    args = parser.parse_args(argv)

    if not args.self_test:
        print("[USAGE_ERROR] Pass --self-test for standalone CLI ceremony verification.", file=sys.stderr)
        return 2

    root = Path(args.repo_root)
    b_arg = Path(args.bundle)
    bundle_path = b_arg if b_arg.is_absolute() else (root / b_arg)

    try:
        resolved_root = _check_no_symlink_ancestors(root, "repo_root").resolve()
        resolved_bundle = _check_no_symlink_ancestors(bundle_path, "bundle_path").resolve()
        if not resolved_bundle.is_relative_to(resolved_root) or not resolved_bundle.is_file():
            raise ReleaseGateError(f"Invalid bundle path: {bundle_path}")

        tree_sha = compute_governed_tree_sha256(resolved_root)
        bundle_sha = hashlib.sha256(resolved_bundle.read_bytes()).hexdigest()

        broker = AgentIdentityBroker(secrets.token_bytes(64))
        ring = CryptoAgileKeyRing(minimum_algorithm="HMAC-SHA512")
        ring.add_key(kid="rel-k1", key_material=secrets.token_bytes(64), algorithm="HMAC-SHA512", make_active=True)
        audit = TamperEvidentAuditLog(secrets.token_bytes(32))
        q_gate = VerificationQuorumGate(keyring=ring, audit_log=audit)

        nonce = broker.issue_challenge_nonce(proposal_id=args.proposal_id, ttl_seconds=120)
        b_cred = broker.issue_credential(agent_id="builder-primary", role=SwarmRole.BUILDER, ttl_seconds=120)
        v_cred = broker.issue_credential(agent_id="verifier-independent", role=SwarmRole.INDEPENDENT_VERIFIER, ttl_seconds=120)
        rt_cred = broker.issue_credential(agent_id="redteam-adversarial", role=SwarmRole.ADVERSARIAL_REDTEAM, ttl_seconds=120)

        sigs = [
            b_cred.sign_proposal_attestation(
                proposal_id=args.proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=tree_sha,
                proof_bundle_sha256=bundle_sha,
                challenge_nonce=nonce,
                evidence_summary="Candidate governed tree built cleanly.",
            ),
            v_cred.sign_proposal_attestation(
                proposal_id=args.proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=tree_sha,
                proof_bundle_sha256=bundle_sha,
                challenge_nonce=nonce,
                evidence_summary="All formal invariant suites verified.",
            ),
            rt_cred.sign_proposal_attestation(
                proposal_id=args.proposal_id,
                verdict=AttestationVerdict.APPROVE,
                artifact_sha256=tree_sha,
                proof_bundle_sha256=bundle_sha,
                challenge_nonce=nonce,
                evidence_summary="All adversarial Red-Team suites passed.",
            ),
        ]

        decision = verify_repository_release(
            repo_root=resolved_root,
            bundle_path=resolved_bundle,
            proposal_id=args.proposal_id,
            challenge_nonce=nonce,
            agent_attestations=sigs,
            identity_broker=broker,
            quorum_gate=q_gate,
        )
        q_gate.verify_release_certificate(
            sealed_certificate=decision.sealed_certificate,
            expected_proposal_id=args.proposal_id,
            expected_artifact_sha256=tree_sha,
            expected_proof_bundle_sha256=bundle_sha,
        )
        audit.verify_integrity(expected_count=1, expected_head_hash=audit.head_hash())
    except (ReleaseGateError, ValueError, TypeError) as exc:
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 1

    print(
        f"[PASS] Pre-deploy release quorum verified for '{args.proposal_id}' "
        f"(tree_sha256={tree_sha[:16]}..., bundle_sha256={bundle_sha[:16]}...)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
