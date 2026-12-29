"""Cryptographic Commit-and-Reveal Anti-Collusion & Anti-Front-Running Ceremony.

Defeats multi-agent answer herding, copy-cat Sybil voting, and tolerance-boundary
median skewing in BFT multi-model consensus:
1. Hiding & Binding Phase-A Sealed Commitments (`COMMIT_OPEN`):
   - Before any plaintext candidate output enters the coordinator, each
     `AgentIdentityBroker` replica computes a 256-bit blinded commitment:
       `C_i = SHA-256("vsk-commit-reveal-v1" || len:tenant_id || len:ceremony_id ||`
       `              len:canonical_agent_id || blinding_nonce_64hex || proposal_sha256)`
     and signs `C_i` with its isolated HKDF `AgentSigningCredential` (`asig1`) bound
     to the ceremony's active challenge nonce and `context_sha256`.
   - Any replica submitting two conflicting commitments in Phase A is immediately
     auto-revoked in `AgentIdentityBroker` (`COMMIT_PHASE_EQUIVOCATION_REVOKED`).
2. Immutable Commit-Phase Freeze (`seal_commit_phase` -> `REVEAL_OPEN`):
   - Requires `>= quorum_size` distinct valid commitments before transitioning from
     `COMMIT_OPEN` to `REVEAL_OPEN`, computing an RFC 6962 `0x00`/`0x01` Merkle root
     over all locked `(canonical_agent_id, commitment_sha256)` leaves and anchoring
     it to `TamperEvidentAuditLog` (`COMMIT_REVEAL_PHASE_A_SEALED`).
   - Zero late commitments or commitment modifications can enter after sealing!
3. Zero-Framing Reveal Verification, Bait-and-Switch Auto-Revocation & BFT Quorum Bridge:
   - Replicas sign BOTH `canonical_proposal_sha256(candidate_output)` AND
     `vsk-reveal-nonce-v1:<blinding_nonce_hex>` inside their HKDF `asig1` envelope.
   - Unsigned relay/caller tampering of `candidate_output` or `blinding_nonce_hex`
     is rejected *before* any slashing check so an honest replica can NEVER be framed!
   - Genuine replica-signed Phase-C equivocators, poisoners, and bait-and-switch
     front-runners are immediately auto-revoked in `AgentIdentityBroker`!
   - Failed reveal quorums unconditionally burn `reveal_challenge_nonce` to block
     post-reveal front-running fallback, while successful quorums produce verified
     `ReplicaProposalSubmission`s and ledger-anchored `ceremony:commit-reveal-v1` proofs.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import math
import re
import threading
import time
from types import MappingProxyType
from typing import Callable
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.runtime.semantic_quorum_verifier import (
    ReplicaProposalSubmission,
    canonical_proposal_sha256,
)
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.agent_identity import (
    AgentIdentityBroker,
    AgentIdentityError,
    AgentSigningCredential,
)
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


COMMIT_REVEAL_PROOF_PURPOSE = "ceremony:commit-reveal-v1"
REVEAL_NONCE_SUMMARY_PREFIX = "vsk-reveal-nonce-v1:"

MAX_PAYLOAD_STRING_CHARS = 8_192
MAX_MAPPING_KEYS = 256
MAX_PAYLOAD_NODES = 1_024

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
# Forbids ':' and '|' and caps length at 48 so f"commit:{ceremony_id}" is <= 55 chars and collision-free!
_CEREMONY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,48}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_TENANT_KEY_ALIASES = frozenset(
    {
        "tenantid",
        "tid",
        "ownertenant",
        "ownertenantid",
        "sourcetenant",
        "sourcetenantid",
        "targettenant",
        "targettenantid",
    }
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class CommitRevealError(PermissionError):
    """Base fail-closed error for commit-and-reveal anti-collusion ceremonies."""


class CommitRevealPhaseError(CommitRevealError):
    """Raised when an operation is invoked in the wrong ceremony lifecycle phase or after expiry."""


class CommitRevealQuorumError(CommitRevealError):
    """Raised when fewer than `quorum_size` valid commitments or honest reveals survive."""


class CommitRevealProofVerificationError(CommitRevealError):
    """Raised when a `ceremony:commit-reveal-v1` proof fails verification or is replayed."""


class CeremonyPhase(str, Enum):
    COMMIT_OPEN = "COMMIT_OPEN"
    REVEAL_OPEN = "REVEAL_OPEN"
    FINALIZED = "FINALIZED"


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in commit-reveal JSON.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_ceremony_id(value: object) -> str:
    if not isinstance(value, str) or not _CEREMONY_ID_RE.match(value):
        raise ValueError("ceremony_id must match ^[A-Za-z0-9._-]{1,48}$ (no ':' or '|' delimiters).")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} cannot contain ASCII control characters.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} contains invalid UTF-8 surrogates.") from exc
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    clean = _validate_clean_str(value, label, max_len=128)
    if "|" in clean:
        raise ValueError(f"{label} cannot contain '|' delimiter.")
    return clean


def _b64_invariants(secret_bytes: bytes) -> tuple[str, ...]:
    results: set[str] = set()
    full_b64 = base64.b64encode(secret_bytes).decode("ascii").rstrip("=")
    if len(full_b64) >= 6:
        results.add(full_b64)
        results.add(base64.urlsafe_b64encode(secret_bytes).decode("ascii").rstrip("="))
    starts = (0, 2, 3)
    sec_len = len(secret_bytes)
    for offset in (0, 1, 2):
        padded = (b"\x00" * offset) + secret_bytes
        enc = base64.b64encode(padded).decode("ascii")
        url_enc = base64.urlsafe_b64encode(padded).decode("ascii")
        s_idx = starts[offset]
        e_idx = (4 * (offset + sec_len)) // 3
        if e_idx - s_idx >= 6:
            results.add(enc[s_idx:e_idx])
            results.add(url_enc[s_idx:e_idx])
    return tuple(results)


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _bucket_orderings(bucket: Sequence[str]) -> tuple[Sequence[str], ...]:
    if len(bucket) <= 1:
        return (bucket,)
    rev = tuple(reversed(bucket))
    if len(bucket) <= 64:
        srt = tuple(sorted(bucket))
        if srt != tuple(bucket) and srt != rev:
            return (bucket, rev, srt)
    return (bucket, rev)


def _check_b64_candidate_for_poison(
    candidate: str,
    *,
    secret_bytes_list: Sequence[bytes],
) -> str | None:
    tok = candidate.replace("-", "+").replace("_", "/")
    for trim in (0, 1, 2, 3):
        sub = tok[trim:]
        if len(sub) < 12:
            continue
        rem = len(sub) % 4
        if rem == 1:
            sub = sub[:-1]
        elif rem in (2, 3):
            sub = sub + ("=" * (4 - rem))
        try:
            dec = base64.b64decode(sub, validate=False)
        except Exception:
            continue
        if not dec:
            continue
        for sb in secret_bytes_list:
            if sb in dec:
                return "DECODED_B64_SECRET_LEAK"
        dec_text = dec.decode("utf-8", errors="ignore")
        if dec_text:
            if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                return "DECODED_B64_PROMPT_WORM"
            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(dec_text):
                    return "DECODED_B64_CREDENTIAL_PATTERN"
    return None


def _structural_freeze_proposal_only(
    node: object,
    *,
    depth: int = 0,
    node_budget: list[int] | None = None,
) -> Mapping[str, object] | tuple[object, ...] | str | int | float | bool | None:
    """Fast structural validation & canonical freeze (used BEFORE verifying `att.artifact_sha256`!)."""
    budget = [0] if node_budget is None else node_budget
    budget[0] += 1
    if budget[0] > MAX_PAYLOAD_NODES:
        raise ValueError("MAX_PAYLOAD_NODES_EXCEEDED")
    if depth > 16:
        raise ValueError("MAX_DEPTH_EXCEEDED")
    if node is None or isinstance(node, (bool, int)):
        return node
    if isinstance(node, float):
        if not math.isfinite(node):
            raise ValueError("NON_FINITE_FLOAT")
        return node
    if isinstance(node, str):
        if "\x00" in node or len(node) > MAX_PAYLOAD_STRING_CHARS:
            raise ValueError("INVALID_STRING_BOUNDS")
        node.encode("utf-8")
        return node
    if isinstance(node, Mapping):
        if len(node) > MAX_MAPPING_KEYS:
            raise ValueError("MAX_MAPPING_KEYS_EXCEEDED")
        raw_keys = list(node.keys())
        for rk in raw_keys:
            if not isinstance(rk, str) or not rk or len(rk) > 128:
                raise ValueError("INVALID_KEY")
        out: dict[str, object] = {}
        for k in sorted(raw_keys):
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                raise ValueError("FORBIDDEN_KEY")
            k.encode("utf-8")
            out[k] = _structural_freeze_proposal_only(node[k], depth=depth + 1, node_budget=budget)
        return MappingProxyType(out)
    if isinstance(node, (list, tuple)):
        if len(node) > 256:
            raise ValueError("LIST_TOO_LARGE")
        return tuple(_structural_freeze_proposal_only(it, depth=depth + 1, node_budget=budget) for it in node)
    raise TypeError("UNSUPPORTED_TYPE")


def _deep_freeze_reveal_and_check_poison(
    node: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    key_strings: list[str],
    value_strings: list[str],
    depth: int = 0,
    node_budget: list[int] | None = None,
) -> tuple[object, str | None]:
    """Deep-freeze an ALREADY-AUTHENTICATED revealed proposal and return `(frozen_obj, poison_reason_or_None)`."""
    budget = [0] if node_budget is None else node_budget
    budget[0] += 1
    if budget[0] > MAX_PAYLOAD_NODES:
        return None, "MAX_NODES_EXCEEDED"
    if depth > 16:
        return None, "MAX_DEPTH_EXCEEDED"
    if node is None or isinstance(node, (bool, int)):
        return node, None
    if isinstance(node, float):
        if not math.isfinite(node):
            return None, "NON_FINITE_FLOAT"
        return node, None
    if isinstance(node, str):
        if "\x00" in node or len(node) > MAX_PAYLOAD_STRING_CHARS:
            return None, "INVALID_STRING_BOUNDS"
        try:
            node.encode("utf-8")
        except UnicodeEncodeError:
            return None, "INVALID_UTF8"
        if any(unicodedata.category(ch) == "Cf" for ch in node):
            return None, "UNICODE_BIDI_CHAR"
        poison = _detect_prompt_poisoning(node)
        if poison is not None:
            return None, f"PROMPT_POISON:{poison}"
        value_strings.append(node)
        return node, None
    if isinstance(node, Mapping):
        if len(node) > MAX_MAPPING_KEYS:
            return None, "MAX_MAPPING_KEYS_EXCEEDED"
        raw_keys = list(node.keys())
        for rk in raw_keys:
            if not isinstance(rk, str) or not rk or len(rk) > 128:
                return None, "INVALID_KEY"
        out: dict[str, object] = {}
        for k in sorted(raw_keys):
            v = node[k]
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                return None, "FORBIDDEN_KEY"
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in k):
                return None, "CONTROL_OR_BIDI_KEY"
            key_strings.append(k)
            norm_k = _NON_ALNUM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES:
                if not isinstance(v, str) or not hmac.compare_digest(
                    v.encode("utf-8"),
                    expected_tenant_id.encode("utf-8"),
                ):
                    return None, f"CROSS_TENANT_BLEED:{k}"
            frozen_v, err = _deep_freeze_reveal_and_check_poison(
                v,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                node_budget=budget,
            )
            if err is not None:
                return None, err
            out[k] = frozen_v

        if depth == 0:
            secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
            for raw_bucket in (value_strings, key_strings, key_strings + value_strings):
                if not raw_bucket:
                    continue
                for ordered in _bucket_orderings(raw_bucket):
                    for probe in (" ".join(ordered), "".join(ordered)):
                        unq = _unquote_fixed_point(probe)
                        if any(unicodedata.category(ch) == "Cf" for ch in unq):
                            return None, "ENCODED_BIDI_CHAR"
                        nfkc = unicodedata.normalize("NFKC", unq)
                        p_reason = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
                        if p_reason is not None:
                            return None, f"MULTI_CHUNK_POISON:{p_reason}"
                        no_ws = _WS_RE.sub("", nfkc)
                        low_no_ws = no_ws.lower()
                        hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
                        b64_collapsed = _NON_B64_RE.sub("", nfkc)[:16_384]
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(nfkc):
                                return None, "CREDENTIAL_PATTERN_LEAK"
                        for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                            if sec in unq or sec in nfkc or sec in no_ws:
                                return None, "REGISTERED_SECRET_LEAK"
                            sec_hex = sec_b.hex()
                            if len(sec_hex) >= 10 and (
                                sec_hex in low_no_ws
                                or sec_hex[1:-1] in low_no_ws
                                or sec_hex in hex_collapsed
                                or sec_hex[1:-1] in hex_collapsed
                            ):
                                return None, "HEX_SECRET_LEAK"
                            for bm in _b64_invariants(sec_b):
                                if bm in no_ws or bm in b64_collapsed:
                                    return None, "B64_SECRET_LEAK"
                        for b64_m in _B64_TOKEN_RE.finditer(no_ws):
                            b64_err = _check_b64_candidate_for_poison(
                                b64_m.group(0),
                                secret_bytes_list=secret_bytes_list,
                            )
                            if b64_err is not None:
                                return None, b64_err
                        if len(b64_collapsed) >= 12:
                            b64_err2 = _check_b64_candidate_for_poison(
                                b64_collapsed,
                                secret_bytes_list=secret_bytes_list,
                            )
                            if b64_err2 is not None:
                                return None, b64_err2
        return MappingProxyType(out), None
    if isinstance(node, (list, tuple)):
        if len(node) > 256:
            return None, "LIST_TOO_LARGE"
        items: list[object] = []
        for item in node:
            f_item, err = _deep_freeze_reveal_and_check_poison(
                item,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                node_budget=budget,
            )
            if err is not None:
                return None, err
            items.append(f_item)
        return tuple(items), None
    return None, "UNSUPPORTED_TYPE"


def _compute_rfc6962_commit_merkle_root(sorted_pairs: Sequence[tuple[str, str]]) -> str:
    """Compute RFC 6962 `0x00`/`0x01` SHA-256 Merkle root over `(canonical_agent_id, commitment_sha256)`."""
    leaves = [
        hashlib.sha256(b"\x00" + f"{len(cid)}:{cid}|{comm}".encode("ascii")).digest()
        for cid, comm in sorted_pairs
    ]

    def _sub(lo: int, hi: int) -> bytes:
        span = hi - lo
        if span == 1:
            return leaves[lo]
        k = 1 << ((span - 1).bit_length() - 1)
        return hashlib.sha256(b"\x01" + _sub(lo, lo + k) + _sub(lo + k, hi)).digest()

    return _sub(0, len(leaves)).hex()


def compute_replica_commitment_sha256(
    *,
    tenant_id: str,
    ceremony_id: str,
    agent_id: str,
    blinding_nonce_hex: str,
    candidate_output: Mapping[str, object],
) -> str:
    """Compute 256-bit hiding & binding commitment over `(tenant_id, ceremony_id, agent_id, nonce, proposal)`."""
    _validate_tenant_id(tenant_id, "tenant_id")
    _validate_ceremony_id(ceremony_id)
    _validate_id(agent_id, "agent_id")
    if not _is_hex64(blinding_nonce_hex):
        raise ValueError("blinding_nonce_hex must be 64 lowercase hex chars (256 bits of entropy).")
    prop_sha = canonical_proposal_sha256(candidate_output)
    canon_agent = agent_id.lower()
    fields = (
        "vsk-commit-reveal-v1",
        tenant_id,
        ceremony_id,
        canon_agent,
        blinding_nonce_hex,
        prop_sha,
    )
    framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
    return hashlib.sha256(framed).hexdigest()


@dataclass(frozen=True)
class SealedCommitmentSubmission:
    """Phase-A blinded commitment signed by a replica's HKDF `AgentSigningCredential`."""

    commitment_sha256: str
    signed_commit_attestation: str

    def __post_init__(self) -> None:
        if not _is_hex64(self.commitment_sha256):
            raise ValueError("commitment_sha256 must be 64 lowercase hex chars.")
        if not isinstance(self.signed_commit_attestation, str) or not self.signed_commit_attestation:
            raise ValueError("signed_commit_attestation must be a non-empty asig1 string.")


@dataclass(frozen=True)
class RevealedProposalSubmission:
    """Phase-C plaintext reveal carrying 256-bit blinding nonce and HKDF signature over BOTH output and nonce."""

    candidate_output: Mapping[str, object]
    blinding_nonce_hex: str
    signed_reveal_attestation: str

    def __post_init__(self) -> None:
        if not isinstance(self.candidate_output, Mapping):
            raise TypeError("candidate_output must be a Mapping.")
        if not _is_hex64(self.blinding_nonce_hex):
            raise ValueError("blinding_nonce_hex must be 64 lowercase hex chars.")
        if not isinstance(self.signed_reveal_attestation, str) or not self.signed_reveal_attestation:
            raise ValueError("signed_reveal_attestation must be a non-empty asig1 string.")


def sign_sealed_proposal_commitment(
    *,
    credential: AgentSigningCredential,
    tenant_id: str,
    ceremony_id: str,
    commit_challenge_nonce: str,
    context_sha256: str,
    blinding_nonce_hex: str,
    candidate_output: Mapping[str, object],
) -> tuple[SealedCommitmentSubmission, str]:
    """Client/replica helper computing and signing a Phase-A blinded commitment without revealing `candidate_output`."""
    if not isinstance(credential, AgentSigningCredential):
        raise TypeError("credential must be an AgentSigningCredential.")
    comm_sha = compute_replica_commitment_sha256(
        tenant_id=tenant_id,
        ceremony_id=ceremony_id,
        agent_id=credential.agent_id,
        blinding_nonce_hex=blinding_nonce_hex,
        candidate_output=candidate_output,
    )
    att = credential.sign_proposal_attestation(
        proposal_id=f"commit:{ceremony_id}",
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=comm_sha,
        proof_bundle_sha256=context_sha256,
        challenge_nonce=commit_challenge_nonce,
        evidence_summary="Phase-A blinded anti-collusion commitment sealed.",
    )
    return SealedCommitmentSubmission(commitment_sha256=comm_sha, signed_commit_attestation=att), comm_sha


def sign_revealed_proposal(
    *,
    credential: AgentSigningCredential,
    ceremony_id: str,
    reveal_challenge_nonce: str,
    context_sha256: str,
    blinding_nonce_hex: str,
    candidate_output: Mapping[str, object],
) -> RevealedProposalSubmission:
    """Client/replica helper HKDF-signing BOTH `candidate_output` AND `blinding_nonce_hex` (ready for BFT quorum)."""
    if not isinstance(credential, AgentSigningCredential):
        raise TypeError("credential must be an AgentSigningCredential.")
    _validate_ceremony_id(ceremony_id)
    if not _is_hex64(blinding_nonce_hex):
        raise ValueError("blinding_nonce_hex must be 64 lowercase hex chars.")
    if not isinstance(candidate_output, Mapping):
        raise TypeError("candidate_output must be a Mapping.")
    frozen_cand = _structural_freeze_proposal_only(candidate_output)
    assert isinstance(frozen_cand, Mapping)
    cand_sha = canonical_proposal_sha256(frozen_cand)
    att = credential.sign_proposal_attestation(
        proposal_id=ceremony_id,
        verdict=AttestationVerdict.APPROVE,
        artifact_sha256=cand_sha,
        proof_bundle_sha256=context_sha256,
        challenge_nonce=reveal_challenge_nonce,
        evidence_summary=f"{REVEAL_NONCE_SUMMARY_PREFIX}{blinding_nonce_hex}",
    )
    return RevealedProposalSubmission(
        candidate_output=frozen_cand,
        blinding_nonce_hex=blinding_nonce_hex,
        signed_reveal_attestation=att,
    )


@dataclass(frozen=True)
class CommitRevealCeremonyHandle:
    """Immutable public ceremony handle returned when opening a commit-reveal round."""

    ceremony_id: str
    tenant_id: str
    commit_challenge_nonce: str
    reveal_challenge_nonce: str
    context_sha256: str
    total_expected_replicas: int
    quorum_size: int
    expires_at: float


@dataclass
class _CeremonyRecord:
    ceremony_id: str
    tenant_id: str
    phase: CeremonyPhase
    commit_challenge_nonce: str
    reveal_challenge_nonce: str
    context_sha256: str
    total_expected_replicas: int
    quorum_size: int
    allowed_roles: frozenset[SwarmRole]
    allowed_canonical_replicas: frozenset[str] | None
    expires_at: float
    locked_commitments: dict[str, tuple[str, str]]
    equivocated_in_commit: set[str]
    revoked_agents: list[str]
    commit_merkle_root_sha256: str
    commit_sealed_audit_seq: int
    commit_sealed_entry_hash: str


@dataclass(frozen=True)
class CommitRevealFinalizedOutcome:
    """Verified anti-collusion ceremony result containing commitment-matched `ReplicaProposalSubmission`s."""

    ceremony_id: str
    tenant_id: str
    commit_merkle_root_sha256: str
    verified_submissions: tuple[ReplicaProposalSubmission, ...]
    verified_replicas: tuple[str, ...]
    revoked_cheating_replicas: tuple[str, ...]
    unrevealed_committed_replicas: tuple[str, ...]
    audit_seq: int
    sealed_ceremony_proof: str


class CommitRevealAntiCollusionCoordinator:
    """Two-phase cryptographic commit-and-reveal coordinator blocking replica herding and front-running."""

    MAX_OPEN_CEREMONIES = 512
    MAX_OPEN_CEREMONIES_PER_TENANT = 64
    MAX_CONSUMED_PROOFS = 4_096
    OP_COST_MICROS = 3

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(identity_broker, AgentIdentityBroker):
            raise TypeError("identity_broker must be an AgentIdentityBroker.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock

        self._lock = threading.Lock()
        self._last_now: float = 0.0
        self._ceremonies: OrderedDict[tuple[str, str], _CeremonyRecord] = OrderedDict()
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so revealed proposals echoing it trigger immediate replica revocation."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("Clock returned invalid timestamp.")
        now = float(raw)
        if now > self._last_now:
            self._last_now = now
        return self._last_now

    def _best_effort_burn_nonce(self, nonce: str, proposal_id: str) -> None:
        try:
            self._identity.consume_challenge_nonce(
                expected_challenge_nonce=nonce,
                expected_proposal_id=proposal_id,
            )
        except AgentIdentityError:
            pass

    def _prune_expired_locked(self, now: float) -> list[_CeremonyRecord]:
        expired_keys = [ck for ck, rec in self._ceremonies.items() if now >= rec.expires_at]
        popped: list[_CeremonyRecord] = []
        for ck in expired_keys:
            popped.append(self._ceremonies.pop(ck))
        return popped

    def _burn_pruned_nonces(self, pruned: Sequence[_CeremonyRecord]) -> None:
        for rec in pruned:
            self._best_effort_burn_nonce(rec.commit_challenge_nonce, f"commit:{rec.ceremony_id}")
            self._best_effort_burn_nonce(rec.reveal_challenge_nonce, rec.ceremony_id)

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError(
                "CommitRevealAntiCollusionCoordinator requires an ACTIVE key in CryptoAgileKeyRing."
            )

    def open_ceremony(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ceremony_id: str,
        prompt_or_context: str,
        total_expected_replicas: int,
        quorum_size: int,
        allowed_roles: frozenset[SwarmRole] | set[SwarmRole] | None = None,
        allowed_replica_ids: Sequence[str] | frozenset[str] | set[str] | None = None,
        reveal_challenge_nonce: str | None = None,
        ttl_seconds: int = 180,
        required_scope: str = "ceremony:commit_reveal",
    ) -> CommitRevealCeremonyHandle:
        """Open a tenant-isolated two-phase commit-and-reveal ceremony."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_ceremony_id(ceremony_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(prompt_or_context, str) or not prompt_or_context or "\x00" in prompt_or_context:
            raise ValueError("prompt_or_context must be a non-empty non-NUL string.")
        prompt_or_context.encode("utf-8")

        if not _is_strict_int(total_expected_replicas) or total_expected_replicas < 3 or total_expected_replicas > 31:
            raise ValueError("total_expected_replicas must be an integer in [3, 31].")
        min_maj = (total_expected_replicas // 2) + 1
        if not _is_strict_int(quorum_size) or quorum_size < min_maj or quorum_size > total_expected_replicas:
            raise ValueError(f"quorum_size must be a strict majority in [{min_maj}, {total_expected_replicas}].")
        if not _is_strict_int(ttl_seconds) or ttl_seconds < 1 or ttl_seconds > 900:
            raise ValueError("ttl_seconds must be an integer in [1, 900].")

        if allowed_roles is None:
            clean_roles = frozenset({SwarmRole.BUILDER, SwarmRole.INDEPENDENT_VERIFIER})
        else:
            if not isinstance(allowed_roles, (set, frozenset)) or not allowed_roles:
                raise ValueError("allowed_roles must be a non-empty set of SwarmRole.")
            for r in allowed_roles:
                if not isinstance(r, SwarmRole):
                    raise TypeError("allowed_roles items must be SwarmRole enums.")
            clean_roles = frozenset(allowed_roles)

        clean_allowed_replicas: frozenset[str] | None = None
        if allowed_replica_ids is not None:
            if isinstance(allowed_replica_ids, (str, bytes)) or not allowed_replica_ids:
                raise ValueError("allowed_replica_ids must be a non-empty collection of agent_id strings.")
            folded = frozenset(_validate_id(aid, "allowed_replica_ids item").lower() for aid in allowed_replica_ids)
            if len(folded) < quorum_size:
                raise ValueError("allowed_replica_ids must include at least quorum_size distinct replicas.")
            clean_allowed_replicas = folded

        if reveal_challenge_nonce is not None:
            _validate_clean_str(reveal_challenge_nonce, "reveal_challenge_nonce", max_len=128)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if "|" in claims.tenant_id:
            raise ValueError("Authorized tenant_id cannot contain '|' delimiter.")
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        if reveal_challenge_nonce is not None and not self._identity.is_challenge_nonce_active(
            challenge_nonce=reveal_challenge_nonce,
            expected_proposal_id=ceremony_id,
        ):
            raise CommitRevealError(
                "External reveal_challenge_nonce is unknown, expired, already consumed, or bound to another ceremony_id."
            )

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            # Because neither claims.tenant_id nor ceremony_id may contain '|', this framing is 100% injective
            # AND 100% digest-compatible with ByzantineSemanticQuorumVerifier.open_consensus_round!
            ctx_sha = hashlib.sha256(
                f"{claims.tenant_id}|{ceremony_id}|{prompt_or_context}".encode("utf-8")
            ).hexdigest()
            ckey = (claims.tenant_id, ceremony_id)

            pruned: list[_CeremonyRecord] = []
            with self._lock:
                now = self._monotonic_now_locked()
                pruned = self._prune_expired_locked(now)
                if ckey in self._ceremonies:
                    raise ValueError(f"Commit-reveal ceremony '{ceremony_id}' is already open for tenant.")
                t_count = sum(1 for (tid, _) in self._ceremonies if tid == claims.tenant_id)
                if t_count >= self.MAX_OPEN_CEREMONIES_PER_TENANT:
                    raise CommitRevealError(
                        f"Per-tenant open ceremony quota ({self.MAX_OPEN_CEREMONIES_PER_TENANT}) reached."
                    )
                if len(self._ceremonies) >= self.MAX_OPEN_CEREMONIES:
                    raise CommitRevealError(f"Global open ceremony quota ({self.MAX_OPEN_CEREMONIES}) reached.")

                c_nonce = self._identity.issue_challenge_nonce(
                    proposal_id=f"commit:{ceremony_id}",
                    ttl_seconds=ttl_seconds,
                )
                r_nonce = (
                    self._identity.issue_challenge_nonce(proposal_id=ceremony_id, ttl_seconds=ttl_seconds)
                    if reveal_challenge_nonce is None
                    else reveal_challenge_nonce
                )
                exp = now + float(ttl_seconds)
                self._ceremonies[ckey] = _CeremonyRecord(
                    ceremony_id=ceremony_id,
                    tenant_id=claims.tenant_id,
                    phase=CeremonyPhase.COMMIT_OPEN,
                    commit_challenge_nonce=c_nonce,
                    reveal_challenge_nonce=r_nonce,
                    context_sha256=ctx_sha,
                    total_expected_replicas=total_expected_replicas,
                    quorum_size=quorum_size,
                    allowed_roles=clean_roles,
                    allowed_canonical_replicas=clean_allowed_replicas,
                    expires_at=exp,
                    locked_commitments={},
                    equivocated_in_commit=set(),
                    revoked_agents=[],
                    commit_merkle_root_sha256="",
                    commit_sealed_audit_seq=0,
                    commit_sealed_entry_hash="",
                )
            self._burn_pruned_nonces(pruned)
            settle(self.OP_COST_MICROS)

            return CommitRevealCeremonyHandle(
                ceremony_id=ceremony_id,
                tenant_id=claims.tenant_id,
                commit_challenge_nonce=c_nonce,
                reveal_challenge_nonce=r_nonce,
                context_sha256=ctx_sha,
                total_expected_replicas=total_expected_replicas,
                quorum_size=quorum_size,
                expires_at=exp,
            )

    def submit_sealed_commitment(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ceremony_id: str,
        submission: SealedCommitmentSubmission,
        required_scope: str = "ceremony:commit_reveal",
    ) -> str:
        """Accept a blinded HKDF-signed replica commitment during `COMMIT_OPEN`."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_ceremony_id(ceremony_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(submission, SealedCommitmentSubmission):
            raise TypeError("submission must be a SealedCommitmentSubmission.")

        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            ckey = (claims.tenant_id, ceremony_id)
            pruned: list[_CeremonyRecord] = []
            with self._lock:
                now = self._monotonic_now_locked()
                pruned = self._prune_expired_locked(now)
                rec = self._ceremonies.get(ckey)
                if rec is None:
                    self._burn_pruned_nonces(pruned)
                    raise CommitRevealPhaseError(f"Unknown or expired commit-reveal ceremony '{ceremony_id}'.")
                if rec.phase != CeremonyPhase.COMMIT_OPEN:
                    self._burn_pruned_nonces(pruned)
                    raise CommitRevealPhaseError(
                        f"Ceremony '{ceremony_id}' is in phase {rec.phase.value}; late commitments are forbidden!"
                    )
                c_nonce = rec.commit_challenge_nonce
                ctx_sha = rec.context_sha256
                allowed_roles = rec.allowed_roles
                allowed_reps = rec.allowed_canonical_replicas
            self._burn_pruned_nonces(pruned)

            try:
                att = self._identity.verify_agent_attestation(
                    signed_attestation=submission.signed_commit_attestation,
                    expected_proposal_id=f"commit:{ceremony_id}",
                    expected_challenge_nonce=c_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                raise CommitRevealError(f"Commitment attestation failed HKDF verification: {exc}") from exc

            if (
                att.verdict != AttestationVerdict.APPROVE
                or att.role not in allowed_roles
                or (allowed_reps is not None and att.canonical_agent_id not in allowed_reps)
                or not hmac.compare_digest(
                    att.artifact_sha256.encode("ascii"),
                    submission.commitment_sha256.encode("ascii"),
                )
                or not hmac.compare_digest(att.proof_bundle_sha256.encode("ascii"), ctx_sha.encode("ascii"))
            ):
                raise CommitRevealError("Commitment attestation claims failed role, roster, or digest check.")

            equivocated_agent: str | None = None
            with self._lock:
                rec = self._ceremonies.get(ckey)
                if rec is None or rec.phase != CeremonyPhase.COMMIT_OPEN:
                    raise CommitRevealPhaseError(f"Ceremony '{ceremony_id}' closed during commitment check.")
                canon_id = att.canonical_agent_id
                if canon_id in rec.equivocated_in_commit:
                    raise CommitRevealError(f"Replica '{att.agent_id}' was already revoked for commit equivocation.")
                prev = rec.locked_commitments.get(canon_id)
                if prev is not None:
                    if hmac.compare_digest(prev[1].encode("ascii"), submission.commitment_sha256.encode("ascii")):
                        settle(self.OP_COST_MICROS)
                        return att.agent_id
                    del rec.locked_commitments[canon_id]
                    rec.equivocated_in_commit.add(canon_id)
                    rec.revoked_agents.append(att.agent_id)
                    equivocated_agent = att.agent_id
                else:
                    if len(rec.locked_commitments) >= rec.total_expected_replicas:
                        raise CommitRevealError("Ceremony already reached total_expected_replicas commitments.")
                    rec.locked_commitments[canon_id] = (att.agent_id, submission.commitment_sha256)

            if equivocated_agent is not None:
                self._identity.revoke_agent(equivocated_agent)
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=equivocated_agent,
                    action="COMMIT_PHASE_EQUIVOCATION_REVOKED",
                    details={"ceremony_id": ceremony_id},
                )
                raise CommitRevealError(
                    f"Replica '{equivocated_agent}' submitted conflicting Phase-A commitments and was auto-revoked!"
                )

            settle(self.OP_COST_MICROS)
            return att.agent_id

    def seal_commit_phase(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ceremony_id: str,
        required_scope: str = "ceremony:commit_reveal",
    ) -> str:
        """Freeze Phase-A commitments into an immutable RFC 6962 Merkle root and transition to `REVEAL_OPEN`."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_ceremony_id(ceremony_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            ckey = (claims.tenant_id, ceremony_id)
            pruned: list[_CeremonyRecord] = []
            with self._lock:
                now = self._monotonic_now_locked()
                pruned = self._prune_expired_locked(now)
                rec = self._ceremonies.get(ckey)
                if rec is None:
                    self._burn_pruned_nonces(pruned)
                    raise CommitRevealPhaseError(f"Unknown or expired commit-reveal ceremony '{ceremony_id}'.")
                if rec.phase != CeremonyPhase.COMMIT_OPEN:
                    self._burn_pruned_nonces(pruned)
                    raise CommitRevealPhaseError(f"Ceremony '{ceremony_id}' commit phase was already sealed.")
                if len(rec.locked_commitments) < rec.quorum_size:
                    self._burn_pruned_nonces(pruned)
                    raise CommitRevealQuorumError(
                        f"Cannot seal commit phase for '{ceremony_id}': only {len(rec.locked_commitments)} "
                        f"valid commitments (< quorum_size={rec.quorum_size})."
                    )
                sorted_pairs = sorted((cid, pair[1]) for cid, pair in rec.locked_commitments.items())
                merkle_root = _compute_rfc6962_commit_merkle_root(sorted_pairs)
                c_nonce = rec.commit_challenge_nonce
                rec.phase = CeremonyPhase.REVEAL_OPEN
                rec.commit_merkle_root_sha256 = merkle_root
            self._burn_pruned_nonces(pruned)

            self._best_effort_burn_nonce(c_nonce, f"commit:{ceremony_id}")
            entry = self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="COMMIT_REVEAL_PHASE_A_SEALED",
                details={
                    "ceremony_id": ceremony_id,
                    "commit_count": len(sorted_pairs),
                    "commit_merkle_root_sha256": merkle_root,
                },
            )
            with self._lock:
                live = self._ceremonies.get(ckey)
                if live is not None:
                    live.commit_sealed_audit_seq = entry.seq
                    live.commit_sealed_entry_hash = entry.entry_hash
            settle(self.OP_COST_MICROS)
            return merkle_root

    def reveal_and_finalize_ceremony(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        ceremony_id: str,
        reveals: Sequence[RevealedProposalSubmission],
        consume_reveal_challenge_nonce: bool = True,
        required_scope: str = "ceremony:commit_reveal",
    ) -> CommitRevealFinalizedOutcome:
        """Verify Phase-C reveals against HKDF-signed output+nonce & Phase-A commitments, slash cheaters, and finalize."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_ceremony_id(ceremony_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(consume_reveal_challenge_nonce, bool):
            raise TypeError("consume_reveal_challenge_nonce must be a bool.")
        if not isinstance(reveals, Sequence) or isinstance(reveals, (str, bytes)):
            raise TypeError("reveals must be a Sequence of RevealedProposalSubmission.")
        if len(reveals) == 0 or len(reveals) > 64:
            raise ValueError("reveals length must be in [1, 64].")
        for rv in reveals:
            if not isinstance(rv, RevealedProposalSubmission):
                raise TypeError("All reveals must be RevealedProposalSubmission instances.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            ckey = (claims.tenant_id, ceremony_id)
            pruned: list[_CeremonyRecord] = []
            with self._lock:
                now = self._monotonic_now_locked()
                pruned = self._prune_expired_locked(now)
                rec = self._ceremonies.get(ckey)
                if rec is None:
                    self._burn_pruned_nonces(pruned)
                    raise CommitRevealPhaseError(f"Unknown, expired, or already-finalized ceremony '{ceremony_id}'.")
                if rec.phase != CeremonyPhase.REVEAL_OPEN:
                    self._burn_pruned_nonces(pruned)
                    raise CommitRevealPhaseError(
                        f"Ceremony '{ceremony_id}' must call seal_commit_phase() before revealing (phase={rec.phase.value})!"
                    )
                if not self._identity.is_challenge_nonce_active(
                    challenge_nonce=rec.reveal_challenge_nonce,
                    expected_proposal_id=ceremony_id,
                ):
                    self._burn_pruned_nonces(pruned)
                    raise CommitRevealError(
                        f"Ceremony '{ceremony_id}' reveal_challenge_nonce is expired or already consumed."
                    )
                del self._ceremonies[ckey]
                rec.phase = CeremonyPhase.FINALIZED
                secrets_snap = tuple(self._registered_secrets)
            self._burn_pruned_nonces(pruned)

            verified_by_canon: dict[str, tuple[str, ReplicaProposalSubmission]] = {}
            signed_claims_by_canon: dict[str, tuple[AttestationVerdict, str, str]] = {}
            slashed_in_reveal: set[str] = set()
            revoked_cheaters: list[str] = list(rec.revoked_agents)

            for rv in reveals:
                # 1. Authenticate the replica's HKDF signature FIRST (reject_consumed=True)
                try:
                    att = self._identity.verify_agent_attestation(
                        signed_attestation=rv.signed_reveal_attestation,
                        expected_proposal_id=ceremony_id,
                        expected_challenge_nonce=rec.reveal_challenge_nonce,
                        reject_consumed=True,
                    )
                except AgentIdentityError:
                    continue

                canon_id = att.canonical_agent_id
                if canon_id in slashed_in_reveal:
                    continue

                # 2. Verify role, roster, context_sha256, and Phase-A commitment membership
                locked_pair = rec.locked_commitments.get(canon_id)
                if (
                    locked_pair is None
                    or att.role not in rec.allowed_roles
                    or (rec.allowed_canonical_replicas is not None and canon_id not in rec.allowed_canonical_replicas)
                    or not hmac.compare_digest(
                        att.proof_bundle_sha256.encode("ascii"),
                        rec.context_sha256.encode("ascii"),
                    )
                ):
                    continue
                orig_id, locked_comm_sha = locked_pair

                # 3. Detect replica-signed Phase-C equivocation (two distinct signed statements by same replica)
                signed_tuple = (att.verdict, att.artifact_sha256, att.evidence_summary)
                prev_signed = signed_claims_by_canon.get(canon_id)
                if prev_signed is not None and prev_signed != signed_tuple:
                    verified_by_canon.pop(canon_id, None)
                    slashed_in_reveal.add(canon_id)
                    self._identity.revoke_agent(orig_id)
                    revoked_cheaters.append(orig_id)
                    self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=orig_id,
                        action="COMMIT_REVEAL_EQUIVOCATION_REVOKED",
                        details={"ceremony_id": ceremony_id},
                    )
                    continue
                signed_claims_by_canon[canon_id] = signed_tuple

                if att.verdict != AttestationVerdict.APPROVE or not att.evidence_summary.startswith(
                    REVEAL_NONCE_SUMMARY_PREFIX
                ):
                    continue
                signed_nonce_hex = att.evidence_summary[len(REVEAL_NONCE_SUMMARY_PREFIX) :]
                if not _is_hex64(signed_nonce_hex):
                    continue

                # 4. ZERO-FRAMING GUARD: Verify unsigned wrapper fields (`blinding_nonce_hex` & `candidate_output`)
                #    match what the replica ACTUALLY HKDF-signed BEFORE running any slashing penalty!
                if not hmac.compare_digest(
                    signed_nonce_hex.encode("ascii"),
                    rv.blinding_nonce_hex.encode("ascii"),
                ):
                    # Unsigned relay tampering of blinding_nonce_hex -> drop wrapper WITHOUT framing honest replica!
                    continue

                try:
                    struct_frozen = _structural_freeze_proposal_only(rv.candidate_output)
                except (TypeError, ValueError):
                    continue
                if not isinstance(struct_frozen, Mapping):
                    continue
                cand_sha = canonical_proposal_sha256(struct_frozen)
                if not hmac.compare_digest(att.artifact_sha256.encode("ascii"), cand_sha.encode("ascii")):
                    # Unsigned relay tampering of candidate_output -> drop wrapper WITHOUT framing honest replica!
                    continue

                # 5. Deduplicate idempotent copies of an already-verified reveal
                if canon_id in verified_by_canon:
                    continue

                # 6. Replica cryptographically signed BOTH `candidate_output` AND `blinding_nonce_hex`:
                #    now enforce poison & Phase-A commitment binding with automatic replica revocation!
                frozen_cand, poison_err = _deep_freeze_reveal_and_check_poison(
                    struct_frozen,
                    expected_tenant_id=claims.tenant_id,
                    registered_secrets=secrets_snap,
                    key_strings=[],
                    value_strings=[],
                )
                if poison_err is not None:
                    slashed_in_reveal.add(canon_id)
                    self._identity.revoke_agent(orig_id)
                    revoked_cheaters.append(orig_id)
                    self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=orig_id,
                        action="COMMIT_REVEAL_POISON_REVOKED",
                        details={"ceremony_id": ceremony_id, "poison_reason": poison_err},
                    )
                    continue

                assert isinstance(frozen_cand, Mapping)
                recomputed_comm = compute_replica_commitment_sha256(
                    tenant_id=claims.tenant_id,
                    ceremony_id=ceremony_id,
                    agent_id=orig_id,
                    blinding_nonce_hex=signed_nonce_hex,
                    candidate_output=frozen_cand,
                )
                if not hmac.compare_digest(recomputed_comm.encode("ascii"), locked_comm_sha.encode("ascii")):
                    slashed_in_reveal.add(canon_id)
                    self._identity.revoke_agent(orig_id)
                    revoked_cheaters.append(orig_id)
                    self._audit.append(
                        tenant_id=claims.tenant_id,
                        actor=orig_id,
                        action="COMMIT_REVEAL_BINDING_MISMATCH_REVOKED",
                        details={"ceremony_id": ceremony_id},
                    )
                    self._containment.record_tenant_anomaly(
                        tenant_id=claims.tenant_id,
                        reason=f"CommitRevealBaitAndSwitch:{orig_id}",
                    )
                    continue

                verified_by_canon[canon_id] = (
                    orig_id,
                    ReplicaProposalSubmission(
                        candidate_output=frozen_cand,
                        signed_attestation=rv.signed_reveal_attestation,
                    ),
                )

            if len(verified_by_canon) < rec.quorum_size:
                # ALWAYS burn reveal_challenge_nonce on reveal quorum failure (even when consume_reveal_challenge_nonce=False)
                # so colluding/withholding replicas can NEVER front-run honest reveals directly into SemanticQuorum!
                self._best_effort_burn_nonce(rec.reveal_challenge_nonce, ceremony_id)
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="COMMIT_REVEAL_FAILED_INSUFFICIENT_HONEST_REVEALS",
                    details={
                        "ceremony_id": ceremony_id,
                        "honest_reveals": len(verified_by_canon),
                        "quorum_size": rec.quorum_size,
                        "revoked_cheaters": sorted(set(revoked_cheaters)),
                    },
                )
                raise CommitRevealQuorumError(
                    f"Ceremony '{ceremony_id}' had only {len(verified_by_canon)} honest commitment-matching reveals "
                    f"(< quorum_size={rec.quorum_size})."
                )

            if consume_reveal_challenge_nonce:
                try:
                    self._identity.consume_challenge_nonce(
                        expected_challenge_nonce=rec.reveal_challenge_nonce,
                        expected_proposal_id=ceremony_id,
                    )
                except AgentIdentityError as exc:
                    raise CommitRevealError(f"Failed to consume reveal_challenge_nonce: {exc}") from exc

            sorted_canons = sorted(verified_by_canon.keys())
            verified_reps = tuple(verified_by_canon[c][0] for c in sorted_canons)
            verified_subs = tuple(verified_by_canon[c][1] for c in sorted_canons)
            cheaters_sorted = tuple(sorted(set(revoked_cheaters)))
            cheater_canons = {c.lower() for c in cheaters_sorted}
            unrevealed = tuple(
                sorted(
                    orig
                    for cid, (orig, _) in rec.locked_commitments.items()
                    if cid not in verified_by_canon and cid not in cheater_canons
                )
            )

            entry = self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="COMMIT_REVEAL_CEREMONY_FINALIZED",
                details={
                    "ceremony_id": ceremony_id,
                    "commit_merkle_root_sha256": rec.commit_merkle_root_sha256,
                    "commit_sealed_audit_seq": rec.commit_sealed_audit_seq,
                    "commit_sealed_entry_hash": rec.commit_sealed_entry_hash,
                    "quorum_size": rec.quorum_size,
                    "revoked_cheaters": list(cheaters_sorted),
                    "unrevealed_replicas": list(unrevealed),
                    "verified_replicas": list(verified_reps),
                },
            )
            proof_doc = {
                "actor_subject": claims.subject,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "ceremony_id": ceremony_id,
                "commit_merkle_root_sha256": rec.commit_merkle_root_sha256,
                "commit_sealed_audit_seq": rec.commit_sealed_audit_seq,
                "commit_sealed_entry_hash": rec.commit_sealed_entry_hash,
                "context_sha256": rec.context_sha256,
                "quorum_size": rec.quorum_size,
                "revoked_cheaters": list(cheaters_sorted),
                "tenant_id": claims.tenant_id,
                "verified_replicas": list(verified_reps),
            }
            sealed = self._keyring.seal(
                payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                purpose=COMMIT_REVEAL_PROOF_PURPOSE,
            )
            settle(self.OP_COST_MICROS)
            return CommitRevealFinalizedOutcome(
                ceremony_id=ceremony_id,
                tenant_id=claims.tenant_id,
                commit_merkle_root_sha256=rec.commit_merkle_root_sha256,
                verified_submissions=verified_subs,
                verified_replicas=verified_reps,
                revoked_cheating_replicas=cheaters_sorted,
                unrevealed_committed_replicas=unrevealed,
                audit_seq=entry.seq,
                sealed_ceremony_proof=sealed,
            )

    def verify_ceremony_proof(
        self,
        *,
        sealed_ceremony_proof: str,
        expected_tenant_id: str,
        expected_ceremony_id: str,
        expected_commit_merkle_root_sha256: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, full Phase-A seal lineage, details_json claims, and single-use consumption."""
        if not isinstance(sealed_ceremony_proof, str) or not sealed_ceremony_proof:
            raise CommitRevealProofVerificationError("sealed_ceremony_proof must be a non-empty string.")
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_ceremony_id(expected_ceremony_id)
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise CommitRevealProofVerificationError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_ceremony_proof,
                expected_purpose=COMMIT_REVEAL_PROOF_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise CommitRevealProofVerificationError(f"Ceremony proof envelope check failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise CommitRevealProofVerificationError("Malformed commit-reveal ceremony proof JSON.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise CommitRevealProofVerificationError("Ceremony proof tenant_id mismatch.")
        if not hmac.compare_digest(
            str(doc.get("ceremony_id", "")).encode("utf-8"),
            expected_ceremony_id.encode("utf-8"),
        ):
            raise CommitRevealProofVerificationError("Ceremony proof ceremony_id mismatch.")
        if expected_commit_merkle_root_sha256 is not None and not hmac.compare_digest(
            str(doc.get("commit_merkle_root_sha256", "")).encode("ascii"),
            expected_commit_merkle_root_sha256.encode("ascii"),
        ):
            raise CommitRevealProofVerificationError("Ceremony proof commit_merkle_root_sha256 mismatch.")

        seq = doc.get("audit_seq")
        seal_seq = doc.get("commit_sealed_audit_seq")
        seal_hash = doc.get("commit_sealed_entry_hash")
        entry_hash = doc.get("audit_entry_hash")
        quorum_sz = doc.get("quorum_size")
        if (
            not _is_strict_int(seq)
            or int(seq) <= 0
            or not _is_strict_int(seal_seq)
            or int(seal_seq) <= 0
            or int(seal_seq) >= int(seq)
            or not _is_strict_int(quorum_sz)
            or int(quorum_sz) < 2
            or not _is_hex64(seal_hash)
            or not _is_hex64(entry_hash)
        ):
            raise CommitRevealProofVerificationError("Ceremony proof missing valid causal audit_seq/entry_hash fields.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise CommitRevealProofVerificationError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise CommitRevealProofVerificationError("Ceremony proof audit_seq exceeds ledger length.")

        seal_entry = entries[int(seal_seq) - 1]
        fin_entry = entries[int(seq) - 1]
        assert isinstance(seal_hash, str)
        assert isinstance(entry_hash, str)
        if (
            seal_entry.action != "COMMIT_REVEAL_PHASE_A_SEALED"
            or not hmac.compare_digest(seal_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(seal_entry.entry_hash.encode("ascii"), seal_hash.encode("ascii"))
            or fin_entry.action != "COMMIT_REVEAL_CEREMONY_FINALIZED"
            or not hmac.compare_digest(fin_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(
                fin_entry.actor.encode("utf-8"),
                str(doc.get("actor_subject", "")).encode("utf-8"),
            )
            or not hmac.compare_digest(fin_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise CommitRevealProofVerificationError("Ceremony proof failed Phase-A/Phase-C ledger anchoring check.")

        try:
            _precheck_json_nesting_depth(seal_entry.details_json, 10)
            seal_details = json.loads(seal_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
            _precheck_json_nesting_depth(fin_entry.details_json, 10)
            fin_details = json.loads(fin_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise CommitRevealProofVerificationError(f"Corrupted ceremony audit details_json: {exc}") from exc

        if (
            not isinstance(seal_details, dict)
            or seal_details.get("ceremony_id") != expected_ceremony_id
            or seal_details.get("commit_merkle_root_sha256") != doc.get("commit_merkle_root_sha256")
            or not _is_strict_int(seal_details.get("commit_count"))
            or int(seal_details["commit_count"]) < int(quorum_sz)  # type: ignore[arg-type]
        ):
            raise CommitRevealProofVerificationError(
                "Phase-A COMMIT_REVEAL_PHASE_A_SEALED ledger details diverge from ceremony proof!"
            )

        if (
            not isinstance(fin_details, dict)
            or fin_details.get("ceremony_id") != expected_ceremony_id
            or fin_details.get("commit_merkle_root_sha256") != doc.get("commit_merkle_root_sha256")
            or fin_details.get("commit_sealed_audit_seq") != int(seal_seq)
            or fin_details.get("commit_sealed_entry_hash") != seal_hash
            or fin_details.get("verified_replicas") != doc.get("verified_replicas")
            or fin_details.get("revoked_cheaters") != doc.get("revoked_cheaters")
        ):
            raise CommitRevealProofVerificationError(
                "Phase-C COMMIT_REVEAL_CEREMONY_FINALIZED ledger details diverge from ceremony proof!"
            )

        with self._lock:
            if int(seq) <= self._evicted_proof_seq_watermark or int(seq) in self._consumed_proof_seqs:
                raise CommitRevealProofVerificationError(f"Replay detected for ceremony proof at seq={seq}.")
            if consume_once:
                self._consumed_proof_seqs.add(int(seq))
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
