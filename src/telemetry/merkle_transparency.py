"""RFC 6962 Binary Merkle Transparency Log & Split-View Witness Equivocation Gossip.

Upgrades linear local audit hash chains with publicly verifiable, privacy-preserving
`O(log N)` Merkle transparency and mathematically sound multi-witness split-view
(equivocation) fraud proofs:
1. Privacy-Preserving Domain-Separated Binary Merkle Tree (`VerifiableMerkleTransparencyLog`):
   - Commits to `TamperEvidentAuditLog` entries using blinded leaf commitments
     `HMAC-SHA256(leaf_blinding_subkey, length_prefixed(log_id, seq, timestamp_ms, entry_hash))`
     so third-party auditors and federated peers can verify `O(log N)` inclusion and
     append-only consistency proofs without seeing confidential tenant payloads or
     holding the audit HMAC key.
   - Enforces RFC 6962 §2.1 domain separation (`0x00` leaf prefix, `0x01` interior
     node prefix) to block leaf/interior second-preimage tree-depth confusion.
2. `O(log N)` Inclusion & Append-Only Consistency Proofs:
   - `prove_inclusion` / `verify_inclusion_proof`: proves an entry is committed at
     `leaf_index` in `SignedTreeHead(tree_size=N)`.
   - `prove_consistency` / `verify_consistency_proof`: proves `STH(tree_size=M)` is
     an exact append-only prefix of `STH(tree_size=N)` (`0 <= M <= N`).
3. Multi-Witness Quorum & Mathematically Sound Equivocation Fraud Proofs (`SplitViewWitnessGossip`):
   - Derives isolated per-witness RFC 5869 HKDF-SHA512 signing subkeys with anti-Sybil
     case-folded witness IDs, bounded witness/revocation tables, and epoch rotation.
   - Serializes checkpoint ingestion under a single gossip lock (eliminating concurrent
     cross-size split-brain TOCTOU races) and enforces monotonic timestamps across sizes.
   - Distinguishes untrusted/malformed gossip consistency paths (`MerkleProofVerificationError`,
     preventing false-alarm quarantine DoS) from positive cryptographic split-view forks:
     * `SAME_SIZE_ROOT_EQUIVOCATION`: two witness-quorum-signed STHs at equal `tree_size`
       with divergent `root_hash` or `audit_head_hash`.
     * `INCONSISTENT_PREFIX_FORK`: two witness-quorum-signed STHs (`M < N`) accompanied by
       a **valid** RFC 6962 consistency proof showing `larger_sth.root_hash` commits to an
       `M`-leaf prefix root `conflicting_prefix_root_hash != smaller_sth.root_hash`.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import hmac
import math
import re
import threading
import time
from typing import Callable

from src.resilience.containment import SelfHealingCoordinator
from src.telemetry.audit_chain import AuditEntry, GENESIS_PREV_HASH, TamperEvidentAuditLog


EMPTY_MERKLE_ROOT_HEX = hashlib.sha256(b"").hexdigest()
_HEX64_CHARS = frozenset("0123456789abcdef")
_HEX128_CHARS = frozenset("0123456789abcdef")
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class MerkleTransparencyError(PermissionError):
    """Base fail-closed error for Merkle transparency and witness verification."""


class MerkleProofVerificationError(MerkleTransparencyError):
    """Raised when an inclusion, consistency, or witness signature check fails."""


class SplitViewEquivocationError(MerkleTransparencyError):
    """Raised when conflicting witness-attested tree histories (split-view) are proven."""

    def __init__(self, message: str, *, fraud_proof: "EquivocationFraudProof") -> None:
        super().__init__(message)
        self.fraud_proof = fraud_proof


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX64_CHARS for ch in value)


def _is_hex128(value: object) -> bool:
    return isinstance(value, str) and len(value) == 128 and all(ch in _HEX128_CHARS for ch in value)


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _hkdf_sha512(master_secret: bytes, info_str: str) -> bytes:
    salt = b"verifiable-swarm-kit-merkle-witness-hkdf-v1"
    prk = hmac.new(salt, master_secret, hashlib.sha512).digest()
    info = f"{len(info_str)}:{info_str}".encode("ascii") + b"\x01"
    return hmac.new(prk, info, hashlib.sha512).digest()


def _leaf_hash_from_commitment_bytes(commitment_32: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + commitment_32).digest()


def _node_hash(left_32: bytes, right_32: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left_32 + right_32).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _compute_subtree_root(leaf_hashes: Sequence[bytes], lo: int, hi: int) -> bytes:
    span = hi - lo
    if span == 0:
        return hashlib.sha256(b"").digest()
    if span == 1:
        return leaf_hashes[lo]
    k = _largest_power_of_two_less_than(span)
    left = _compute_subtree_root(leaf_hashes, lo, lo + k)
    right = _compute_subtree_root(leaf_hashes, lo + k, hi)
    return _node_hash(left, right)


def _build_inclusion_path(leaf_hashes: Sequence[bytes], m: int, lo: int, hi: int) -> list[str]:
    span = hi - lo
    if span <= 1:
        return []
    k = _largest_power_of_two_less_than(span)
    if m < lo + k:
        sub = _build_inclusion_path(leaf_hashes, m, lo, lo + k)
        sub.append(_compute_subtree_root(leaf_hashes, lo + k, hi).hex())
        return sub
    sub = _build_inclusion_path(leaf_hashes, m, lo + k, hi)
    sub.append(_compute_subtree_root(leaf_hashes, lo, lo + k).hex())
    return sub


def _build_consistency_subproof(
    leaf_hashes: Sequence[bytes],
    m: int,
    lo: int,
    hi: int,
    start_from_old_root: bool,
) -> list[str]:
    span = hi - lo
    if m == span:
        if start_from_old_root:
            return []
        return [_compute_subtree_root(leaf_hashes, lo, hi).hex()]
    k = _largest_power_of_two_less_than(span)
    if m <= k:
        sub = _build_consistency_subproof(leaf_hashes, m, lo, lo + k, start_from_old_root)
        sub.append(_compute_subtree_root(leaf_hashes, lo + k, hi).hex())
        return sub
    sub = _build_consistency_subproof(leaf_hashes, m - k, lo + k, hi, False)
    sub.append(_compute_subtree_root(leaf_hashes, lo, lo + k).hex())
    return sub


@dataclass(frozen=True)
class BlindedLeafRecord:
    """Privacy-preserving leaf commitment concealing raw tenant audit payloads."""

    leaf_index: int
    audit_seq: int
    blinded_commitment_hex: str
    leaf_hash_hex: str


@dataclass(frozen=True)
class MerkleInclusionProof:
    """RFC 6962 §2.1.1 O(log N) Merkle inclusion proof."""

    log_id: str
    leaf_index: int
    tree_size: int
    blinded_commitment_hex: str
    audit_path: tuple[str, ...]
    root_hash: str


@dataclass(frozen=True)
class MerkleConsistencyProof:
    """RFC 6962 §2.1.2 O(log N) append-only Merkle consistency proof."""

    log_id: str
    first_size: int
    second_size: int
    first_root_hash: str
    second_root_hash: str
    consistency_path: tuple[str, ...]


@dataclass(frozen=True)
class WitnessSignature:
    """Isolated per-witness HKDF-SHA512 checkpoint endorsement."""

    witness_id: str
    epoch: int
    signature_hex: str

    def __post_init__(self) -> None:
        _validate_id(self.witness_id, "witness_id")
        if not isinstance(self.epoch, int) or isinstance(self.epoch, bool) or self.epoch < 1:
            raise ValueError("epoch must be a positive integer.")
        if not _is_hex128(self.signature_hex):
            raise ValueError("signature_hex must be canonical 128-char lowercase hex (HMAC-SHA512).")


@dataclass(frozen=True)
class SignedTreeHead:
    """Multi-witness-signed Merkle Transparency Tree Head checkpoint (`sth1`)."""

    log_id: str
    tree_size: int
    root_hash: str
    timestamp_ms: int
    audit_head_hash: str
    witness_signatures: tuple[WitnessSignature, ...]

    def __post_init__(self) -> None:
        _validate_id(self.log_id, "log_id")
        if not isinstance(self.tree_size, int) or isinstance(self.tree_size, bool) or self.tree_size < 0:
            raise ValueError("tree_size must be a non-negative integer.")
        if not _is_hex64(self.root_hash):
            raise ValueError("root_hash must be canonical 64-char lowercase SHA-256 hex.")
        if not _is_hex64(self.audit_head_hash):
            raise ValueError("audit_head_hash must be canonical 64-char lowercase SHA-256 hex.")
        if self.tree_size == 0:
            if self.root_hash != EMPTY_MERKLE_ROOT_HEX:
                raise ValueError("tree_size=0 must have EMPTY_MERKLE_ROOT_HEX.")
            if self.audit_head_hash != GENESIS_PREV_HASH:
                raise ValueError("tree_size=0 must have GENESIS_PREV_HASH as audit_head_hash.")
        else:
            if self.root_hash == EMPTY_MERKLE_ROOT_HEX:
                raise ValueError("Non-empty SignedTreeHead (tree_size > 0) cannot have EMPTY_MERKLE_ROOT_HEX.")
            if self.audit_head_hash == GENESIS_PREV_HASH:
                raise ValueError("Non-empty SignedTreeHead (tree_size > 0) cannot have GENESIS_PREV_HASH.")
        if not isinstance(self.timestamp_ms, int) or isinstance(self.timestamp_ms, bool) or self.timestamp_ms < 0:
            raise ValueError("timestamp_ms must be a non-negative integer.")
        if not isinstance(self.witness_signatures, tuple):
            raise TypeError("witness_signatures must be a tuple of WitnessSignature.")
        for sig in self.witness_signatures:
            if not isinstance(sig, WitnessSignature):
                raise TypeError("All witness_signatures must be WitnessSignature instances.")


@dataclass(frozen=True)
class EquivocationFraudProof:
    """Mathematically sound, self-verifying evidence of a split-view / forked audit log."""

    log_id: str
    reason: str
    first_sth: SignedTreeHead
    second_sth: SignedTreeHead
    detected_at_ms: int
    conflicting_prefix_root_hash: str | None = None
    conflicting_prefix_consistency_path: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_id(self.log_id, "log_id")
        if self.reason not in ("SAME_SIZE_ROOT_EQUIVOCATION", "INCONSISTENT_PREFIX_FORK"):
            raise ValueError(f"Unsupported EquivocationFraudProof reason: {self.reason!r}")
        if not isinstance(self.first_sth, SignedTreeHead) or not isinstance(self.second_sth, SignedTreeHead):
            raise TypeError("first_sth and second_sth must be SignedTreeHead instances.")
        if not isinstance(self.detected_at_ms, int) or isinstance(self.detected_at_ms, bool) or self.detected_at_ms < 0:
            raise ValueError("detected_at_ms must be a non-negative integer.")
        if self.conflicting_prefix_root_hash is not None and not _is_hex64(self.conflicting_prefix_root_hash):
            raise ValueError("conflicting_prefix_root_hash must be canonical 64-char hex or None.")
        if not isinstance(self.conflicting_prefix_consistency_path, tuple) or len(
            self.conflicting_prefix_consistency_path
        ) > 66:
            raise ValueError("conflicting_prefix_consistency_path must be a tuple of <= 66 hex digests.")
        for item in self.conflicting_prefix_consistency_path:
            if not _is_hex64(item):
                raise ValueError("conflicting_prefix_consistency_path contains non-canonical hex.")


class WitnessIdentityPool:
    """Manages isolated per-witness HKDF-SHA512 signing keys, revocation, and epochs."""

    def __init__(
        self,
        *,
        witness_root_secret: bytes,
        max_witnesses: int = 256,
    ) -> None:
        if not isinstance(witness_root_secret, (bytes, bytearray)) or len(witness_root_secret) < 64:
            raise ValueError("witness_root_secret must be at least 64 random bytes.")
        if not isinstance(max_witnesses, int) or isinstance(max_witnesses, bool) or max_witnesses < 2:
            raise ValueError("max_witnesses must be an integer >= 2.")
        self._root = bytes(witness_root_secret)
        self._max_witnesses = max_witnesses
        self._lock = threading.Lock()
        self._epoch = 1
        self._min_valid_epoch = 1
        self._registered_witnesses: dict[str, str] = {}
        self._revoked_lower_ids: set[str] = set()

    @property
    def current_epoch(self) -> int:
        with self._lock:
            return self._epoch

    def register_witness(self, witness_id: str) -> None:
        _validate_id(witness_id, "witness_id")
        folded = witness_id.lower()
        with self._lock:
            if folded in self._revoked_lower_ids:
                raise MerkleTransparencyError(f"Witness '{witness_id}' is permanently revoked.")
            existing = self._registered_witnesses.get(folded)
            if existing is not None:
                if existing != witness_id:
                    raise MerkleTransparencyError(
                        f"Case-variant Sybil witness ID '{witness_id}' collides with '{existing}'."
                    )
                return
            if len(self._registered_witnesses) >= self._max_witnesses:
                raise MerkleTransparencyError(
                    f"Maximum registered witness capacity ({self._max_witnesses}) reached."
                )
            self._registered_witnesses[folded] = witness_id

    def revoke_witness(self, witness_id: str) -> None:
        _validate_id(witness_id, "witness_id")
        folded = witness_id.lower()
        with self._lock:
            if folded not in self._registered_witnesses and len(self._revoked_lower_ids) >= self._max_witnesses * 2:
                raise MerkleTransparencyError("Revoked witness capacity reached for unregistered IDs.")
            self._revoked_lower_ids.add(folded)

    def rotate_witness_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            self._epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_epoch = self._epoch
            return self._epoch

    def _derive_witness_subkey(self, canonical_lower_id: str, epoch: int) -> bytes:
        return _hkdf_sha512(self._root, f"wsth1|epoch:{epoch}|witness:{canonical_lower_id}")

    @staticmethod
    def _frame_sth_message(
        *,
        log_id: str,
        tree_size: int,
        root_hash: str,
        timestamp_ms: int,
        audit_head_hash: str,
        canonical_lower_id: str,
        epoch: int,
    ) -> bytes:
        fields = (
            "wsth1",
            log_id,
            str(tree_size),
            root_hash,
            str(timestamp_ms),
            audit_head_hash,
            canonical_lower_id,
            str(epoch),
        )
        return "|".join(f"{len(f)}:{f}" for f in fields).encode("ascii")

    def endorse_tree_head(
        self,
        *,
        witness_id: str,
        log_id: str,
        tree_size: int,
        root_hash: str,
        timestamp_ms: int,
        audit_head_hash: str,
    ) -> WitnessSignature:
        _validate_id(witness_id, "witness_id")
        _validate_id(log_id, "log_id")
        if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 0:
            raise ValueError("tree_size must be a non-negative integer.")
        if not _is_hex64(root_hash) or not _is_hex64(audit_head_hash):
            raise ValueError("root_hash and audit_head_hash must be 64-char lowercase hex.")
        if not isinstance(timestamp_ms, int) or isinstance(timestamp_ms, bool) or timestamp_ms < 0:
            raise ValueError("timestamp_ms must be a non-negative integer.")

        folded = witness_id.lower()
        with self._lock:
            if folded in self._revoked_lower_ids:
                raise MerkleTransparencyError(f"Witness '{witness_id}' is revoked and cannot endorse checkpoints.")
            registered = self._registered_witnesses.get(folded)
            if registered != witness_id:
                raise MerkleTransparencyError(f"Witness '{witness_id}' is not registered.")
            epoch = self._epoch
            subkey = self._derive_witness_subkey(folded, epoch)

        framed = self._frame_sth_message(
            log_id=log_id,
            tree_size=tree_size,
            root_hash=root_hash,
            timestamp_ms=timestamp_ms,
            audit_head_hash=audit_head_hash,
            canonical_lower_id=folded,
            epoch=epoch,
        )
        mac = hmac.new(subkey, framed, hashlib.sha512).hexdigest()
        return WitnessSignature(witness_id=witness_id, epoch=epoch, signature_hex=mac)

    def verify_sth_quorum(self, sth: SignedTreeHead, *, quorum_threshold: int) -> tuple[str, ...]:
        """Verify at least `quorum_threshold` distinct, active, unrevoked witnesses signed `sth`."""
        if not isinstance(sth, SignedTreeHead):
            raise TypeError("sth must be a SignedTreeHead.")
        if not isinstance(quorum_threshold, int) or isinstance(quorum_threshold, bool) or quorum_threshold < 1:
            raise ValueError("quorum_threshold must be a positive integer.")

        seen_folded: set[str] = set()
        verified_ids: list[str] = []

        with self._lock:
            if len(sth.witness_signatures) > self._max_witnesses:
                raise MerkleProofVerificationError("SignedTreeHead witness_signatures exceeds maximum capacity.")
            for sig in sth.witness_signatures:
                folded = sig.witness_id.lower()
                if folded in seen_folded:
                    raise MerkleProofVerificationError(
                        f"Duplicate or case-folded Sybil witness '{sig.witness_id}' in SignedTreeHead."
                    )
                seen_folded.add(folded)
                if folded in self._revoked_lower_ids:
                    raise MerkleProofVerificationError(f"Revoked witness '{sig.witness_id}' rejected.")
                registered = self._registered_witnesses.get(folded)
                if registered != sig.witness_id:
                    raise MerkleProofVerificationError(f"Unregistered witness '{sig.witness_id}' rejected.")
                if sig.epoch < self._min_valid_epoch or sig.epoch > self._epoch:
                    raise MerkleProofVerificationError(
                        f"Witness '{sig.witness_id}' epoch {sig.epoch} outside valid range "
                        f"[{self._min_valid_epoch}, {self._epoch}]."
                    )
                subkey = self._derive_witness_subkey(folded, sig.epoch)
                framed = self._frame_sth_message(
                    log_id=sth.log_id,
                    tree_size=sth.tree_size,
                    root_hash=sth.root_hash,
                    timestamp_ms=sth.timestamp_ms,
                    audit_head_hash=sth.audit_head_hash,
                    canonical_lower_id=folded,
                    epoch=sig.epoch,
                )
                expected_mac = hmac.new(subkey, framed, hashlib.sha512).hexdigest()
                if not hmac.compare_digest(
                    sig.signature_hex.encode("ascii"),
                    expected_mac.encode("ascii"),
                ):
                    raise MerkleProofVerificationError(
                        f"Invalid witness HMAC-SHA512 signature for '{sig.witness_id}'."
                    )
                verified_ids.append(sig.witness_id)

        if len(verified_ids) < quorum_threshold:
            raise MerkleProofVerificationError(
                f"Witness quorum not met: verified {len(verified_ids)} < required {quorum_threshold}."
            )
        return tuple(sorted(verified_ids))


def verify_inclusion_proof(
    proof: MerkleInclusionProof,
    *,
    expected_log_id: str | None = None,
    expected_root_hash: str | None = None,
) -> bool:
    """Statelessly verify an RFC 6962 O(log N) Merkle inclusion proof."""
    if not isinstance(proof, MerkleInclusionProof):
        raise TypeError("proof must be a MerkleInclusionProof.")
    _validate_id(proof.log_id, "log_id")
    if expected_log_id is not None and not hmac.compare_digest(
        proof.log_id.encode("ascii"),
        expected_log_id.encode("ascii"),
    ):
        raise MerkleProofVerificationError("Inclusion proof log_id mismatch.")
    if (
        not isinstance(proof.leaf_index, int)
        or isinstance(proof.leaf_index, bool)
        or not isinstance(proof.tree_size, int)
        or isinstance(proof.tree_size, bool)
        or proof.tree_size <= 0
        or proof.leaf_index < 0
        or proof.leaf_index >= proof.tree_size
    ):
        raise MerkleProofVerificationError("Invalid (leaf_index, tree_size) bounds in inclusion proof.")
    if not _is_hex64(proof.blinded_commitment_hex) or not _is_hex64(proof.root_hash):
        raise MerkleProofVerificationError("Non-canonical hex digest in inclusion proof.")
    if proof.root_hash == EMPTY_MERKLE_ROOT_HEX:
        raise MerkleProofVerificationError("Non-empty inclusion proof cannot have EMPTY_MERKLE_ROOT_HEX.")
    if expected_root_hash is not None:
        if not _is_hex64(expected_root_hash):
            raise MerkleProofVerificationError("expected_root_hash must be 64-char lowercase hex.")
        if not hmac.compare_digest(proof.root_hash.encode("ascii"), expected_root_hash.encode("ascii")):
            raise MerkleProofVerificationError("Inclusion proof root_hash does not match expected SignedTreeHead.")
    if not isinstance(proof.audit_path, tuple) or len(proof.audit_path) > 64:
        raise MerkleProofVerificationError("Invalid audit_path container or length.")
    for sibling_hex in proof.audit_path:
        if not _is_hex64(sibling_hex):
            raise MerkleProofVerificationError("Non-canonical 64-char sibling hash in audit_path.")

    sibling_on_right_flags: list[bool] = []
    lo = 0
    hi = proof.tree_size
    while hi - lo > 1:
        span = hi - lo
        k = _largest_power_of_two_less_than(span)
        if proof.leaf_index < lo + k:
            sibling_on_right_flags.append(True)
            hi = lo + k
        else:
            sibling_on_right_flags.append(False)
            lo = lo + k

    if len(proof.audit_path) != len(sibling_on_right_flags):
        raise MerkleProofVerificationError(
            f"Inclusion audit_path length mismatch: got {len(proof.audit_path)}, "
            f"expected {len(sibling_on_right_flags)}."
        )

    cur = _leaf_hash_from_commitment_bytes(bytes.fromhex(proof.blinded_commitment_hex))
    for sib_hex, sib_on_right in zip(proof.audit_path, reversed(sibling_on_right_flags)):
        sib = bytes.fromhex(sib_hex)
        cur = _node_hash(cur, sib) if sib_on_right else _node_hash(sib, cur)

    if not hmac.compare_digest(cur.hex().encode("ascii"), proof.root_hash.encode("ascii")):
        raise MerkleProofVerificationError("Merkle inclusion root reconstruction mismatch.")
    return True


def verify_consistency_proof(
    proof: MerkleConsistencyProof,
    *,
    expected_log_id: str | None = None,
) -> bool:
    """Statelessly verify an RFC 6962 §2.1.2 O(log N) append-only consistency proof."""
    if not isinstance(proof, MerkleConsistencyProof):
        raise TypeError("proof must be a MerkleConsistencyProof.")
    _validate_id(proof.log_id, "log_id")
    if expected_log_id is not None and not hmac.compare_digest(
        proof.log_id.encode("ascii"),
        expected_log_id.encode("ascii"),
    ):
        raise MerkleProofVerificationError("Consistency proof log_id mismatch.")
    if (
        not isinstance(proof.first_size, int)
        or isinstance(proof.first_size, bool)
        or not isinstance(proof.second_size, int)
        or isinstance(proof.second_size, bool)
        or proof.first_size < 0
        or proof.second_size < proof.first_size
    ):
        raise MerkleProofVerificationError("Invalid (first_size, second_size) bounds in consistency proof.")
    if not _is_hex64(proof.first_root_hash) or not _is_hex64(proof.second_root_hash):
        raise MerkleProofVerificationError("Non-canonical root hash in consistency proof.")
    if not isinstance(proof.consistency_path, tuple) or len(proof.consistency_path) > 66:
        raise MerkleProofVerificationError("Invalid consistency_path container or length.")
    for item_hex in proof.consistency_path:
        if not _is_hex64(item_hex):
            raise MerkleProofVerificationError("Non-canonical 64-char hash in consistency_path.")

    m = proof.first_size
    n = proof.second_size

    if m == 0:
        if proof.first_root_hash != EMPTY_MERKLE_ROOT_HEX:
            raise MerkleProofVerificationError("first_size=0 must have EMPTY_MERKLE_ROOT_HEX.")
        if n == 0 and proof.second_root_hash != EMPTY_MERKLE_ROOT_HEX:
            raise MerkleProofVerificationError("second_size=0 must have EMPTY_MERKLE_ROOT_HEX.")
        if n > 0 and proof.second_root_hash == EMPTY_MERKLE_ROOT_HEX:
            raise MerkleProofVerificationError("second_size > 0 cannot have EMPTY_MERKLE_ROOT_HEX.")
        if len(proof.consistency_path) != 0:
            raise MerkleProofVerificationError("first_size=0 consistency_path must be empty.")
        return True

    if proof.first_root_hash == EMPTY_MERKLE_ROOT_HEX or proof.second_root_hash == EMPTY_MERKLE_ROOT_HEX:
        raise MerkleProofVerificationError("Non-empty tree sizes cannot have EMPTY_MERKLE_ROOT_HEX.")

    if m == n:
        if len(proof.consistency_path) != 0:
            raise MerkleProofVerificationError("Equal-size consistency_path must be empty.")
        if not hmac.compare_digest(
            proof.first_root_hash.encode("ascii"),
            proof.second_root_hash.encode("ascii"),
        ):
            raise MerkleProofVerificationError("Equal-size tree heads have divergent root hashes!")
        return True

    frames: list[str] = []
    cur_m = m
    cur_n = n
    is_old_root = True
    while cur_m != cur_n:
        k = _largest_power_of_two_less_than(cur_n)
        if cur_m <= k:
            frames.append("LE_K")
            cur_n = k
        else:
            frames.append("GT_K")
            cur_m -= k
            cur_n -= k
            is_old_root = False

    expected_len = len(frames) + (0 if is_old_root else 1)
    if len(proof.consistency_path) != expected_len:
        raise MerkleProofVerificationError(
            f"Consistency proof path length mismatch: got {len(proof.consistency_path)}, expected {expected_len}."
        )

    idx = 0
    if is_old_root:
        old_acc = bytes.fromhex(proof.first_root_hash)
        new_acc = old_acc
    else:
        old_acc = bytes.fromhex(proof.consistency_path[0])
        new_acc = old_acc
        idx = 1

    for tag in reversed(frames):
        sib = bytes.fromhex(proof.consistency_path[idx])
        idx += 1
        if tag == "LE_K":
            new_acc = _node_hash(new_acc, sib)
        else:
            old_acc = _node_hash(sib, old_acc)
            new_acc = _node_hash(sib, new_acc)

    if not hmac.compare_digest(old_acc.hex().encode("ascii"), proof.first_root_hash.encode("ascii")):
        raise MerkleProofVerificationError("Consistency proof failed to reconstruct first_root_hash.")
    if not hmac.compare_digest(new_acc.hex().encode("ascii"), proof.second_root_hash.encode("ascii")):
        raise MerkleProofVerificationError("Consistency proof failed to reconstruct second_root_hash.")
    return True


class VerifiableMerkleTransparencyLog:
    """RFC 6962 privacy-preserving Merkle Transparency Log anchored to `TamperEvidentAuditLog`."""

    def __init__(
        self,
        *,
        log_id: str,
        blinding_secret: bytes,
        audit_log: TamperEvidentAuditLog,
        witness_pool: WitnessIdentityPool,
        clock: Callable[[], float] = time.time,
    ) -> None:
        _validate_id(log_id, "log_id")
        if not isinstance(blinding_secret, (bytes, bytearray)) or len(blinding_secret) < 32:
            raise ValueError("blinding_secret must be at least 32 random bytes.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(witness_pool, WitnessIdentityPool):
            raise TypeError("witness_pool must be a WitnessIdentityPool.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._log_id = log_id
        self._leaf_blind_key = _hkdf_sha512(bytes(blinding_secret), f"merkle-leaf-blind-v1|{log_id}")[:32]
        self._audit = audit_log
        self._witness_pool = witness_pool
        self._clock = clock

        self._lock = threading.Lock()
        self._last_ts_ms: int = 0
        self._leaves: list[BlindedLeafRecord] = []
        self._leaf_hash_bytes: list[bytes] = []
        self._committed_entry_hashes: list[str] = []

    @property
    def log_id(self) -> str:
        return self._log_id

    @property
    def tree_size(self) -> int:
        with self._lock:
            return len(self._leaves)

    def _monotonic_ts_ms_locked(self) -> int:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            raise ValueError("Clock returned non-finite timestamp.")
        ts_ms = int(float(raw) * 1000)
        if ts_ms < 0:
            raise ValueError("Clock timestamp must be non-negative.")
        if ts_ms > self._last_ts_ms:
            self._last_ts_ms = ts_ms
        return self._last_ts_ms

    def compute_blinded_commitment(self, entry: AuditEntry) -> str:
        """Compute deterministic privacy-preserving 32-byte hex commitment for an `AuditEntry`."""
        if not isinstance(entry, AuditEntry):
            raise TypeError("entry must be an AuditEntry.")
        fields = (self._log_id, str(entry.seq), str(entry.timestamp_ms), entry.entry_hash)
        framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("ascii")
        return hmac.new(self._leaf_blind_key, framed, hashlib.sha256).hexdigest()

    def sync_from_audit_log(self) -> int:
        """Verify full `TamperEvidentAuditLog` integrity and append any new entries as Merkle leaves."""
        entries = self._audit.snapshot()
        self._audit.verify_integrity(entries, expected_count=len(entries))

        with self._lock:
            existing_n = len(self._leaves)
            if len(entries) < existing_n:
                raise MerkleTransparencyError(
                    f"Audit log shrank from {existing_n} committed Merkle leaves to {len(entries)} entries!"
                )
            for idx in range(existing_n):
                if not hmac.compare_digest(
                    entries[idx].entry_hash.encode("ascii"),
                    self._committed_entry_hashes[idx].encode("ascii"),
                ):
                    raise MerkleTransparencyError(
                        f"Historical audit entry_hash diverged from committed Merkle leaf at seq {idx + 1}!"
                    )

            added = 0
            for idx in range(existing_n, len(entries)):
                entry = entries[idx]
                commitment_hex = self.compute_blinded_commitment(entry)
                commitment_bytes = bytes.fromhex(commitment_hex)
                l_hash = _leaf_hash_from_commitment_bytes(commitment_bytes)
                rec = BlindedLeafRecord(
                    leaf_index=idx,
                    audit_seq=entry.seq,
                    blinded_commitment_hex=commitment_hex,
                    leaf_hash_hex=l_hash.hex(),
                )
                self._leaves.append(rec)
                self._leaf_hash_bytes.append(l_hash)
                self._committed_entry_hashes.append(entry.entry_hash)
                added += 1
            return added

    def root_hash(self, *, tree_size: int | None = None) -> str:
        with self._lock:
            n = len(self._leaf_hash_bytes) if tree_size is None else tree_size
            if not isinstance(n, int) or isinstance(n, bool) or n < 0 or n > len(self._leaf_hash_bytes):
                raise ValueError(f"tree_size must be in [0, {len(self._leaf_hash_bytes)}].")
            if n == 0:
                return EMPTY_MERKLE_ROOT_HEX
            return _compute_subtree_root(self._leaf_hash_bytes, 0, n).hex()

    def get_leaf_record(self, leaf_index: int) -> BlindedLeafRecord:
        if not isinstance(leaf_index, int) or isinstance(leaf_index, bool):
            raise TypeError("leaf_index must be an int.")
        with self._lock:
            if leaf_index < 0 or leaf_index >= len(self._leaves):
                raise ValueError("leaf_index out of range.")
            return self._leaves[leaf_index]

    def issue_signed_tree_head(
        self,
        *,
        witness_ids: Sequence[str],
        sync_first: bool = True,
    ) -> SignedTreeHead:
        """Sync audit log and collect distinct witness endorsements over the current Merkle root."""
        if not isinstance(witness_ids, Sequence) or isinstance(witness_ids, (str, bytes)) or not witness_ids:
            raise ValueError("witness_ids must be a non-empty sequence of registered witness IDs.")
        if sync_first:
            self.sync_from_audit_log()

        with self._lock:
            size = len(self._leaf_hash_bytes)
            r_hash = EMPTY_MERKLE_ROOT_HEX if size == 0 else _compute_subtree_root(self._leaf_hash_bytes, 0, size).hex()
            a_head = GENESIS_PREV_HASH if size == 0 else self._committed_entry_hashes[size - 1]
            ts_ms = self._monotonic_ts_ms_locked()

        sigs = tuple(
            self._witness_pool.endorse_tree_head(
                witness_id=wid,
                log_id=self._log_id,
                tree_size=size,
                root_hash=r_hash,
                timestamp_ms=ts_ms,
                audit_head_hash=a_head,
            )
            for wid in witness_ids
        )
        return SignedTreeHead(
            log_id=self._log_id,
            tree_size=size,
            root_hash=r_hash,
            timestamp_ms=ts_ms,
            audit_head_hash=a_head,
            witness_signatures=sigs,
        )

    def prove_inclusion(
        self,
        *,
        leaf_index: int,
        tree_size: int | None = None,
    ) -> MerkleInclusionProof:
        """Generate an RFC 6962 O(log N) Merkle inclusion proof for `leaf_index` in `tree_size`."""
        if not isinstance(leaf_index, int) or isinstance(leaf_index, bool):
            raise TypeError("leaf_index must be an int.")
        with self._lock:
            n = len(self._leaf_hash_bytes) if tree_size is None else tree_size
            if not isinstance(n, int) or isinstance(n, bool) or n <= 0 or n > len(self._leaf_hash_bytes):
                raise ValueError("tree_size must be an integer in [1, current_tree_size].")
            if leaf_index < 0 or leaf_index >= n:
                raise ValueError("leaf_index must be in [0, tree_size - 1].")
            path = tuple(_build_inclusion_path(self._leaf_hash_bytes, leaf_index, 0, n))
            r_hash = _compute_subtree_root(self._leaf_hash_bytes, 0, n).hex()
            commitment_hex = self._leaves[leaf_index].blinded_commitment_hex

        return MerkleInclusionProof(
            log_id=self._log_id,
            leaf_index=leaf_index,
            tree_size=n,
            blinded_commitment_hex=commitment_hex,
            audit_path=path,
            root_hash=r_hash,
        )

    def prove_consistency(self, *, first_size: int, second_size: int | None = None) -> MerkleConsistencyProof:
        """Generate an RFC 6962 §2.1.2 O(log N) consistency proof between `first_size` and `second_size`."""
        if not isinstance(first_size, int) or isinstance(first_size, bool):
            raise TypeError("first_size must be an int.")
        with self._lock:
            n = len(self._leaf_hash_bytes) if second_size is None else second_size
            if (
                not isinstance(n, int)
                or isinstance(n, bool)
                or first_size < 0
                or n < first_size
                or n > len(self._leaf_hash_bytes)
            ):
                raise ValueError("Require 0 <= first_size <= second_size <= current_tree_size.")
            first_root = (
                EMPTY_MERKLE_ROOT_HEX
                if first_size == 0
                else _compute_subtree_root(self._leaf_hash_bytes, 0, first_size).hex()
            )
            second_root = (
                EMPTY_MERKLE_ROOT_HEX if n == 0 else _compute_subtree_root(self._leaf_hash_bytes, 0, n).hex()
            )
            if first_size == 0 or first_size == n:
                c_path: tuple[str, ...] = ()
            else:
                c_path = tuple(_build_consistency_subproof(self._leaf_hash_bytes, first_size, 0, n, True))

        return MerkleConsistencyProof(
            log_id=self._log_id,
            first_size=first_size,
            second_size=n,
            first_root_hash=first_root,
            second_root_hash=second_root,
            consistency_path=c_path,
        )


class SplitViewWitnessGossip:
    """Gossip monitor detecting forked/equivocated SignedTreeHeads with sound fraud proofs."""

    def __init__(
        self,
        *,
        expected_log_id: str,
        witness_pool: WitnessIdentityPool,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        quorum_threshold: int = 2,
        clock: Callable[[], float] = time.time,
        max_tracked_heads: int = 1024,
        max_fraud_proofs: int = 256,
    ) -> None:
        _validate_id(expected_log_id, "expected_log_id")
        if not isinstance(witness_pool, WitnessIdentityPool):
            raise TypeError("witness_pool must be a WitnessIdentityPool.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator.")
        if not isinstance(quorum_threshold, int) or isinstance(quorum_threshold, bool) or quorum_threshold < 2:
            raise ValueError("quorum_threshold must be an integer >= 2 for multi-witness split-view defense.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if not isinstance(max_tracked_heads, int) or isinstance(max_tracked_heads, bool) or max_tracked_heads < 4:
            raise ValueError("max_tracked_heads must be an integer >= 4.")
        if not isinstance(max_fraud_proofs, int) or isinstance(max_fraud_proofs, bool) or max_fraud_proofs < 1:
            raise ValueError("max_fraud_proofs must be a positive integer.")

        self._log_id = expected_log_id
        self._witness_pool = witness_pool
        self._audit = audit_log
        self._containment = containment
        self._quorum_threshold = quorum_threshold
        self._clock = clock
        self._max_tracked_heads = max_tracked_heads
        self._max_fraud_proofs = max_fraud_proofs

        self._lock = threading.Lock()
        self._heads_by_size: OrderedDict[int, SignedTreeHead] = OrderedDict()
        self._latest_sth: SignedTreeHead | None = None
        self._fraud_proofs: deque[EquivocationFraudProof] = deque(maxlen=max_fraud_proofs)

    @property
    def latest_verified_sth(self) -> SignedTreeHead | None:
        with self._lock:
            return self._latest_sth

    def fraud_proofs(self) -> tuple[EquivocationFraudProof, ...]:
        with self._lock:
            return tuple(self._fraud_proofs)

    def _now_ms(self) -> int:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or raw < 0:
            raise ValueError("Clock returned invalid timestamp.")
        return int(float(raw) * 1000)

    def _emit_fraud_proof_unlocked(
        self,
        *,
        reason: str,
        first_sth: SignedTreeHead,
        second_sth: SignedTreeHead,
        detected_at_ms: int,
        conflicting_prefix_root_hash: str | None = None,
        conflicting_prefix_consistency_path: tuple[str, ...] = (),
    ) -> EquivocationFraudProof:
        proof = EquivocationFraudProof(
            log_id=self._log_id,
            reason=reason,
            first_sth=first_sth,
            second_sth=second_sth,
            detected_at_ms=detected_at_ms,
            conflicting_prefix_root_hash=conflicting_prefix_root_hash,
            conflicting_prefix_consistency_path=conflicting_prefix_consistency_path,
        )
        self._audit.append(
            tenant_id="system-transparency",
            actor="split-view-witness-gossip",
            action="TRANSPARENCY_EQUIVOCATION_DETECTED",
            details={
                "first_root_hash": first_sth.root_hash,
                "first_tree_size": first_sth.tree_size,
                "log_id": self._log_id,
                "reason": reason,
                "second_root_hash": second_sth.root_hash,
                "second_tree_size": second_sth.tree_size,
            },
        )
        self._containment.record_tenant_anomaly(
            tenant_id="system-transparency",
            reason=f"SplitViewEquivocation:{reason}",
        )
        return proof

    def verify_fraud_proof(self, proof: EquivocationFraudProof) -> bool:
        """Cryptographically verify that `proof` proves an undeniable split-view history fork."""
        if not isinstance(proof, EquivocationFraudProof):
            raise TypeError("proof must be an EquivocationFraudProof.")
        if not hmac.compare_digest(proof.log_id.encode("ascii"), self._log_id.encode("ascii")):
            raise MerkleProofVerificationError("Fraud proof log_id mismatch.")
        if proof.first_sth.log_id != self._log_id or proof.second_sth.log_id != self._log_id:
            raise MerkleProofVerificationError("Fraud proof STH log_id mismatch.")

        # Both SignedTreeHeads MUST carry valid distinct-witness quorums!
        self._witness_pool.verify_sth_quorum(proof.first_sth, quorum_threshold=self._quorum_threshold)
        self._witness_pool.verify_sth_quorum(proof.second_sth, quorum_threshold=self._quorum_threshold)

        if proof.first_sth.tree_size == proof.second_sth.tree_size:
            if proof.reason != "SAME_SIZE_ROOT_EQUIVOCATION":
                raise MerkleProofVerificationError("Equal-size fraud proof must have reason SAME_SIZE_ROOT_EQUIVOCATION.")
            same_root = hmac.compare_digest(
                proof.first_sth.root_hash.encode("ascii"),
                proof.second_sth.root_hash.encode("ascii"),
            )
            same_audit = hmac.compare_digest(
                proof.first_sth.audit_head_hash.encode("ascii"),
                proof.second_sth.audit_head_hash.encode("ascii"),
            )
            if same_root and same_audit:
                raise MerkleProofVerificationError("Fraud proof STHs at equal tree_size are identical, not forked!")
            return True

        # Cross-size fork: require positive cryptographic proof that larger.root_hash commits to
        # an M-leaf prefix root R_M' != smaller.root_hash!
        if proof.reason != "INCONSISTENT_PREFIX_FORK":
            raise MerkleProofVerificationError("Cross-size fraud proof must have reason INCONSISTENT_PREFIX_FORK.")
        smaller, larger = (
            (proof.first_sth, proof.second_sth)
            if proof.first_sth.tree_size < proof.second_sth.tree_size
            else (proof.second_sth, proof.first_sth)
        )
        if smaller.tree_size <= 0:
            raise MerkleProofVerificationError("tree_size=0 cannot form a cross-size prefix fork.")
        if proof.conflicting_prefix_root_hash is None:
            raise MerkleProofVerificationError(
                "Cross-size EquivocationFraudProof requires conflicting_prefix_root_hash."
            )
        if hmac.compare_digest(
            proof.conflicting_prefix_root_hash.encode("ascii"),
            smaller.root_hash.encode("ascii"),
        ):
            raise MerkleProofVerificationError(
                "conflicting_prefix_root_hash matches smaller.root_hash (consistent, not forked!)."
            )

        positive_fork_witness = MerkleConsistencyProof(
            log_id=self._log_id,
            first_size=smaller.tree_size,
            second_size=larger.tree_size,
            first_root_hash=proof.conflicting_prefix_root_hash,
            second_root_hash=larger.root_hash,
            consistency_path=proof.conflicting_prefix_consistency_path,
        )
        # Must SUCCEED: proving larger.root_hash's authentic M-prefix is conflicting_prefix_root_hash != smaller.root_hash!
        verify_consistency_proof(positive_fork_witness, expected_log_id=self._log_id)
        return True

    def ingest_checkpoint(
        self,
        sth: SignedTreeHead,
        *,
        consistency_proof: MerkleConsistencyProof | None = None,
    ) -> SignedTreeHead:
        """Verify witness quorum & append-only consistency under gossip lock, catching split-view forks."""
        if not isinstance(sth, SignedTreeHead):
            raise TypeError("sth must be a SignedTreeHead.")
        if not hmac.compare_digest(sth.log_id.encode("ascii"), self._log_id.encode("ascii")):
            raise MerkleProofVerificationError(
                f"SignedTreeHead log_id '{sth.log_id}' does not match '{self._log_id}'."
            )

        # 1. Authenticate witness quorum FIRST (forged STHs never trigger false-positive equivocation alarms!)
        self._witness_pool.verify_sth_quorum(sth, quorum_threshold=self._quorum_threshold)
        detected_ms = self._now_ms()

        fraud_params: dict[str, object] | None = None

        # 2. Serialize all history comparisons + state commits under self._lock (zero cross-size TOCTOU!)
        with self._lock:
            existing_same_size = self._heads_by_size.get(sth.tree_size)
            if existing_same_size is not None:
                same_root = hmac.compare_digest(
                    existing_same_size.root_hash.encode("ascii"),
                    sth.root_hash.encode("ascii"),
                )
                same_audit = hmac.compare_digest(
                    existing_same_size.audit_head_hash.encode("ascii"),
                    sth.audit_head_hash.encode("ascii"),
                )
                if not (same_root and same_audit):
                    fraud_params = {
                        "reason": "SAME_SIZE_ROOT_EQUIVOCATION",
                        "first_sth": existing_same_size,
                        "second_sth": sth,
                        "detected_at_ms": detected_ms,
                    }
                else:
                    return existing_same_size
            else:
                # Enforce monotonic timestamps against nearest smaller and nearest larger verified STHs
                smaller_sizes = [sz for sz in self._heads_by_size if sz < sth.tree_size]
                larger_sizes = [sz for sz in self._heads_by_size if sz > sth.tree_size]
                pred_sth = self._heads_by_size[max(smaller_sizes)] if smaller_sizes else None
                succ_sth = self._heads_by_size[min(larger_sizes)] if larger_sizes else None

                if pred_sth is not None and sth.timestamp_ms < pred_sth.timestamp_ms:
                    raise MerkleProofVerificationError(
                        f"SignedTreeHead timestamp rollback: size {sth.tree_size} ts={sth.timestamp_ms} "
                        f"< size {pred_sth.tree_size} ts={pred_sth.timestamp_ms}."
                    )
                if succ_sth is not None and sth.timestamp_ms > succ_sth.timestamp_ms:
                    raise MerkleProofVerificationError(
                        f"SignedTreeHead timestamp ordering violation: size {sth.tree_size} ts={sth.timestamp_ms} "
                        f"> size {succ_sth.tree_size} ts={succ_sth.timestamp_ms}."
                    )

                anchor = self._latest_sth
                if anchor is not None and anchor.tree_size > 0 and sth.tree_size > 0:
                    smaller, larger = (anchor, sth) if anchor.tree_size < sth.tree_size else (sth, anchor)
                    if consistency_proof is None:
                        raise MerkleProofVerificationError(
                            f"consistency_proof is required when advancing between non-empty tree sizes "
                            f"({smaller.tree_size} -> {larger.tree_size})."
                        )
                    if not isinstance(consistency_proof, MerkleConsistencyProof):
                        raise TypeError("consistency_proof must be a MerkleConsistencyProof.")
                    if (
                        consistency_proof.first_size != smaller.tree_size
                        or consistency_proof.second_size != larger.tree_size
                        or not hmac.compare_digest(
                            consistency_proof.second_root_hash.encode("ascii"),
                            larger.root_hash.encode("ascii"),
                        )
                    ):
                        raise MerkleProofVerificationError(
                            "Consistency proof sizes or second_root_hash do not match target SignedTreeHeads."
                        )

                    # Cryptographically verify the consistency proof FIRST!
                    # If the path itself is garbage/corrupted, verify_consistency_proof raises
                    # MerkleProofVerificationError (preventing untrusted gossip quarantine DoS!).
                    verify_consistency_proof(consistency_proof, expected_log_id=self._log_id)

                    # Now consistency_proof is PROVEN to connect larger.root_hash to consistency_proof.first_root_hash!
                    # If consistency_proof.first_root_hash != smaller.root_hash, we have an UNFORGEABLE cross-size fork!
                    if not hmac.compare_digest(
                        consistency_proof.first_root_hash.encode("ascii"),
                        smaller.root_hash.encode("ascii"),
                    ):
                        fraud_params = {
                            "reason": "INCONSISTENT_PREFIX_FORK",
                            "first_sth": smaller,
                            "second_sth": larger,
                            "detected_at_ms": detected_ms,
                            "conflicting_prefix_root_hash": consistency_proof.first_root_hash,
                            "conflicting_prefix_consistency_path": consistency_proof.consistency_path,
                        }

                if fraud_params is None:
                    if len(self._heads_by_size) >= self._max_tracked_heads:
                        # Evict oldest non-latest head to bound memory while keeping latest_sth anchored
                        for old_sz in list(self._heads_by_size.keys()):
                            if self._latest_sth is None or old_sz != self._latest_sth.tree_size:
                                del self._heads_by_size[old_sz]
                                break
                    self._heads_by_size[sth.tree_size] = sth
                    if self._latest_sth is None or sth.tree_size > self._latest_sth.tree_size:
                        self._latest_sth = sth

        if fraud_params is not None:
            proof = self._emit_fraud_proof_unlocked(
                reason=str(fraud_params["reason"]),
                first_sth=fraud_params["first_sth"],  # type: ignore[arg-type]
                second_sth=fraud_params["second_sth"],  # type: ignore[arg-type]
                detected_at_ms=int(fraud_params["detected_at_ms"]),  # type: ignore[arg-type]
                conflicting_prefix_root_hash=fraud_params.get("conflicting_prefix_root_hash"),  # type: ignore[arg-type]
                conflicting_prefix_consistency_path=fraud_params.get(
                    "conflicting_prefix_consistency_path", ()
                ),  # type: ignore[arg-type]
            )
            with self._lock:
                self._fraud_proofs.append(proof)
            raise SplitViewEquivocationError(
                f"Split-view equivocation proven ({proof.reason})!",
                fraud_proof=proof,
            )

        self._audit.append(
            tenant_id="system-transparency",
            actor="split-view-witness-gossip",
            action="TRANSPARENCY_CHECKPOINT_VERIFIED",
            details={
                "log_id": self._log_id,
                "root_hash": sth.root_hash,
                "tree_size": sth.tree_size,
                "witness_count": len(sth.witness_signatures),
            },
        )
        return sth
