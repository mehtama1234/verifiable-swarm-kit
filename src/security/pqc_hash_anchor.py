"""Post-Quantum Hybrid Hash-Based Merkle-Lamport (`MSS-Lamport-SHA256` + `HMAC-SHA512`) Anchor.

Provides zero-shared-secret, quantum-resistant (hash-preimage-only) public
checkpoint verification alongside `CryptoAgileKeyRing` symmetric `HMAC-SHA512`
using 100% Python 3.12 standard-library primitives (`hashlib.sha256`, `sha512`, `hmac`):
1. Textbook Merkle Signature Scheme over Lamport-SHA256 One-Time Keys (Lamport 1979 /
   Merkle 1979 / RFC 8391 hash-tree commitment):
   - Derives `tree_capacity` (`2^h` in `{4, 8, 16, 32, 64}`) one-time 256-bit Lamport
     keypairs from a 64-byte root seed using RFC 5869 HKDF-SHA512.
   - Domain-separates every single bit-preimage hash by `(anchor_id, tree_epoch,
     leaf_index, bit_position, bit_value)` (`0x00 || framed_context || sk_32`) to defeat
     multi-target and cross-position preimage collisions.
   - Aggregates all `tree_capacity` compressed 32-byte Lamport public-key commitments
     under a single balanced RFC 6962 `0x00`/`0x01` Merkle root: `pqc_master_root_sha256`.
2. Strict Pre-Flight Validation & Atomic One-Time Key Burn:
   - Blocks registered runtime secrets, high-confidence credential patterns, prompt
     poisoning, Unicode format/BiDi `Cf` controls, and unverified/under-quorum
     `SignedTreeHead` witnesses *before* allocating a Lamport leaf (preventing invalid
     inputs from burning finite one-time keys).
   - Atomically increments `_next_leaf_index` under mutex *before* computing or
     returning any Lamport signature, permanently preventing two-time Lamport key
     reuse even under 40-thread concurrent bursts and failing closed with
     `PqcKeyExhaustedError` when the epoch tree is full.
3. Hybrid Dual-Cryptosystem, Consume-Once Replay Guard & Stateless Public Verification:
   - `verify_public_pqc_checkpoint`: verifies a `HybridPqcCheckpoint` statelessly
     using **only** the 32-byte `expected_pqc_master_root_sha256` (zero shared HMAC
     secrets required by external auditors or federated partners!).
   - `verify_hybrid_checkpoint`: requires **both** the stateless `MSS-Lamport-SHA256`
     post-quantum public proof **and** the `CryptoAgileKeyRing` `HMAC-SHA512`
     envelope + `TamperEvidentAuditLog` claim binding to verify cleanly, with optional
     `consume_once=True` anti-replay protection.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import struct
import threading
import time
from types import MappingProxyType
from typing import Callable
import unicodedata
import urllib.parse

from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog
from src.telemetry.merkle_transparency import (
    MerkleInclusionProof,
    MerkleProofVerificationError,
    MerkleTransparencyError,
    SignedTreeHead,
    WitnessIdentityPool,
    verify_inclusion_proof,
)


HYBRID_PQC_ENVELOPE_PURPOSE = "pqc:hybrid-checkpoint-v1"
PQC_SUITE_ID = "HYBRID-HMAC-SHA512+MSS-LAMPORT-SHA256-V1"

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_HEX64_CHARS = frozenset("0123456789abcdef")
_FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_WS_RE = re.compile(r"\s+")
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class PqcAnchorError(PermissionError):
    """Base fail-closed error for post-quantum hybrid checkpoint signing or verification."""


class PqcKeyExhaustedError(PqcAnchorError):
    """Raised when all one-time Lamport leaves in the current MSS epoch tree have been burned."""


class PqcVerificationError(PqcAnchorError):
    """Raised when a post-quantum Lamport-Merkle or hybrid HMAC-SHA512 proof fails verification."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_power_of_two_capacity(value: object) -> bool:
    if not _is_strict_int(value):
        return False
    iv = int(value)
    return 4 <= iv <= 64 and (iv & (iv - 1)) == 0


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX64_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in PQC JSON payload.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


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


def _scan_public_metadata_strings(
    collected_strings: Sequence[str],
    *,
    registered_secrets: Sequence[str],
) -> None:
    for s in collected_strings:
        if any(unicodedata.category(ch) == "Cf" for ch in s):
            raise PqcAnchorError("Unicode format/BiDi control characters forbidden in public PQC metadata.")
        poison = _detect_prompt_poisoning(s)
        if poison is not None:
            raise PqcAnchorError(f"Prompt poisoning blocked in public PQC metadata ({poison}).")

    joined = " ".join(collected_strings)
    unquoted = _unquote_fixed_point(joined)
    nfkc = unicodedata.normalize("NFKC", unquoted)
    compact = _WS_RE.sub("", nfkc)
    compact_lower = compact.lower()

    for pat in _HIGH_CONF_SECRET_PATTERNS:
        if pat.search(joined) or pat.search(nfkc):
            raise PqcAnchorError("High-confidence credential pattern blocked from public PQC metadata.")

    for sec in registered_secrets:
        sec_bytes = sec.encode("utf-8")
        sec_hex = sec_bytes.hex()
        if (
            sec in joined
            or sec in unquoted
            or sec in nfkc
            or sec in compact
            or sec_hex in compact_lower
        ):
            raise PqcAnchorError("Registered runtime secret blocked from public PQC checkpoint metadata!")
        for inv in _b64_invariants(sec_bytes):
            if inv in compact:
                raise PqcAnchorError("Encoded runtime secret blocked from public PQC checkpoint metadata!")


def _validate_metadata(
    meta: Mapping[str, object],
    *,
    collected_strings: list[str] | None = None,
    depth: int = 0,
) -> Mapping[str, object]:
    if depth > 8:
        raise ValueError("Checkpoint metadata exceeds max nesting depth 8.")
    out: dict[str, object] = {}
    for k, v in meta.items():
        if not isinstance(k, str) or not k or len(k) > 64:
            raise ValueError("Metadata keys must be non-empty strings <= 64 chars.")
        if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
            raise ValueError(f"Forbidden metadata key: {k!r}")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in k):
            raise ValueError("Metadata keys cannot contain ASCII control characters.")
        k.encode("utf-8")
        if collected_strings is not None:
            collected_strings.append(k)
        if v is None or isinstance(v, (bool, int)):
            out[k] = v
        elif isinstance(v, float):
            if not math.isfinite(v):
                raise ValueError("Non-finite float forbidden in checkpoint metadata.")
            out[k] = v
        elif isinstance(v, str):
            if "\x00" in v or len(v) > 512:
                raise ValueError("Metadata string contains NUL or exceeds 512 chars.")
            v.encode("utf-8")
            if collected_strings is not None:
                collected_strings.append(v)
            out[k] = v
        elif isinstance(v, Mapping):
            out[k] = _validate_metadata(v, collected_strings=collected_strings, depth=depth + 1)
        elif isinstance(v, (list, tuple)):
            if len(v) > 64:
                raise ValueError("Metadata list exceeds 64 items.")
            clean_items: list[object] = []
            for item in v:
                if isinstance(item, (bool, int)) or item is None:
                    clean_items.append(item)
                elif isinstance(item, str) and "\x00" not in item and len(item) <= 256:
                    item.encode("utf-8")
                    if collected_strings is not None:
                        collected_strings.append(item)
                    clean_items.append(item)
                else:
                    raise ValueError("Unsupported item inside metadata list.")
            out[k] = tuple(clean_items)
        else:
            raise TypeError(f"Unsupported metadata value type: {type(v).__name__}")
    return MappingProxyType(out)


def _thaw_meta(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_meta(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_meta(v) for v in value]
    return value


def _derive_leaf_master_prk(root_seed: bytes, anchor_id: str, tree_epoch: int, leaf_index: int) -> bytes:
    salt = f"vsk-pqc-mss-lamport-v1|{anchor_id}|epoch:{tree_epoch}|leaf:{leaf_index}".encode("ascii")
    return hmac.new(salt, root_seed, hashlib.sha512).digest()


def _derive_lamport_bit_pair_sk(leaf_prk: bytes, bit_index: int) -> tuple[bytes, bytes]:
    """Derive two isolated 32-byte preimages `(sk_bit0, sk_bit1)` from one `HMAC-SHA512` expand step."""
    info = struct.pack(">H", bit_index) + b"\x01"
    okm_64 = hmac.new(leaf_prk, info, hashlib.sha512).digest()
    return okm_64[:32], okm_64[32:]


def _hash_lamport_preimage(
    *,
    anchor_id_bytes: bytes,
    tree_epoch: int,
    leaf_index: int,
    bit_index: int,
    bit_val: int,
    preimage_32: bytes,
) -> bytes:
    """Position- and bit-domain-separated SHA-256 preimage hash (blocks multi-target bit swaps)."""
    header = (
        b"\x00PQC-LAMPORT-PK-V1|"
        + struct.pack(">H", len(anchor_id_bytes))
        + anchor_id_bytes
        + struct.pack(">IIHB", tree_epoch, leaf_index, bit_index, bit_val)
    )
    return hashlib.sha256(header + preimage_32).digest()


def _compress_lamport_public_key(
    *,
    anchor_id_bytes: bytes,
    tree_epoch: int,
    leaf_index: int,
    concat_512_pk_hashes: bytes,
) -> bytes:
    """Compress all 512 32-byte public preimage hashes into one 32-byte leaf commitment."""
    header = (
        b"\x02PQC-LAMPORT-LEAF-COMMIT-V1|"
        + struct.pack(">H", len(anchor_id_bytes))
        + anchor_id_bytes
        + struct.pack(">II", tree_epoch, leaf_index)
    )
    return hashlib.sha256(header + concat_512_pk_hashes).digest()


def _merkle_leaf_hash(pk_commitment_32: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + pk_commitment_32).digest()


def _merkle_node_hash(left_32: bytes, right_32: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left_32 + right_32).digest()


def _compute_mss_subtree(leaf_hashes: list[bytes], lo: int, hi: int) -> bytes:
    span = hi - lo
    if span == 1:
        return leaf_hashes[lo]
    k = 1 << ((span - 1).bit_length() - 1)
    return _merkle_node_hash(
        _compute_mss_subtree(leaf_hashes, lo, lo + k),
        _compute_mss_subtree(leaf_hashes, lo + k, hi),
    )


def _build_mss_auth_path(leaf_hashes: list[bytes], leaf_idx: int, lo: int, hi: int) -> list[str]:
    span = hi - lo
    if span <= 1:
        return []
    k = 1 << ((span - 1).bit_length() - 1)
    if leaf_idx < lo + k:
        sub = _build_mss_auth_path(leaf_hashes, leaf_idx, lo, lo + k)
        sub.append(_compute_mss_subtree(leaf_hashes, lo + k, hi).hex())
        return sub
    sub = _build_mss_auth_path(leaf_hashes, leaf_idx, lo + k, hi)
    sub.append(_compute_mss_subtree(leaf_hashes, lo, lo + k).hex())
    return sub


def _compute_checkpoint_message_digest(
    *,
    anchor_id: str,
    tree_epoch: int,
    tree_capacity: int,
    leaf_index: int,
    pqc_master_root_sha256: str,
    checkpoint_type: str,
    subject_sha256: str,
    timestamp_ms: int,
    canonical_metadata_json: str,
) -> bytes:
    fields = (
        PQC_SUITE_ID,
        anchor_id,
        str(tree_epoch),
        str(tree_capacity),
        str(leaf_index),
        pqc_master_root_sha256,
        checkpoint_type,
        subject_sha256,
        str(timestamp_ms),
        canonical_metadata_json,
    )
    framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
    return hashlib.sha256(framed).digest()


@dataclass(frozen=True)
class HybridPqcCheckpoint:
    """Self-contained hybrid `HMAC-SHA512` + `MSS-Lamport-SHA256` post-quantum checkpoint."""

    suite_id: str
    anchor_id: str
    tree_epoch: int
    tree_capacity: int
    leaf_index: int
    pqc_master_root_sha256: str
    checkpoint_type: str
    subject_sha256: str
    timestamp_ms: int
    canonical_metadata_json: str
    # Hex-encoded 256*32 = 8192 bytes (16384 hex chars) of revealed one-time preimages
    revealed_preimages_hex: str
    # Hex-encoded 256*32 = 8192 bytes (16384 hex chars) of unrevealed sibling public hashes
    sibling_pub_hashes_hex: str
    # Balanced RFC 6962 O(log2 K) Merkle inclusion path from leaf public commitment to pqc_master_root_sha256
    merkle_auth_path: tuple[str, ...]
    audit_seq: int
    audit_entry_hash: str
    sealed_hmac_envelope: str

    def __post_init__(self) -> None:
        if self.suite_id != PQC_SUITE_ID:
            raise ValueError(f"Unsupported PQC suite_id: {self.suite_id!r}")
        _validate_id(self.anchor_id, "anchor_id")
        _validate_id(self.checkpoint_type, "checkpoint_type")
        if not _is_strict_int(self.tree_epoch) or self.tree_epoch < 1:
            raise ValueError("tree_epoch must be a positive integer.")
        if not _is_power_of_two_capacity(self.tree_capacity):
            raise ValueError("tree_capacity must be a power of two in {4, 8, 16, 32, 64}.")
        if not _is_strict_int(self.leaf_index) or self.leaf_index < 0 or self.leaf_index >= self.tree_capacity:
            raise ValueError("leaf_index out of [0, tree_capacity - 1] bounds.")
        if not _is_hex64(self.pqc_master_root_sha256) or not _is_hex64(self.subject_sha256) or not _is_hex64(
            self.audit_entry_hash
        ):
            raise ValueError("Digest fields must be canonical 64-char lowercase hex.")
        if not _is_strict_int(self.timestamp_ms) or self.timestamp_ms < 0:
            raise ValueError("timestamp_ms must be a non-negative integer.")
        if not _is_strict_int(self.audit_seq) or self.audit_seq <= 0:
            raise ValueError("audit_seq must be a positive integer.")
        if (
            not isinstance(self.revealed_preimages_hex, str)
            or len(self.revealed_preimages_hex) != 256 * 64
            or not all(ch in _HEX64_CHARS for ch in self.revealed_preimages_hex)
        ):
            raise ValueError("revealed_preimages_hex must be exactly 16384 lowercase hex chars.")
        if (
            not isinstance(self.sibling_pub_hashes_hex, str)
            or len(self.sibling_pub_hashes_hex) != 256 * 64
            or not all(ch in _HEX64_CHARS for ch in self.sibling_pub_hashes_hex)
        ):
            raise ValueError("sibling_pub_hashes_hex must be exactly 16384 lowercase hex chars.")
        expected_height = self.tree_capacity.bit_length() - 1
        if not isinstance(self.merkle_auth_path, tuple) or len(self.merkle_auth_path) != expected_height:
            raise ValueError(
                f"merkle_auth_path must be a tuple of exactly {expected_height} hex digests for capacity {self.tree_capacity}."
            )
        for item in self.merkle_auth_path:
            if not _is_hex64(item):
                raise ValueError("merkle_auth_path contains non-canonical 64-char hex.")
        if not isinstance(self.sealed_hmac_envelope, str) or not self.sealed_hmac_envelope:
            raise ValueError("sealed_hmac_envelope must be a non-empty string.")


def verify_public_pqc_checkpoint(
    checkpoint: HybridPqcCheckpoint,
    *,
    expected_pqc_master_root_sha256: str,
    expected_anchor_id: str | None = None,
    expected_checkpoint_type: str | None = None,
    expected_subject_sha256: str | None = None,
) -> bool:
    """Statelessly verify the `MSS-Lamport-SHA256` signature using ONLY `expected_pqc_master_root_sha256`."""
    if not isinstance(checkpoint, HybridPqcCheckpoint):
        raise TypeError("checkpoint must be a HybridPqcCheckpoint.")
    if not _is_hex64(expected_pqc_master_root_sha256):
        raise PqcVerificationError("expected_pqc_master_root_sha256 must be canonical 64-char lowercase hex.")
    if not hmac.compare_digest(
        checkpoint.pqc_master_root_sha256.encode("ascii"),
        expected_pqc_master_root_sha256.encode("ascii"),
    ):
        raise PqcVerificationError("Checkpoint pqc_master_root_sha256 does not match pinned public root!")
    if expected_anchor_id is not None and not hmac.compare_digest(
        checkpoint.anchor_id.encode("utf-8"),
        expected_anchor_id.encode("utf-8"),
    ):
        raise PqcVerificationError("Checkpoint anchor_id mismatch.")
    if expected_checkpoint_type is not None and not hmac.compare_digest(
        checkpoint.checkpoint_type.encode("utf-8"),
        expected_checkpoint_type.encode("utf-8"),
    ):
        raise PqcVerificationError("Checkpoint checkpoint_type mismatch.")
    if expected_subject_sha256 is not None:
        if not _is_hex64(expected_subject_sha256):
            raise PqcVerificationError("expected_subject_sha256 must be 64-char lowercase hex.")
        if not hmac.compare_digest(
            checkpoint.subject_sha256.encode("ascii"),
            expected_subject_sha256.encode("ascii"),
        ):
            raise PqcVerificationError("Checkpoint subject_sha256 mismatch.")

    # Verify canonical_metadata_json is valid bounded canonical duplicate-key-free JSON
    try:
        _precheck_json_nesting_depth(checkpoint.canonical_metadata_json, 10)
        parsed_meta = json.loads(
            checkpoint.canonical_metadata_json,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
        if not isinstance(parsed_meta, dict):
            raise PqcVerificationError("canonical_metadata_json must decode to a JSON object.")
        collected_strings: list[str] = []
        _validate_metadata(parsed_meta, collected_strings=collected_strings)
        _scan_public_metadata_strings(collected_strings, registered_secrets=())
        reencoded = json.dumps(parsed_meta, separators=(",", ":"), sort_keys=True, allow_nan=False)
        if reencoded != checkpoint.canonical_metadata_json:
            raise PqcVerificationError("Non-canonical JSON formatting in canonical_metadata_json.")
    except (FirewallBlockedError, PqcAnchorError, ValueError, TypeError, json.JSONDecodeError) as exc:
        if isinstance(exc, PqcVerificationError):
            raise
        raise PqcVerificationError(f"Invalid canonical_metadata_json in PQC checkpoint: {exc}") from exc

    msg_digest = _compute_checkpoint_message_digest(
        anchor_id=checkpoint.anchor_id,
        tree_epoch=checkpoint.tree_epoch,
        tree_capacity=checkpoint.tree_capacity,
        leaf_index=checkpoint.leaf_index,
        pqc_master_root_sha256=checkpoint.pqc_master_root_sha256,
        checkpoint_type=checkpoint.checkpoint_type,
        subject_sha256=checkpoint.subject_sha256,
        timestamp_ms=checkpoint.timestamp_ms,
        canonical_metadata_json=checkpoint.canonical_metadata_json,
    )

    revealed_bytes = bytes.fromhex(checkpoint.revealed_preimages_hex)
    sibling_bytes = bytes.fromhex(checkpoint.sibling_pub_hashes_hex)
    anchor_id_bytes = checkpoint.anchor_id.encode("ascii")

    reconstructed_pks = bytearray(512 * 32)
    for bit_i in range(256):
        bit_val = (msg_digest[bit_i >> 3] >> (7 - (bit_i & 7))) & 1
        off = bit_i * 32
        rev_sk = revealed_bytes[off : off + 32]
        sib_pk = sibling_bytes[off : off + 32]
        computed_pk = _hash_lamport_preimage(
            anchor_id_bytes=anchor_id_bytes,
            tree_epoch=checkpoint.tree_epoch,
            leaf_index=checkpoint.leaf_index,
            bit_index=bit_i,
            bit_val=bit_val,
            preimage_32=rev_sk,
        )
        pair_off = bit_i * 64
        if bit_val == 0:
            reconstructed_pks[pair_off : pair_off + 32] = computed_pk
            reconstructed_pks[pair_off + 32 : pair_off + 64] = sib_pk
        else:
            reconstructed_pks[pair_off : pair_off + 32] = sib_pk
            reconstructed_pks[pair_off + 32 : pair_off + 64] = computed_pk

    leaf_commitment = _compress_lamport_public_key(
        anchor_id_bytes=anchor_id_bytes,
        tree_epoch=checkpoint.tree_epoch,
        leaf_index=checkpoint.leaf_index,
        concat_512_pk_hashes=bytes(reconstructed_pks),
    )

    inc_proof = MerkleInclusionProof(
        log_id=checkpoint.anchor_id,
        leaf_index=checkpoint.leaf_index,
        tree_size=checkpoint.tree_capacity,
        blinded_commitment_hex=leaf_commitment.hex(),
        audit_path=checkpoint.merkle_auth_path,
        root_hash=expected_pqc_master_root_sha256,
    )
    try:
        verify_inclusion_proof(
            inc_proof,
            expected_log_id=checkpoint.anchor_id,
            expected_root_hash=expected_pqc_master_root_sha256,
        )
    except MerkleProofVerificationError as exc:
        raise PqcVerificationError(f"MSS Merkle public-key inclusion failed: {exc}") from exc

    return True


class HashBasedPostQuantumAnchor:
    """Stateful one-time `MSS-Lamport-SHA256` + `CryptoAgileKeyRing` hybrid checkpoint signer."""

    MAX_RETAINED_EPOCH_ROOTS = 64
    MAX_REGISTERED_SECRETS = 512
    MAX_CONSUMED_CHECKPOINTS = 8_192

    def __init__(
        self,
        *,
        anchor_id: str,
        pqc_root_seed: bytes,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        tree_capacity: int = 16,
        witness_pool: WitnessIdentityPool | None = None,
        min_witness_quorum: int = 2,
        clock: Callable[[], float] = time.time,
    ) -> None:
        _validate_id(anchor_id, "anchor_id")
        if not isinstance(pqc_root_seed, (bytes, bytearray)) or len(pqc_root_seed) < 64:
            raise ValueError("pqc_root_seed must be at least 64 random bytes.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not _is_power_of_two_capacity(tree_capacity):
            raise ValueError("tree_capacity must be a power of two in {4, 8, 16, 32, 64}.")
        if witness_pool is not None and not isinstance(witness_pool, WitnessIdentityPool):
            raise TypeError("witness_pool must be a WitnessIdentityPool or None.")
        if not _is_strict_int(min_witness_quorum) or min_witness_quorum < 1:
            raise ValueError("min_witness_quorum must be an integer >= 1.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._anchor_id = anchor_id
        self._anchor_id_bytes = anchor_id.encode("ascii")
        self._root_seed = bytes(pqc_root_seed)
        self._keyring = keyring
        self._audit = audit_log
        self._tree_capacity = tree_capacity
        self._witness_pool = witness_pool
        self._min_witness_quorum = min_witness_quorum
        self._clock = clock

        self._lock = threading.Lock()
        self._last_ts_ms: int = 0
        self._tree_epoch: int = 0
        self._min_valid_tree_epoch: int = 1
        self._next_leaf_index: int = 0
        self._leaf_pk_hashes_by_leaf: list[bytes] = []
        self._merkle_leaf_hashes: list[bytes] = []
        self._master_root_hex: str = ""
        # epoch -> master_root_hex for verifying valid epochs (pruned on invalidate_previous_epochs)
        self._epoch_roots: dict[int, str] = {}
        self._registered_secrets: list[str] = []
        self._consumed_checkpoint_seqs: set[int] = set()
        self._evicted_checkpoint_seq_watermark: int = 0

        self._build_epoch_tree_locked(new_epoch=1)

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be anchored into public PQC checkpoint metadata."""
        if not isinstance(secret_value, str) or len(secret_value) < 8:
            raise ValueError("secret_value must be a string of at least 8 characters.")
        if "\x00" in secret_value:
            raise ValueError("secret_value cannot contain NUL bytes.")
        secret_value.encode("utf-8")
        with self._lock:
            if secret_value in self._registered_secrets:
                return
            if len(self._registered_secrets) >= self.MAX_REGISTERED_SECRETS:
                raise PqcAnchorError("Maximum registered sensitive values exceeded on PQC anchor.")
            self._registered_secrets.append(secret_value)

    def _build_epoch_tree_locked(self, *, new_epoch: int) -> str:
        pk_blobs: list[bytes] = []
        m_leaves: list[bytes] = []
        for leaf_idx in range(self._tree_capacity):
            leaf_prk = _derive_leaf_master_prk(self._root_seed, self._anchor_id, new_epoch, leaf_idx)
            buf = bytearray(512 * 32)
            for bit_i in range(256):
                sk0, sk1 = _derive_lamport_bit_pair_sk(leaf_prk, bit_i)
                pk0 = _hash_lamport_preimage(
                    anchor_id_bytes=self._anchor_id_bytes,
                    tree_epoch=new_epoch,
                    leaf_index=leaf_idx,
                    bit_index=bit_i,
                    bit_val=0,
                    preimage_32=sk0,
                )
                pk1 = _hash_lamport_preimage(
                    anchor_id_bytes=self._anchor_id_bytes,
                    tree_epoch=new_epoch,
                    leaf_index=leaf_idx,
                    bit_index=bit_i,
                    bit_val=1,
                    preimage_32=sk1,
                )
                off = bit_i * 64
                buf[off : off + 32] = pk0
                buf[off + 32 : off + 64] = pk1
            frozen_pks = bytes(buf)
            pk_blobs.append(frozen_pks)
            commitment = _compress_lamport_public_key(
                anchor_id_bytes=self._anchor_id_bytes,
                tree_epoch=new_epoch,
                leaf_index=leaf_idx,
                concat_512_pk_hashes=frozen_pks,
            )
            m_leaves.append(_merkle_leaf_hash(commitment))

        root_hex = _compute_mss_subtree(m_leaves, 0, self._tree_capacity).hex()
        self._tree_epoch = new_epoch
        self._next_leaf_index = 0
        self._leaf_pk_hashes_by_leaf = pk_blobs
        self._merkle_leaf_hashes = m_leaves
        self._master_root_hex = root_hex
        self._epoch_roots[new_epoch] = root_hex
        if len(self._epoch_roots) > self.MAX_RETAINED_EPOCH_ROOTS:
            oldest_ep = min(self._epoch_roots)
            self._epoch_roots.pop(oldest_ep, None)
            if self._min_valid_tree_epoch <= oldest_ep:
                self._min_valid_tree_epoch = oldest_ep + 1
        return root_hex

    @property
    def anchor_id(self) -> str:
        return self._anchor_id

    @property
    def tree_epoch(self) -> int:
        with self._lock:
            return self._tree_epoch

    @property
    def pqc_master_root_sha256(self) -> str:
        with self._lock:
            return self._master_root_hex

    @property
    def remaining_one_time_keys(self) -> int:
        with self._lock:
            return self._tree_capacity - self._next_leaf_index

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

    def rotate_pqc_tree_epoch(self, *, invalidate_previous_epochs: bool = False) -> str:
        """Generate a fresh `MSS-Lamport-SHA256` Merkle public-key tree for the next epoch."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            next_ep = self._tree_epoch + 1
            new_root = self._build_epoch_tree_locked(new_epoch=next_ep)
            if invalidate_previous_epochs:
                self._min_valid_tree_epoch = next_ep
                for ep in list(self._epoch_roots.keys()):
                    if ep < self._min_valid_tree_epoch:
                        self._epoch_roots.pop(ep, None)
        self._audit.append(
            tenant_id="system-pqc-anchor",
            actor=self._anchor_id,
            action="PQC_MERKLE_KEY_TREE_ROTATED",
            details={
                "invalidate_previous_epochs": invalidate_previous_epochs,
                "pqc_master_root_sha256": new_root,
                "tree_capacity": self._tree_capacity,
                "tree_epoch": next_ep,
            },
        )
        return new_root

    def sign_hybrid_checkpoint(
        self,
        *,
        checkpoint_type: str,
        subject_sha256: str,
        metadata: Mapping[str, object] | None = None,
    ) -> HybridPqcCheckpoint:
        """Atomically burn one Lamport leaf and sign a dual `HMAC-SHA512` + `MSS-Lamport-SHA256` checkpoint."""
        _validate_id(checkpoint_type, "checkpoint_type")
        if not _is_hex64(subject_sha256):
            raise ValueError("subject_sha256 must be canonical 64-char lowercase hex.")
        if metadata is not None and not isinstance(metadata, Mapping):
            raise TypeError("metadata must be a Mapping or None.")

        collected_strings: list[str] = []
        clean_meta = _validate_metadata(
            {} if metadata is None else metadata,
            collected_strings=collected_strings,
        )
        with self._lock:
            secrets_snapshot = tuple(self._registered_secrets)
        # Scan public metadata BEFORE burning a one-time Lamport leaf!
        _scan_public_metadata_strings(collected_strings, registered_secrets=secrets_snapshot)

        canonical_meta_json = json.dumps(
            _thaw_meta(clean_meta),
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        )

        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("HashBasedPostQuantumAnchor requires an ACTIVE key in CryptoAgileKeyRing.")

        # Atomically allocate & burn the one-time Lamport leaf BEFORE computing or returning any preimage!
        with self._lock:
            if self._next_leaf_index >= self._tree_capacity:
                raise PqcKeyExhaustedError(
                    f"All {self._tree_capacity} one-time Lamport keys in epoch {self._tree_epoch} are exhausted; "
                    f"call rotate_pqc_tree_epoch()."
                )
            leaf_idx = self._next_leaf_index
            self._next_leaf_index += 1
            epoch = self._tree_epoch
            master_root = self._master_root_hex
            ts_ms = self._monotonic_ts_ms_locked()
            pk_blob = self._leaf_pk_hashes_by_leaf[leaf_idx]
            auth_path = tuple(_build_mss_auth_path(self._merkle_leaf_hashes, leaf_idx, 0, self._tree_capacity))

        msg_digest = _compute_checkpoint_message_digest(
            anchor_id=self._anchor_id,
            tree_epoch=epoch,
            tree_capacity=self._tree_capacity,
            leaf_index=leaf_idx,
            pqc_master_root_sha256=master_root,
            checkpoint_type=checkpoint_type,
            subject_sha256=subject_sha256,
            timestamp_ms=ts_ms,
            canonical_metadata_json=canonical_meta_json,
        )

        leaf_prk = _derive_leaf_master_prk(self._root_seed, self._anchor_id, epoch, leaf_idx)
        revealed_buf = bytearray(256 * 32)
        sibling_buf = bytearray(256 * 32)

        for bit_i in range(256):
            bit_val = (msg_digest[bit_i >> 3] >> (7 - (bit_i & 7))) & 1
            sk0, sk1 = _derive_lamport_bit_pair_sk(leaf_prk, bit_i)
            out_off = bit_i * 32
            pk_pair_off = bit_i * 64
            if bit_val == 0:
                revealed_buf[out_off : out_off + 32] = sk0
                sibling_buf[out_off : out_off + 32] = pk_blob[pk_pair_off + 32 : pk_pair_off + 64]
            else:
                revealed_buf[out_off : out_off + 32] = sk1
                sibling_buf[out_off : out_off + 32] = pk_blob[pk_pair_off : pk_pair_off + 32]

        entry = self._audit.append(
            tenant_id="system-pqc-anchor",
            actor=self._anchor_id,
            action="PQC_HYBRID_CHECKPOINT_SIGNED",
            details={
                "checkpoint_type": checkpoint_type,
                "leaf_index": leaf_idx,
                "msg_digest_sha256": msg_digest.hex(),
                "pqc_master_root_sha256": master_root,
                "subject_sha256": subject_sha256,
                "tree_epoch": epoch,
            },
        )

        hmac_doc = {
            "anchor_id": self._anchor_id,
            "audit_entry_hash": entry.entry_hash,
            "audit_seq": entry.seq,
            "checkpoint_type": checkpoint_type,
            "leaf_index": leaf_idx,
            "msg_digest_sha256": msg_digest.hex(),
            "pqc_master_root_sha256": master_root,
            "subject_sha256": subject_sha256,
            "suite_id": PQC_SUITE_ID,
            "timestamp_ms": ts_ms,
            "tree_capacity": self._tree_capacity,
            "tree_epoch": epoch,
        }
        sealed_hmac = self._keyring.seal(
            payload=json.dumps(hmac_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            purpose=HYBRID_PQC_ENVELOPE_PURPOSE,
        )

        return HybridPqcCheckpoint(
            suite_id=PQC_SUITE_ID,
            anchor_id=self._anchor_id,
            tree_epoch=epoch,
            tree_capacity=self._tree_capacity,
            leaf_index=leaf_idx,
            pqc_master_root_sha256=master_root,
            checkpoint_type=checkpoint_type,
            subject_sha256=subject_sha256,
            timestamp_ms=ts_ms,
            canonical_metadata_json=canonical_meta_json,
            revealed_preimages_hex=bytes(revealed_buf).hex(),
            sibling_pub_hashes_hex=bytes(sibling_buf).hex(),
            merkle_auth_path=auth_path,
            audit_seq=entry.seq,
            audit_entry_hash=entry.entry_hash,
            sealed_hmac_envelope=sealed_hmac,
        )

    def anchor_signed_tree_head(self, sth: SignedTreeHead) -> HybridPqcCheckpoint:
        """Verify witness quorum on `sth` BEFORE burning a Lamport leaf, then sign a PQC hybrid checkpoint."""
        if not isinstance(sth, SignedTreeHead):
            raise TypeError("sth must be a SignedTreeHead.")
        if len(sth.witness_signatures) < self._min_witness_quorum:
            raise PqcVerificationError(
                f"SignedTreeHead carries only {len(sth.witness_signatures)} witness signature(s), "
                f"below min_witness_quorum={self._min_witness_quorum}."
            )
        if self._witness_pool is not None:
            try:
                verified_witnesses = self._witness_pool.verify_sth_quorum(
                    sth,
                    quorum_threshold=self._min_witness_quorum,
                )
            except MerkleTransparencyError as exc:
                raise PqcVerificationError(
                    f"SignedTreeHead failed witness quorum verification before PQC signing: {exc}"
                ) from exc
            witness_count = len(verified_witnesses)
        else:
            witness_count = len(sth.witness_signatures)

        sth_summary = {
            "audit_head_hash": sth.audit_head_hash,
            "log_id": sth.log_id,
            "root_hash": sth.root_hash,
            "timestamp_ms": sth.timestamp_ms,
            "tree_size": sth.tree_size,
            "witness_count": witness_count,
        }
        sth_digest = hashlib.sha256(
            json.dumps(sth_summary, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).hexdigest()
        return self.sign_hybrid_checkpoint(
            checkpoint_type="MERKLE_SIGNED_TREE_HEAD",
            subject_sha256=sth_digest,
            metadata=sth_summary,
        )

    def verify_hybrid_checkpoint(
        self,
        checkpoint: HybridPqcCheckpoint,
        *,
        expected_checkpoint_type: str | None = None,
        expected_subject_sha256: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Require BOTH the post-quantum `MSS-Lamport-SHA256` proof AND the `HMAC-SHA512` ledger seal to pass."""
        if not isinstance(checkpoint, HybridPqcCheckpoint):
            raise TypeError("checkpoint must be a HybridPqcCheckpoint.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")

        with self._lock:
            if checkpoint.tree_epoch < self._min_valid_tree_epoch or checkpoint.tree_epoch > self._tree_epoch:
                raise PqcVerificationError(
                    f"Checkpoint tree_epoch {checkpoint.tree_epoch} is outside valid epoch range "
                    f"[{self._min_valid_tree_epoch}, {self._tree_epoch}]."
                )
            pinned_root = self._epoch_roots.get(checkpoint.tree_epoch)

        if pinned_root is None:
            raise PqcVerificationError(f"Unknown or pruned PQC key-tree epoch {checkpoint.tree_epoch}.")

        # 1. Verify stateless post-quantum MSS-Lamport-SHA256 public-key signature!
        verify_public_pqc_checkpoint(
            checkpoint,
            expected_pqc_master_root_sha256=pinned_root,
            expected_anchor_id=self._anchor_id,
            expected_checkpoint_type=expected_checkpoint_type,
            expected_subject_sha256=expected_subject_sha256,
        )

        # 2. Verify CryptoAgileKeyRing HMAC-SHA512 envelope & ALL claim bindings!
        try:
            raw = self._keyring.open(
                envelope=checkpoint.sealed_hmac_envelope,
                expected_purpose=HYBRID_PQC_ENVELOPE_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            hmac_doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise PqcVerificationError(f"Hybrid HMAC-SHA512 envelope verification failed: {exc}") from exc

        if not isinstance(hmac_doc, dict):
            raise PqcVerificationError("Malformed hybrid HMAC envelope payload.")

        expected_msg_digest = _compute_checkpoint_message_digest(
            anchor_id=checkpoint.anchor_id,
            tree_epoch=checkpoint.tree_epoch,
            tree_capacity=checkpoint.tree_capacity,
            leaf_index=checkpoint.leaf_index,
            pqc_master_root_sha256=checkpoint.pqc_master_root_sha256,
            checkpoint_type=checkpoint.checkpoint_type,
            subject_sha256=checkpoint.subject_sha256,
            timestamp_ms=checkpoint.timestamp_ms,
            canonical_metadata_json=checkpoint.canonical_metadata_json,
        ).hex()

        if (
            hmac_doc.get("suite_id") != checkpoint.suite_id
            or hmac_doc.get("anchor_id") != self._anchor_id
            or hmac_doc.get("tree_epoch") != checkpoint.tree_epoch
            or hmac_doc.get("tree_capacity") != checkpoint.tree_capacity
            or hmac_doc.get("leaf_index") != checkpoint.leaf_index
            or not hmac.compare_digest(
                str(hmac_doc.get("pqc_master_root_sha256", "")).encode("ascii"),
                checkpoint.pqc_master_root_sha256.encode("ascii"),
            )
            or hmac_doc.get("checkpoint_type") != checkpoint.checkpoint_type
            or not hmac.compare_digest(
                str(hmac_doc.get("subject_sha256", "")).encode("ascii"),
                checkpoint.subject_sha256.encode("ascii"),
            )
            or hmac_doc.get("timestamp_ms") != checkpoint.timestamp_ms
            or hmac_doc.get("audit_seq") != checkpoint.audit_seq
            or not hmac.compare_digest(
                str(hmac_doc.get("msg_digest_sha256", "")).encode("ascii"),
                expected_msg_digest.encode("ascii"),
            )
            or not hmac.compare_digest(
                str(hmac_doc.get("audit_entry_hash", "")).encode("ascii"),
                checkpoint.audit_entry_hash.encode("ascii"),
            )
        ):
            raise PqcVerificationError("Hybrid HMAC-SHA512 claims diverge from PQC Lamport checkpoint fields!")

        # 3. Cross-verify against live TamperEvidentAuditLog including details_json!
        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise PqcVerificationError(f"Audit chain integrity failed during hybrid PQC check: {exc}") from exc
        if checkpoint.audit_seq > len(entries):
            raise PqcVerificationError("Checkpoint audit_seq exceeds current audit ledger length.")
        ledger_entry = entries[checkpoint.audit_seq - 1]
        if (
            ledger_entry.action != "PQC_HYBRID_CHECKPOINT_SIGNED"
            or ledger_entry.actor != self._anchor_id
            or not hmac.compare_digest(
                ledger_entry.entry_hash.encode("ascii"),
                checkpoint.audit_entry_hash.encode("ascii"),
            )
        ):
            raise PqcVerificationError("Checkpoint audit_entry_hash does not match live audit ledger.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            ledger_details = json.loads(
                ledger_entry.details_json,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise PqcVerificationError(f"Corrupted audit details_json for PQC checkpoint: {exc}") from exc

        if (
            not isinstance(ledger_details, dict)
            or ledger_details.get("tree_epoch") != checkpoint.tree_epoch
            or ledger_details.get("leaf_index") != checkpoint.leaf_index
            or ledger_details.get("checkpoint_type") != checkpoint.checkpoint_type
            or ledger_details.get("subject_sha256") != checkpoint.subject_sha256
            or ledger_details.get("pqc_master_root_sha256") != checkpoint.pqc_master_root_sha256
            or not hmac.compare_digest(
                str(ledger_details.get("msg_digest_sha256", "")).encode("ascii"),
                expected_msg_digest.encode("ascii"),
            )
        ):
            raise PqcVerificationError("Audit ledger details diverge from PQC hybrid checkpoint claims!")

        # 4. Enforce single-use replay guard when consume_once=True
        if consume_once:
            with self._lock:
                if (
                    checkpoint.audit_seq <= self._evicted_checkpoint_seq_watermark
                    or checkpoint.audit_seq in self._consumed_checkpoint_seqs
                ):
                    raise PqcVerificationError(
                        f"Hybrid PQC checkpoint (audit_seq={checkpoint.audit_seq}) was already consumed!"
                    )
                if len(self._consumed_checkpoint_seqs) >= self.MAX_CONSUMED_CHECKPOINTS:
                    oldest_seq = min(self._consumed_checkpoint_seqs)
                    self._consumed_checkpoint_seqs.discard(oldest_seq)
                    if oldest_seq > self._evicted_checkpoint_seq_watermark:
                        self._evicted_checkpoint_seq_watermark = oldest_seq
                self._consumed_checkpoint_seqs.add(checkpoint.audit_seq)

        return MappingProxyType(hmac_doc)
