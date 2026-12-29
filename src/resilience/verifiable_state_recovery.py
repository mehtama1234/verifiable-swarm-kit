"""Verifiable State Snapshot, Anti-Time-Warp Rollback & Monotonic Ratchet Recovery Engine.

Solves the distributed-systems "Rollback Security-Amnesia & Time-Warp" hazard:
1. Exact RFC 6962 Merkle-Committed Tenant State Snapshots (`create_state_snapshot`):
   - Deep-freezes tenant `(namespace, key -> value_map)` application state with
     bounded node/string/key limits and sorted/forward/reversed + hex/Base64-collapsed
     secret, worm, BiDi, and cross-tenant alias scanning.
   - Computes an RFC 6962 `0x00`/`0x01` SHA-256 Merkle root over sorted `(key, value_sha256)`
     leaves and verifies exact binary-split `(leaf_index, total_leaves)` `"L"`/`"R"`
     tree geometry inside `verify_snapshot_entry_inclusion_proof`!
   - Automatically harvests tenant-isolated revoked capability JTIs from
     `PolicyEngine.revoked_token_ids_for_tenant(tenant_id)` (zero cross-tenant JTI
     bleed AND zero default `tracked_token_ids=()` amnesia!) plus revoked agents.
2. Anti-Time-Warp Generation Floor, Cold-Start Ledger Hydration & Shamir Deep Rollback:
   - Hydrates `(latest_generation, min_allowed_generation)` from live
     `TamperEvidentAuditLog` entries on cold-start so restarting never bypasses
     `STATE_SNAPSHOT_GENERATION_FLOOR_RATCHETED` or newer sealed heads!
   - Rolling backward to any generation `< max(min_allowed_generation, latest_generation)`
     or replaying an already-restored snapshot envelope fails closed
     (`SnapshotTimeWarpError`) unless authorized by a single-use `(k, n)` Shamir
     `BreakGlassAuthorizationReceipt` pre-checked *before* state mutation!
3. Monotonic Security-Ratchet Preservation & Fencing Coordinator Ratchet:
   - Invokes `fencing_epoch_ratchet(tenant_id, min_epoch)` (`advance_fencing_epoch_floor`)
     so both same-process and cold-start restores ratchet distributed fencing leases
     forward without regressing revocations or epochs, sealing single-use
     `recovery:state-restore-v1` proofs!
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import threading
import time
from types import MappingProxyType
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.agent_identity import AgentIdentityBroker
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditEntry, AuditTamperError, TamperEvidentAuditLog


STATE_SNAPSHOT_ENVELOPE_PURPOSE = "recovery:state-snapshot-v1"
STATE_RESTORE_PROOF_PURPOSE = "recovery:state-restore-v1"
SNAPSHOT_DEEP_ROLLBACK_BREAK_GLASS_ACTION = "STATE_SNAPSHOT_DEEP_ROLLBACK_OVERRIDE"

MAX_KEYS_PER_SNAPSHOT = 256
MAX_PAYLOAD_STRING_CHARS = 8_192
MAX_MAPPING_KEYS = 256
MAX_PAYLOAD_NODES = 2_048

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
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


class StateRecoveryError(PermissionError):
    """Base fail-closed error for verifiable state snapshotting and rollback."""


class SnapshotTimeWarpError(StateRecoveryError):
    """Raised when a caller attempts an unapproved backward generation rollback or snapshot replay."""


class SecurityRatchetRegressionError(StateRecoveryError):
    """Raised if restoring a snapshot detects regression in monotonic revocations or security epochs."""


class StateRestoreProofError(StateRecoveryError):
    """Raised when a `recovery:state-restore-v1` or Merkle inclusion proof fails verification or is replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' in state snapshot JSON.")
        out[k] = v
    return out


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} cannot contain ASCII control characters.")
    value.encode("utf-8")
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


def _bucket_orderings(bucket: Sequence[str]) -> tuple[Sequence[str], ...]:
    if len(bucket) <= 1:
        return (bucket,)
    rev = tuple(reversed(bucket))
    if len(bucket) <= 64:
        srt = tuple(sorted(bucket))
        if srt != tuple(bucket) and srt != rev:
            return (bucket, rev, srt)
    return (bucket, rev)


def _decode_and_check_snapshot_b64(candidate: str, *, secret_bytes_list: Sequence[bytes]) -> None:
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
                raise StateRecoveryError("Decoded Base64 runtime secret blocked in state snapshot.")
        dec_text = dec.decode("utf-8", errors="ignore")
        if dec_text:
            if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                raise StateRecoveryError("Decoded Base64 prompt worm blocked in state snapshot.")
            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(dec_text):
                    raise StateRecoveryError("Decoded Base64 credential pattern blocked in state snapshot.")


def _scan_snapshot_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
) -> None:
    secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
    for raw_bucket in buckets:
        if not raw_bucket:
            continue
        for ordered in _bucket_orderings(raw_bucket):
            for probe in (" ".join(ordered), "".join(ordered)):
                unq = _unquote_fixed_point(probe)
                if any(unicodedata.category(ch) == "Cf" for ch in unq):
                    raise StateRecoveryError("Unicode format/BiDi character blocked in state snapshot.")
                nfkc = unicodedata.normalize("NFKC", unq)
                poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
                if poison is not None:
                    raise StateRecoveryError(f"Prompt poisoning blocked in state snapshot ({poison}).")
                no_ws = _WS_RE.sub("", nfkc)
                low_no_ws = no_ws.lower()
                hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
                b64_collapsed = _NON_B64_RE.sub("", nfkc)[:16_384]
                for spat in _HIGH_CONF_SECRET_PATTERNS:
                    if spat.search(nfkc):
                        raise StateRecoveryError("Credential pattern blocked in state snapshot.")
                for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                    if sec in unq or sec in nfkc or sec in no_ws:
                        raise StateRecoveryError("Registered runtime secret blocked in state snapshot.")
                    sec_hex = sec_b.hex()
                    if len(sec_hex) >= 10 and (
                        sec_hex in low_no_ws
                        or sec_hex[1:-1] in low_no_ws
                        or sec_hex in hex_collapsed
                        or sec_hex[1:-1] in hex_collapsed
                    ):
                        raise StateRecoveryError("Hex-encoded runtime secret blocked in state snapshot.")
                    for bm in _b64_invariants(sec_b):
                        if bm in no_ws or bm in b64_collapsed:
                            raise StateRecoveryError("Base64-encoded runtime secret blocked in state snapshot.")
                for b64_m in _B64_TOKEN_RE.finditer(no_ws):
                    _decode_and_check_snapshot_b64(b64_m.group(0), secret_bytes_list=secret_bytes_list)
                if len(b64_collapsed) >= 12:
                    _decode_and_check_snapshot_b64(b64_collapsed, secret_bytes_list=secret_bytes_list)


def _deep_freeze_snapshot_node(
    value: object,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str],
    key_strings: list[str],
    value_strings: list[str],
    depth: int = 0,
    node_budget: list[int] | None = None,
) -> object:
    budget = [0] if node_budget is None else node_budget
    budget[0] += 1
    if budget[0] > MAX_PAYLOAD_NODES:
        raise StateRecoveryError(f"Snapshot exceeds MAX_PAYLOAD_NODES={MAX_PAYLOAD_NODES}.")
    if depth > 14:
        raise StateRecoveryError("Snapshot exceeds max nesting depth 14.")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float forbidden in state snapshot.")
        return value
    if isinstance(value, str):
        if "\x00" in value:
            raise ValueError("NUL byte forbidden in state snapshot string.")
        if len(value) > MAX_PAYLOAD_STRING_CHARS:
            raise StateRecoveryError(f"Snapshot string exceeds MAX_PAYLOAD_STRING_CHARS={MAX_PAYLOAD_STRING_CHARS}.")
        value.encode("utf-8")
        if any(unicodedata.category(ch) == "Cf" for ch in value):
            raise StateRecoveryError("Unicode format/BiDi control characters forbidden in state snapshot.")
        poison = _detect_prompt_poisoning(value)
        if poison is not None:
            raise StateRecoveryError(f"Prompt poisoning blocked in state snapshot ({poison}).")
        value_strings.append(value)
        return value
    if isinstance(value, Mapping):
        if len(value) > MAX_MAPPING_KEYS:
            raise StateRecoveryError(f"Snapshot mapping exceeds MAX_MAPPING_KEYS={MAX_MAPPING_KEYS}.")
        raw_keys = list(value.keys())
        for rk in raw_keys:
            if not isinstance(rk, str) or not rk or len(rk) > 128:
                raise ValueError("Snapshot keys must be non-empty strings <= 128 chars.")
        out: dict[str, object] = {}
        for k in sorted(raw_keys):
            v = value[k]
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                raise ValueError(f"Forbidden key in state snapshot: {k!r}")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in k):
                raise StateRecoveryError("Control or BiDi characters forbidden in state snapshot keys.")
            k.encode("utf-8")
            key_strings.append(k)
            norm_k = _NON_ALNUM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES:
                if not isinstance(v, str) or not hmac.compare_digest(
                    v.encode("utf-8"),
                    expected_tenant_id.encode("utf-8"),
                ):
                    raise StateRecoveryError(f"Cross-tenant bleed detected in state snapshot field '{k}'.")
            out[k] = _deep_freeze_snapshot_node(
                v,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                node_budget=budget,
            )
        return MappingProxyType(out)
    if isinstance(value, (list, tuple)):
        if len(value) > 512:
            raise StateRecoveryError("Snapshot list exceeds 512 items.")
        return tuple(
            _deep_freeze_snapshot_node(
                it,
                expected_tenant_id=expected_tenant_id,
                registered_secrets=registered_secrets,
                key_strings=key_strings,
                value_strings=value_strings,
                depth=depth + 1,
                node_budget=budget,
            )
            for it in value
        )
    raise TypeError(f"Unsupported value type in state snapshot: {type(value).__name__}")


def _thaw_for_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_for_json(v) for v in value]
    return value


def _merkle_leaf_hash(tenant_id: str, namespace: str, entry_key: str, value_sha256: str) -> bytes:
    fields = ("vsk-snap-leaf-v1", tenant_id, namespace, entry_key, value_sha256)
    framed = "|".join(f"{len(f)}:{f}" for f in fields).encode("utf-8")
    return hashlib.sha256(b"\x00" + framed).digest()


def _compute_rfc6962_merkle_root_from_leaves(leaves: Sequence[bytes]) -> str:
    if not leaves:
        return hashlib.sha256(b"vsk-snap-empty-merkle-v1").hexdigest()

    def _sub(lo: int, hi: int) -> bytes:
        span = hi - lo
        if span == 1:
            return leaves[lo]
        k = 1 << ((span - 1).bit_length() - 1)
        return hashlib.sha256(b"\x01" + _sub(lo, lo + k) + _sub(lo + k, hi)).digest()

    return _sub(0, len(leaves)).hex()


def _expected_rfc6962_audit_sides(total_leaves: int, target_idx: int) -> tuple[str, ...]:
    """Compute the exact bottom-up `"L"`/`"R"` sibling turn sequence mandated by RFC 6962 for `(total_leaves, target_idx)`."""
    sides: list[str] = []

    def _walk(lo: int, hi: int, idx: int) -> None:
        span = hi - lo
        if span == 1:
            return
        k = 1 << ((span - 1).bit_length() - 1)
        if idx < lo + k:
            _walk(lo, lo + k, idx)
            sides.append("R")
        else:
            _walk(lo + k, hi, idx)
            sides.append("L")

    _walk(0, total_leaves, target_idx)
    return tuple(sides)


def _build_rfc6962_inclusion_path(leaves: Sequence[bytes], target_idx: int) -> tuple[tuple[str, str], ...]:
    path: list[tuple[str, str]] = []

    def _sub_hash(lo: int, hi: int) -> bytes:
        span = hi - lo
        if span == 1:
            return leaves[lo]
        k = 1 << ((span - 1).bit_length() - 1)
        return hashlib.sha256(b"\x01" + _sub_hash(lo, lo + k) + _sub_hash(lo + k, hi)).digest()

    def _walk(lo: int, hi: int, idx: int) -> None:
        span = hi - lo
        if span == 1:
            return
        k = 1 << ((span - 1).bit_length() - 1)
        if idx < lo + k:
            _walk(lo, lo + k, idx)
            sib = _sub_hash(lo + k, hi).hex()
            path.append(("R", sib))
        else:
            _walk(lo + k, hi, idx)
            sib = _sub_hash(lo, lo + k).hex()
            path.append(("L", sib))

    _walk(0, len(leaves), target_idx)
    return tuple(path)


@dataclass(frozen=True)
class SnapshotEntryInclusionProof:
    """RFC 6962 `O(log N)` Merkle inclusion proof for a single key inside a state snapshot."""

    tenant_id: str
    namespace: str
    snapshot_generation: int
    entry_key: str
    value_sha256: str
    leaf_index: int
    total_leaves: int
    audit_path: tuple[tuple[str, str], ...]
    expected_merkle_root_sha256: str


def verify_snapshot_entry_inclusion_proof(
    proof: SnapshotEntryInclusionProof,
    *,
    expected_tenant_id: str,
    expected_namespace: str,
    expected_entry_key: str,
    expected_value: Mapping[str, object],
    expected_merkle_root_sha256: str,
) -> bool:
    """Statelessly verify exact RFC 6962 tree-split geometry AND root commitment for `(expected_entry_key, expected_value)`."""
    if not isinstance(proof, SnapshotEntryInclusionProof):
        raise TypeError("proof must be a SnapshotEntryInclusionProof.")
    if not isinstance(expected_value, Mapping):
        raise TypeError("expected_value must be a Mapping.")
    if (
        proof.tenant_id != expected_tenant_id
        or proof.namespace != expected_namespace
        or proof.entry_key != expected_entry_key
        or not _is_hex64(expected_merkle_root_sha256)
        or not hmac.compare_digest(
            proof.expected_merkle_root_sha256.encode("ascii"),
            expected_merkle_root_sha256.encode("ascii"),
        )
        or not _is_strict_int(proof.total_leaves)
        or not _is_strict_int(proof.leaf_index)
        or proof.total_leaves < 1
        or proof.total_leaves > MAX_KEYS_PER_SNAPSHOT
        or proof.leaf_index < 0
        or proof.leaf_index >= proof.total_leaves
        or len(proof.audit_path) > 32
    ):
        raise StateRestoreProofError("Snapshot entry inclusion proof metadata mismatch.")

    expected_sides = _expected_rfc6962_audit_sides(proof.total_leaves, proof.leaf_index)
    if len(proof.audit_path) != len(expected_sides):
        raise StateRestoreProofError(
            f"Inclusion proof path length ({len(proof.audit_path)}) does not match RFC 6962 geometry "
            f"({len(expected_sides)}) for leaf_index={proof.leaf_index}, total_leaves={proof.total_leaves}!"
        )
    actual_sides = tuple(item[0] if isinstance(item, tuple) and len(item) == 2 else "" for item in proof.audit_path)
    if actual_sides != expected_sides:
        raise StateRestoreProofError(
            f"Inclusion proof sibling directions {actual_sides} violate RFC 6962 geometry {expected_sides} "
            f"for leaf_index={proof.leaf_index}, total_leaves={proof.total_leaves}!"
        )

    val_json = json.dumps(_thaw_for_json(expected_value), separators=(",", ":"), sort_keys=True, allow_nan=False)
    val_sha = hashlib.sha256(val_json.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(val_sha.encode("ascii"), proof.value_sha256.encode("ascii")):
        raise StateRestoreProofError("Snapshot entry value_sha256 does not match expected_value.")

    cur = _merkle_leaf_hash(expected_tenant_id, expected_namespace, expected_entry_key, val_sha)
    for side, sib_hex in proof.audit_path:
        if not _is_hex64(sib_hex):
            raise StateRestoreProofError("Malformed sibling hash in snapshot Merkle audit_path.")
        sib = bytes.fromhex(sib_hex)
        if side == "L":
            cur = hashlib.sha256(b"\x01" + sib + cur).digest()
        else:
            cur = hashlib.sha256(b"\x01" + cur + sib).digest()

    if not hmac.compare_digest(cur.hex().encode("ascii"), expected_merkle_root_sha256.encode("ascii")):
        raise StateRestoreProofError("Recomputed RFC 6962 Merkle root diverged from expected snapshot root!")
    return True


@dataclass(frozen=True)
class SecurityRatchetFloor:
    """Tenant-isolated monotonic security watermarks captured at snapshot creation that MUST NEVER regress."""

    agent_identity_epoch: int
    custody_epoch: int
    known_revoked_tokens: tuple[str, ...]
    known_revoked_agents: tuple[str, ...]
    fencing_epoch_floor: int


@dataclass(frozen=True)
class SealedStateSnapshot:
    """Immutable Merkle-committed state checkpoint sealed by `CryptoAgileKeyRing` and anchored to `TamperEvidentAuditLog`."""

    tenant_id: str
    namespace: str
    snapshot_id: str
    snapshot_generation: int
    parent_snapshot_sha256: str
    state_merkle_root_sha256: str
    snapshot_sha256: str
    entry_count: int
    ratchet_floor: SecurityRatchetFloor
    audit_seq: int
    sealed_snapshot_envelope: str


@dataclass(frozen=True)
class RestoredStateOutcome:
    """Verified rollback outcome proving data restoration WITH monotonic security-ratchet preservation."""

    tenant_id: str
    namespace: str
    restored_snapshot_id: str
    restored_generation: int
    state_merkle_root_sha256: str
    restored_state: Mapping[str, Mapping[str, object]]
    preserved_security_ratchet: SecurityRatchetFloor
    used_break_glass_override: bool
    audit_seq: int
    sealed_restore_proof: str


class VerifiableStateSnapshotEngine:
    """Crash-consistent Merkle state snapshot & anti-amnesia rollback engine."""

    MAX_TRACKED_NAMESPACES = 256
    MAX_CONSUMED_PROOFS = 4_096
    OP_COST_MICROS = 3

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        identity_broker: AgentIdentityBroker | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        fencing_epoch_provider: Callable[[str], int] | None = None,
        fencing_epoch_ratchet: Callable[[str, int], int] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator.")
        if identity_broker is not None and not isinstance(identity_broker, AgentIdentityBroker):
            raise TypeError("identity_broker must be an AgentIdentityBroker or None.")
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if fencing_epoch_provider is not None and not callable(fencing_epoch_provider):
            raise TypeError("fencing_epoch_provider must be callable or None.")
        if fencing_epoch_ratchet is not None and not callable(fencing_epoch_ratchet):
            raise TypeError("fencing_epoch_ratchet must be callable or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._identity = identity_broker
        self._threshold = threshold_custody
        self._fencing_provider = fencing_epoch_provider
        self._fencing_ratchet = fencing_epoch_ratchet
        self._clock = clock

        self._lock = threading.Lock()
        # (tenant_id, namespace) -> (latest_generation, latest_snapshot_sha256, min_allowed_generation)
        self._ns_heads: OrderedDict[tuple[str, str], tuple[int, str, int]] = OrderedDict()
        self._live_state: dict[tuple[str, str], Mapping[str, Mapping[str, object]]] = {}
        # Strictly tenant-partitioned revocation & fencing floors (ZERO cross-tenant JTI or agent bleed!)
        self._tenant_fencing_floor: dict[str, int] = {}
        self._observed_revoked_tokens_by_tenant: dict[str, set[str]] = {}
        self._observed_revoked_agents_by_tenant: dict[str, set[str]] = {}
        self._agent_owner_tenant: dict[str, str] = {}
        self._max_observed_identity_epoch: int = 1
        self._max_observed_custody_epoch: int = 1
        # Tracks non-break-glass restores of `(tenant_id, namespace, snapshot_sha256)` to block replay regression
        self._restored_snapshot_shas_once: OrderedDict[tuple[str, str, str], bool] = OrderedDict()
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be checkpointed into or restored from plaintext snapshots."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("VerifiableStateSnapshotEngine requires an ACTIVE key in CryptoAgileKeyRing.")

    def _hydrate_ledger_generations(
        self,
        entries: Sequence[AuditEntry],
        tenant_id: str,
        namespace: str,
    ) -> tuple[int, int]:
        """Scan verified `TamperEvidentAuditLog` entries for `(max_sealed_gen, max_ratcheted_min_gen)` on cold-start."""
        max_sealed = 0
        max_floor = 1
        for ent in entries:
            if ent.tenant_id != tenant_id:
                continue
            if ent.action not in (
                "STATE_SNAPSHOT_SEALED",
                "STATE_SNAPSHOT_GENERATION_FLOOR_RATCHETED",
            ):
                continue
            try:
                det = json.loads(ent.details_json)
            except Exception:
                continue
            if not isinstance(det, dict) or det.get("namespace") != namespace:
                continue
            if ent.action == "STATE_SNAPSHOT_SEALED":
                sg = det.get("snapshot_generation")
                if _is_strict_int(sg) and int(sg) > max_sealed:
                    max_sealed = int(sg)
            elif ent.action == "STATE_SNAPSHOT_GENERATION_FLOOR_RATCHETED":
                mg = det.get("min_allowed_generation")
                if _is_strict_int(mg) and int(mg) > max_floor:
                    max_floor = int(mg)
        return max_sealed, max_floor

    def _capture_ratchet_floor(
        self,
        tenant_id: str,
        *,
        tracked_token_ids: Iterable[str] = (),
        tracked_agent_ids: Iterable[str] = (),
        explicit_fencing_epoch: int = 0,
    ) -> SecurityRatchetFloor:
        if not _is_strict_int(explicit_fencing_epoch) or explicit_fencing_epoch < 0:
            raise ValueError("explicit_fencing_epoch must be a non-negative integer.")
        if explicit_fencing_epoch > 0 and self._fencing_ratchet is not None:
            self._fencing_ratchet(tenant_id, explicit_fencing_epoch)

        id_ep = 1 if self._identity is None else self._identity.current_epoch
        cust_ep = 1 if self._threshold is None else self._threshold.current_epoch
        prov_fence = 0 if self._fencing_provider is None else int(self._fencing_provider(tenant_id))

        # 1. Auto-harvest strictly tenant-owned revoked JTIs from PolicyEngine (zero cross-tenant JTI bleed!)
        rev_toks: set[str] = set(self._policy.revoked_token_ids_for_tenant(tenant_id))
        for tid_jti in tracked_token_ids:
            clean_jti = _validate_clean_str(tid_jti, "tracked_token_ids item", max_len=128)
            if self._policy.is_token_revoked_for_tenant(clean_jti, tenant_id):
                rev_toks.add(clean_jti)

        # 2. Auto-harvest revoked agent IDs while filtering out agents explicitly bound to other tenants
        explicit_agents_folded: list[str] = []
        for aid in tracked_agent_ids:
            clean_aid = _validate_id(aid, "tracked_agent_ids item").lower()
            explicit_agents_folded.append(clean_aid)

        broker_revoked: frozenset[str] = (
            frozenset() if self._identity is None else self._identity.revoked_agents_snapshot()
        )

        with self._lock:
            for ca in explicit_agents_folded:
                self._agent_owner_tenant.setdefault(ca, tenant_id)

            rev_agents: set[str] = set()
            for ra in broker_revoked:
                owner = self._agent_owner_tenant.get(ra)
                if owner is None or owner == tenant_id:
                    rev_agents.add(ra)

            self._max_observed_identity_epoch = max(self._max_observed_identity_epoch, id_ep)
            self._max_observed_custody_epoch = max(self._max_observed_custody_epoch, cust_ep)

            t_tok_set = self._observed_revoked_tokens_by_tenant.setdefault(tenant_id, set())
            t_tok_set.update(rev_toks)
            t_ag_set = self._observed_revoked_agents_by_tenant.setdefault(tenant_id, set())
            t_ag_set.update(rev_agents)

            fence_floor = max(
                self._tenant_fencing_floor.get(tenant_id, 0),
                explicit_fencing_epoch,
                prov_fence,
            )
            self._tenant_fencing_floor[tenant_id] = fence_floor
            all_rev_toks = tuple(sorted(t_tok_set))
            all_rev_agents = tuple(sorted(t_ag_set))
            cur_id_ep = self._max_observed_identity_epoch
            cur_cust_ep = self._max_observed_custody_epoch

        return SecurityRatchetFloor(
            agent_identity_epoch=cur_id_ep,
            custody_epoch=cur_cust_ep,
            known_revoked_tokens=all_rev_toks,
            known_revoked_agents=all_rev_agents,
            fencing_epoch_floor=fence_floor,
        )

    def current_live_state(self, tenant_id: str, namespace: str) -> Mapping[str, Mapping[str, object]]:
        with self._lock:
            return self._live_state.get((tenant_id, namespace), MappingProxyType({}))

    def min_allowed_generation(self, tenant_id: str, namespace: str) -> int:
        with self._lock:
            head = self._ns_heads.get((tenant_id, namespace))
            return 1 if head is None else head[2]

    def create_state_snapshot(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        namespace: str,
        snapshot_id: str,
        state_entries: Mapping[str, Mapping[str, object]],
        tracked_token_ids: Sequence[str] = (),
        tracked_agent_ids: Sequence[str] = (),
        fencing_epoch_floor: int = 0,
        required_scope: str = "recovery:snapshot",
    ) -> tuple[SealedStateSnapshot, Mapping[str, SnapshotEntryInclusionProof]]:
        """Freeze & scan `state_entries`, compute RFC 6962 Merkle proofs, ratchet generation, and seal checkpoint."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(namespace, "namespace")
        _validate_id(snapshot_id, "snapshot_id")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(state_entries, Mapping):
            raise TypeError("state_entries must be a Mapping of entry_key -> Mapping[str, object].")
        if len(state_entries) > MAX_KEYS_PER_SNAPSHOT:
            raise StateRecoveryError(f"state_entries exceeds MAX_KEYS_PER_SNAPSHOT={MAX_KEYS_PER_SNAPSHOT}.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)

            sorted_keys: list[str] = []
            for ek in state_entries.keys():
                _validate_id(ek, "state_entries key")
                sorted_keys.append(ek)
            sorted_keys.sort()

            key_strings: list[str] = list(sorted_keys)
            val_strings: list[str] = []
            node_budget = [0]
            frozen_entries: dict[str, Mapping[str, object]] = {}
            value_shas: dict[str, str] = {}
            serialized_entries: dict[str, object] = {}

            for ek in sorted_keys:
                raw_entry = state_entries[ek]
                if not isinstance(raw_entry, Mapping):
                    raise TypeError(f"Snapshot entry '{ek}' must be a Mapping.")
                frozen_v = _deep_freeze_snapshot_node(
                    raw_entry,
                    expected_tenant_id=claims.tenant_id,
                    registered_secrets=secrets_snap,
                    key_strings=key_strings,
                    value_strings=val_strings,
                    depth=1,
                    node_budget=node_budget,
                )
                assert isinstance(frozen_v, Mapping)
                frozen_entries[ek] = frozen_v
                thawed = _thaw_for_json(frozen_v)
                serialized_entries[ek] = thawed
                v_json = json.dumps(thawed, separators=(",", ":"), sort_keys=True, allow_nan=False)
                value_shas[ek] = hashlib.sha256(v_json.encode("utf-8")).hexdigest()

            _scan_snapshot_buckets(
                (val_strings, key_strings, key_strings + val_strings),
                registered_secrets=secrets_snap,
            )

            leaves = [
                _merkle_leaf_hash(claims.tenant_id, namespace, ek, value_shas[ek])
                for ek in sorted_keys
            ]
            merkle_root = _compute_rfc6962_merkle_root_from_leaves(leaves)
            ratchet = self._capture_ratchet_floor(
                claims.tenant_id,
                tracked_token_ids=tracked_token_ids,
                tracked_agent_ids=tracked_agent_ids,
                explicit_fencing_epoch=fencing_epoch_floor,
            )

            ns_key = (claims.tenant_id, namespace)
            with self._lock:
                if ns_key not in self._ns_heads and len(self._ns_heads) >= self.MAX_TRACKED_NAMESPACES:
                    raise StateRecoveryError(
                        f"Maximum tracked snapshot namespaces ({self.MAX_TRACKED_NAMESPACES}) reached."
                    )
                prev_gen, prev_sha, min_gen = self._ns_heads.get(ns_key, (0, "0" * 64, 1))
                next_gen = prev_gen + 1

                snap_core = {
                    "entry_count": len(sorted_keys),
                    "namespace": namespace,
                    "parent_snapshot_sha256": prev_sha,
                    "ratchet_floor": {
                        "agent_identity_epoch": ratchet.agent_identity_epoch,
                        "custody_epoch": ratchet.custody_epoch,
                        "fencing_epoch_floor": ratchet.fencing_epoch_floor,
                        "known_revoked_agents": list(ratchet.known_revoked_agents),
                        "known_revoked_tokens": list(ratchet.known_revoked_tokens),
                    },
                    "snapshot_generation": next_gen,
                    "snapshot_id": snapshot_id,
                    "state_merkle_root_sha256": merkle_root,
                    "tenant_id": claims.tenant_id,
                }
                snap_sha = hashlib.sha256(
                    json.dumps(snap_core, separators=(",", ":"), sort_keys=True).encode("utf-8")
                ).hexdigest()

                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="STATE_SNAPSHOT_SEALED",
                    details={
                        "entry_count": len(sorted_keys),
                        "fencing_epoch_floor": ratchet.fencing_epoch_floor,
                        "namespace": namespace,
                        "parent_snapshot_sha256": prev_sha,
                        "snapshot_generation": next_gen,
                        "snapshot_id": snapshot_id,
                        "snapshot_sha256": snap_sha,
                        "state_merkle_root_sha256": merkle_root,
                    },
                )
                envelope_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "entries": serialized_entries,
                    "snapshot": snap_core,
                    "snapshot_sha256": snap_sha,
                }
                sealed_env = self._keyring.seal(
                    payload=json.dumps(envelope_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8"),
                    purpose=STATE_SNAPSHOT_ENVELOPE_PURPOSE,
                )
                self._ns_heads[ns_key] = (next_gen, snap_sha, min_gen)
                self._live_state[ns_key] = MappingProxyType(frozen_entries)

            inclusion_proofs: dict[str, SnapshotEntryInclusionProof] = {}
            for idx, ek in enumerate(sorted_keys):
                inclusion_proofs[ek] = SnapshotEntryInclusionProof(
                    tenant_id=claims.tenant_id,
                    namespace=namespace,
                    snapshot_generation=next_gen,
                    entry_key=ek,
                    value_sha256=value_shas[ek],
                    leaf_index=idx,
                    total_leaves=len(sorted_keys),
                    audit_path=_build_rfc6962_inclusion_path(leaves, idx),
                    expected_merkle_root_sha256=merkle_root,
                )

            settle(self.OP_COST_MICROS)
            return (
                SealedStateSnapshot(
                    tenant_id=claims.tenant_id,
                    namespace=namespace,
                    snapshot_id=snapshot_id,
                    snapshot_generation=next_gen,
                    parent_snapshot_sha256=prev_sha,
                    state_merkle_root_sha256=merkle_root,
                    snapshot_sha256=snap_sha,
                    entry_count=len(sorted_keys),
                    ratchet_floor=ratchet,
                    audit_seq=entry.seq,
                    sealed_snapshot_envelope=sealed_env,
                ),
                MappingProxyType(inclusion_proofs),
            )

    def advance_generation_floor(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        namespace: str,
        min_allowed_generation: int,
        required_scope: str = "recovery:ratchet",
    ) -> int:
        """Monotonically advance `min_allowed_generation` so older pre-patch snapshots cannot be replayed."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(namespace, "namespace")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not _is_strict_int(min_allowed_generation) or min_allowed_generation < 1:
            raise ValueError("min_allowed_generation must be a positive integer.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            ns_key = (claims.tenant_id, namespace)
            with self._lock:
                head = self._ns_heads.get(ns_key)
                if head is None:
                    raise StateRecoveryError(f"Unknown snapshot namespace '{namespace}' for tenant.")
                latest_gen, latest_sha, cur_min = head
                if min_allowed_generation < cur_min:
                    raise SecurityRatchetRegressionError(
                        f"Cannot lower min_allowed_generation from {cur_min} to {min_allowed_generation}."
                    )
                if min_allowed_generation > latest_gen:
                    raise ValueError(
                        f"min_allowed_generation ({min_allowed_generation}) cannot exceed latest generation ({latest_gen})."
                    )
                self._ns_heads[ns_key] = (latest_gen, latest_sha, min_allowed_generation)

            self._audit.append(
                tenant_id=claims.tenant_id,
                actor=claims.subject,
                action="STATE_SNAPSHOT_GENERATION_FLOOR_RATCHETED",
                details={
                    "min_allowed_generation": min_allowed_generation,
                    "namespace": namespace,
                },
            )
            settle(1)
            return min_allowed_generation

    def restore_verified_snapshot(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        expected_namespace: str,
        sealed_snapshot_envelope: str,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
        required_scope: str = "recovery:restore",
    ) -> RestoredStateOutcome:
        """Verify ledger-anchored snapshot & Merkle root, enforce anti-time-warp & monotonic ratchets, and restore."""
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(expected_namespace, "expected_namespace")
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(sealed_snapshot_envelope, str) or not sealed_snapshot_envelope:
            raise StateRestoreProofError("sealed_snapshot_envelope must be a non-empty string.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            try:
                raw = self._keyring.open(
                    envelope=sealed_snapshot_envelope,
                    expected_purpose=STATE_SNAPSHOT_ENVELOPE_PURPOSE,
                )
                text = raw.decode("utf-8")
                _precheck_json_nesting_depth(text, 20)
                doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
            except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
                raise StateRestoreProofError(f"Snapshot envelope verification failed: {exc}") from exc

            if not isinstance(doc, dict):
                raise StateRestoreProofError("Malformed state snapshot JSON.")
            snap_core = doc.get("snapshot")
            raw_entries = doc.get("entries")
            snap_sha = doc.get("snapshot_sha256")
            seq = doc.get("audit_seq")
            entry_hash = doc.get("audit_entry_hash")
            if (
                not isinstance(snap_core, dict)
                or not isinstance(raw_entries, dict)
                or not _is_hex64(snap_sha)
                or not _is_strict_int(seq)
                or int(seq) <= 0
                or not _is_hex64(entry_hash)
            ):
                raise StateRestoreProofError("Snapshot envelope missing mandatory header fields.")
            assert isinstance(snap_sha, str) and isinstance(entry_hash, str)

            recomputed_snap_sha = hashlib.sha256(
                json.dumps(snap_core, separators=(",", ":"), sort_keys=True).encode("utf-8")
            ).hexdigest()
            if not hmac.compare_digest(recomputed_snap_sha.encode("ascii"), snap_sha.encode("ascii")):
                raise StateRestoreProofError("Snapshot core digest mismatch.")

            if not hmac.compare_digest(
                str(snap_core.get("tenant_id", "")).encode("utf-8"),
                claims.tenant_id.encode("utf-8"),
            ):
                raise StateRestoreProofError("Cross-tenant snapshot restore blocked!")
            if not hmac.compare_digest(
                str(snap_core.get("namespace", "")).encode("utf-8"),
                expected_namespace.encode("utf-8"),
            ):
                raise StateRestoreProofError("Snapshot namespace mismatch!")

            snap_id = _validate_id(snap_core.get("snapshot_id"), "snapshot_id")
            snap_gen = snap_core.get("snapshot_generation")
            merkle_root = snap_core.get("state_merkle_root_sha256")
            ratchet_doc = snap_core.get("ratchet_floor")
            if (
                not _is_strict_int(snap_gen)
                or int(snap_gen) <= 0
                or not _is_hex64(merkle_root)
                or not isinstance(ratchet_doc, dict)
            ):
                raise StateRestoreProofError("Invalid generation, Merkle root, or ratchet floor in snapshot.")
            assert isinstance(merkle_root, str)

            # Strict schema & type validation on ratchet_doc (reject bools and non-lists!)
            raw_id_ep = ratchet_doc.get("agent_identity_epoch")
            raw_cust_ep = ratchet_doc.get("custody_epoch")
            raw_fence_ep = ratchet_doc.get("fencing_epoch_floor")
            raw_rev_toks = ratchet_doc.get("known_revoked_tokens")
            raw_rev_agents = ratchet_doc.get("known_revoked_agents")
            if (
                not _is_strict_int(raw_id_ep)
                or int(raw_id_ep) < 1
                or not _is_strict_int(raw_cust_ep)
                or int(raw_cust_ep) < 1
                or not _is_strict_int(raw_fence_ep)
                or int(raw_fence_ep) < 0
                or not isinstance(raw_rev_toks, list)
                or not isinstance(raw_rev_agents, list)
            ):
                raise StateRestoreProofError("Malformed or non-strict types inside snapshot ratchet_floor.")
            snap_id_ep = int(raw_id_ep)
            snap_cust_ep = int(raw_cust_ep)
            snap_fence_ep = int(raw_fence_ep)
            snap_rev_toks = [_validate_clean_str(x, "known_revoked_tokens item", max_len=128) for x in raw_rev_toks]
            snap_rev_agents = [_validate_id(x, "known_revoked_agents item") for x in raw_rev_agents]

            # Verify live audit ledger anchoring of STATE_SNAPSHOT_SEALED AND hydrate cold-start generation floors!
            entries = self._audit.snapshot()
            try:
                self._audit.verify_integrity(entries, expected_count=len(entries))
            except AuditTamperError as exc:
                raise StateRestoreProofError(f"Audit chain integrity failed prior to restore: {exc}") from exc
            if int(seq) > len(entries):
                raise StateRestoreProofError("Snapshot audit_seq exceeds live audit ledger length.")
            seal_entry = entries[int(seq) - 1]
            if (
                seal_entry.action != "STATE_SNAPSHOT_SEALED"
                or not hmac.compare_digest(seal_entry.tenant_id.encode("utf-8"), claims.tenant_id.encode("utf-8"))
                or not hmac.compare_digest(seal_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
            ):
                raise StateRestoreProofError("Snapshot failed STATE_SNAPSHOT_SEALED ledger hash/tenant anchoring!")
            try:
                _precheck_json_nesting_depth(seal_entry.details_json, 10)
                seal_details = json.loads(seal_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
                raise StateRestoreProofError(f"Corrupted snapshot audit details_json: {exc}") from exc
            if (
                not isinstance(seal_details, dict)
                or seal_details.get("snapshot_id") != snap_id
                or seal_details.get("snapshot_generation") != int(snap_gen)
                or seal_details.get("snapshot_sha256") != snap_sha
                or seal_details.get("state_merkle_root_sha256") != merkle_root
            ):
                raise StateRestoreProofError("Snapshot claims diverge from live STATE_SNAPSHOT_SEALED details_json!")

            ledger_latest_gen, ledger_min_gen = self._hydrate_ledger_generations(
                entries,
                claims.tenant_id,
                expected_namespace,
            )

            ns_key = (claims.tenant_id, expected_namespace)
            replay_key = (claims.tenant_id, expected_namespace, snap_sha)
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                ns_head = self._ns_heads.get(ns_key)
                in_mem_latest = 0 if ns_head is None else ns_head[0]
                in_mem_min = 1 if ns_head is None else ns_head[2]
                already_restored_once = replay_key in self._restored_snapshot_shas_once

            effective_latest_gen = max(in_mem_latest, ledger_latest_gen)
            # Rolling back below ANY newer sealed generation OR below min_allowed_generation OR replaying an
            # already-restored snapshot envelope requires Shamir break-glass authorization!
            effective_min_gen = max(in_mem_min, ledger_min_gen, effective_latest_gen)
            requires_break_glass = (int(snap_gen) < effective_min_gen) or already_restored_once

            sorted_keys = sorted(_validate_id(k, "entry_key") for k in raw_entries.keys())
            if len(sorted_keys) != snap_core.get("entry_count"):
                raise StateRestoreProofError("Snapshot entry_count mismatch.")
            key_strings: list[str] = list(sorted_keys)
            val_strings: list[str] = []
            node_budget = [0]
            restored_frozen: dict[str, Mapping[str, object]] = {}
            leaves: list[bytes] = []

            for ek in sorted_keys:
                rv = raw_entries[ek]
                if not isinstance(rv, Mapping):
                    raise StateRestoreProofError(f"Snapshot entry '{ek}' is not an object.")
                fv = _deep_freeze_snapshot_node(
                    rv,
                    expected_tenant_id=claims.tenant_id,
                    registered_secrets=secrets_snap,
                    key_strings=key_strings,
                    value_strings=val_strings,
                    depth=1,
                    node_budget=node_budget,
                )
                assert isinstance(fv, Mapping)
                restored_frozen[ek] = fv
                v_json = json.dumps(_thaw_for_json(fv), separators=(",", ":"), sort_keys=True, allow_nan=False)
                v_sha = hashlib.sha256(v_json.encode("utf-8")).hexdigest()
                leaves.append(_merkle_leaf_hash(claims.tenant_id, expected_namespace, ek, v_sha))

            _scan_snapshot_buckets(
                (val_strings, key_strings, key_strings + val_strings),
                registered_secrets=secrets_snap,
            )
            recomputed_merkle = _compute_rfc6962_merkle_root_from_leaves(leaves)
            if not hmac.compare_digest(recomputed_merkle.encode("ascii"), merkle_root.encode("ascii")):
                raise StateRestoreProofError("Snapshot entries failed RFC 6962 Merkle root verification!")

            # Ratchet distributed fencing coordinator forward BEFORE verifying live_fence_ep >= snap_fence_ep!
            if snap_fence_ep > 0 and self._fencing_ratchet is not None:
                self._fencing_ratchet(claims.tenant_id, snap_fence_ep)

            live_id_ep = 1 if self._identity is None else self._identity.current_epoch
            live_cust_ep = 1 if self._threshold is None else self._threshold.current_epoch
            live_fence_ep = 0 if self._fencing_provider is None else int(self._fencing_provider(claims.tenant_id))

            if live_id_ep < snap_id_ep or live_cust_ep < snap_cust_ep:
                raise SecurityRatchetRegressionError(
                    "Live identity/custody epoch is lower than snapshot's recorded epoch floor!"
                )
            if self._fencing_provider is not None and live_fence_ep < snap_fence_ep:
                raise SecurityRatchetRegressionError(
                    f"Live fencing epoch ({live_fence_ep}) regressed below snapshot floor ({snap_fence_ep})!"
                )

            expected_bg_payload = {
                "min_allowed_generation": effective_min_gen,
                "namespace": expected_namespace,
                "snapshot_generation": int(snap_gen),
                "snapshot_id": snap_id,
                "snapshot_sha256": snap_sha,
                "tenant_id": claims.tenant_id,
            }
            if requires_break_glass:
                if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise SnapshotTimeWarpError(
                        f"Time-warp or duplicate rollback blocked: snapshot generation {snap_gen} "
                        f"(effective_min_generation={effective_min_gen}, already_restored={already_restored_once})."
                    )
                if self._threshold is None:
                    raise SnapshotTimeWarpError(
                        "Deep rollback or replay override requires ThresholdCustodyCeremonyBroker."
                    )
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=SNAPSHOT_DEEP_ROLLBACK_BREAK_GLASS_ACTION,
                        expected_action_payload=expected_bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise SnapshotTimeWarpError(f"Break-glass deep rollback override rejected: {exc}") from exc

            # Re-apply union of all tenant-revoked tokens and agents so rollback NEVER un-revokes anything!
            for jti in snap_rev_toks:
                self._policy.revoke_token(jti, tenant_id=claims.tenant_id)
            if self._identity is not None:
                for aid in snap_rev_agents:
                    self._identity.revoke_agent(aid)

            preserved_ratchet = self._capture_ratchet_floor(
                claims.tenant_id,
                tracked_token_ids=snap_rev_toks,
                tracked_agent_ids=snap_rev_agents,
                explicit_fencing_epoch=max(snap_fence_ep, live_fence_ep),
            )

            used_bg = False
            with self._lock:
                cur_head = self._ns_heads.get(ns_key)
                if cur_head is None and len(self._ns_heads) >= self.MAX_TRACKED_NAMESPACES:
                    raise StateRecoveryError(
                        f"Maximum tracked snapshot namespaces ({self.MAX_TRACKED_NAMESPACES}) reached."
                    )
                cur_latest = max(0 if cur_head is None else cur_head[0], ledger_latest_gen)
                cur_min = max(1 if cur_head is None else cur_head[2], ledger_min_gen, cur_latest)
                cur_replayed = replay_key in self._restored_snapshot_shas_once
                cur_needs_bg = (int(snap_gen) < cur_min) or cur_replayed

                if cur_needs_bg:
                    if cur_min != effective_min_gen:
                        raise SnapshotTimeWarpError("Generation floor ratcheted concurrently during restore.")
                    if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                        raise SnapshotTimeWarpError("Concurrent duplicate snapshot restore blocked without break-glass.")
                    assert self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=SNAPSHOT_DEEP_ROLLBACK_BREAK_GLASS_ACTION,
                            expected_action_payload=expected_bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise SnapshotTimeWarpError(f"Break-glass deep rollback override rejected: {exc}") from exc
                    used_bg = True
                else:
                    self._restored_snapshot_shas_once[replay_key] = True
                    if len(self._restored_snapshot_shas_once) > self.MAX_CONSUMED_PROOFS:
                        self._restored_snapshot_shas_once.popitem(last=False)

                frozen_map = MappingProxyType(restored_frozen)
                self._live_state[ns_key] = frozen_map
                new_head_gen = max(cur_latest, int(snap_gen))
                new_min_floor = max(1 if cur_head is None else cur_head[2], ledger_min_gen)
                head_sha = snap_sha if cur_head is None else cur_head[1]
                self._ns_heads[ns_key] = (new_head_gen, head_sha, new_min_floor)

                restore_entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="STATE_SNAPSHOT_RESTORED",
                    details={
                        "fencing_epoch_floor": preserved_ratchet.fencing_epoch_floor,
                        "namespace": expected_namespace,
                        "preserved_identity_epoch": preserved_ratchet.agent_identity_epoch,
                        "preserved_revoked_tokens_count": len(preserved_ratchet.known_revoked_tokens),
                        "restored_generation": int(snap_gen),
                        "restored_snapshot_id": snap_id,
                        "snapshot_sha256": snap_sha,
                        "state_merkle_root_sha256": merkle_root,
                        "used_break_glass_override": used_bg,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": restore_entry.entry_hash,
                    "audit_seq": restore_entry.seq,
                    "fencing_epoch_floor": preserved_ratchet.fencing_epoch_floor,
                    "namespace": expected_namespace,
                    "restored_generation": int(snap_gen),
                    "restored_snapshot_id": snap_id,
                    "snapshot_sha256": snap_sha,
                    "state_merkle_root_sha256": merkle_root,
                    "tenant_id": claims.tenant_id,
                    "used_break_glass_override": used_bg,
                }
                sealed_proof = self._keyring.seal(
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                    purpose=STATE_RESTORE_PROOF_PURPOSE,
                )

            settle(self.OP_COST_MICROS)
            return RestoredStateOutcome(
                tenant_id=claims.tenant_id,
                namespace=expected_namespace,
                restored_snapshot_id=snap_id,
                restored_generation=int(snap_gen),
                state_merkle_root_sha256=merkle_root,
                restored_state=frozen_map,
                preserved_security_ratchet=preserved_ratchet,
                used_break_glass_override=used_bg,
                audit_seq=restore_entry.seq,
                sealed_restore_proof=sealed_proof,
            )

    def verify_restore_proof(
        self,
        *,
        sealed_restore_proof: str,
        expected_tenant_id: str,
        expected_namespace: str,
        expected_snapshot_id: str,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify ledger anchoring, details_json claims, and single-use consumption of a state-restore proof."""
        if not isinstance(sealed_restore_proof, str) or not sealed_restore_proof:
            raise StateRestoreProofError("sealed_restore_proof must be a non-empty string.")
        _validate_clean_str(expected_tenant_id, "expected_tenant_id", max_len=128)
        _validate_id(expected_namespace, "expected_namespace")
        _validate_id(expected_snapshot_id, "expected_snapshot_id")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise StateRestoreProofError(f"Kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw = self._keyring.open(
                envelope=sealed_restore_proof,
                expected_purpose=STATE_RESTORE_PROOF_PURPOSE,
            )
            text = raw.decode("utf-8")
            _precheck_json_nesting_depth(text, 10)
            doc = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
            raise StateRestoreProofError(f"State restore proof envelope check failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise StateRestoreProofError("Malformed state restore proof JSON.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise StateRestoreProofError("State restore proof tenant_id mismatch.")
        if not hmac.compare_digest(str(doc.get("namespace", "")).encode("utf-8"), expected_namespace.encode("utf-8")):
            raise StateRestoreProofError("State restore proof namespace mismatch.")
        if not hmac.compare_digest(
            str(doc.get("restored_snapshot_id", "")).encode("utf-8"),
            expected_snapshot_id.encode("utf-8"),
        ):
            raise StateRestoreProofError("State restore proof snapshot_id mismatch.")

        seq = doc.get("audit_seq")
        entry_hash = doc.get("audit_entry_hash")
        if not _is_strict_int(seq) or int(seq) <= 0 or not _is_hex64(entry_hash):
            raise StateRestoreProofError("State restore proof missing valid audit_seq or audit_entry_hash.")
        assert isinstance(entry_hash, str)

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise StateRestoreProofError(f"Audit chain integrity failed: {exc}") from exc
        if int(seq) > len(entries):
            raise StateRestoreProofError("State restore proof audit_seq exceeds ledger length.")
        ledger_entry = entries[int(seq) - 1]
        if (
            ledger_entry.action != "STATE_SNAPSHOT_RESTORED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(
                ledger_entry.actor.encode("utf-8"),
                str(doc.get("actor_subject", "")).encode("utf-8"),
            )
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), entry_hash.encode("ascii"))
        ):
            raise StateRestoreProofError("State restore proof failed ledger hash/tenant/actor check.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 10)
            details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ValueError, json.JSONDecodeError) as exc:
            raise StateRestoreProofError(f"Corrupted state restore audit details_json: {exc}") from exc

        if (
            not isinstance(details, dict)
            or details.get("namespace") != expected_namespace
            or details.get("restored_snapshot_id") != expected_snapshot_id
            or details.get("restored_generation") != doc.get("restored_generation")
            or details.get("snapshot_sha256") != doc.get("snapshot_sha256")
            or details.get("state_merkle_root_sha256") != doc.get("state_merkle_root_sha256")
            or details.get("used_break_glass_override") != doc.get("used_break_glass_override")
        ):
            raise StateRestoreProofError("State restore proof claims diverge from live audit details_json!")

        with self._lock:
            if int(seq) <= self._evicted_proof_seq_watermark or int(seq) in self._consumed_proof_seqs:
                raise StateRestoreProofError(f"Replay detected for state restore proof at seq={seq}.")
            if consume_once:
                self._consumed_proof_seqs.add(int(seq))
                if len(self._consumed_proof_seqs) > self.MAX_CONSUMED_PROOFS:
                    lowest = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(lowest)
                    self._evicted_proof_seq_watermark = max(self._evicted_proof_seq_watermark, lowest)

        return MappingProxyType(doc)
