"""Phase 20 (North Star 11.0): Cryptographic Cross-Region Disaster-Recovery & Quorum Failover Guard.

Defeats regional outage split-brain primaries, asynchronous lagging-standby data loss (`RPO > 0`),
split-horizon replication history forks, and forged single-region failover claims:
1. Isolated Region Witness Subkeys (`provision_region_witness` -> `RegionWitnessHandle`):
   - Derives isolated 64-byte per-`(tenant_id, canonical_region_id, witness_epoch)` subkeys via
     RFC 5869 `HKDF-SHA512` without ever exposing the root DR secret to region handles.
   - Enforces domain-separated HMAC-SHA512 signing across replication ACKs (`rack1`,
     `b"vsk-dr-rack-v1|"`) and quorum failover votes (`rfv1`, `b"vsk-dr-rfv-v1|"`).
2. Synchronous Quorum Replication (`commit_replicated_checkpoint`):
   - Requires `>= 3` distinct regions (`majority_quorum = (N // 2) + 1`), primary + majority
     standby ACKs (`>= majority_quorum - 1` distinct non-primary standbys), strict sequential
     `(batch_seq == last_seq + 1, prev_batch_hash == last_batch_hash)` hash-chain continuity,
     and immediate fencing of demoted/stale primaries (`StalePrimaryFencedError`).
3. Zero-Data-Loss Quorum Failover & Distributed Fencing Ratchet (`execute_quorum_region_failover`):
   - Requires `majority_quorum` distinct live witness votes including `target_new_primary_region`.
   - Rejects lagging standbys (`LaggingStandbyPromotionError`) whenever `target_new_primary_region`
     is behind the highest `(epoch, seq)` observed across votes or the local ledger.
   - Detects conflicting `batch_hash` digests at the same `(epoch, seq)` (`SplitHorizonDivergenceError`),
     allowing recovery ONLY via a two-phase `(k, n)` Shamir break-glass receipt
     (`dr_split_horizon_recovery`), ratchets distributed `FencingTokenLeaseCoordinator` floors,
     and seals single-use `resilience:dr-failover-v1` failover proofs.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from types import MappingProxyType
from typing import Callable
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


DR_FAILOVER_PROOF_PURPOSE = "resilience:dr-failover-v1"
DR_SPLIT_HORIZON_RECOVERY_ACTION = "dr_split_horizon_recovery"
GENESIS_BATCH_HASH = "0" * 64

MIN_DR_REGIONS = 3
MAX_DR_REGIONS = 15
MAX_TRACKED_TENANTS = 256
MAX_TOPOLOGIES_PER_TENANT = 64
MAX_WITNESSES_PER_TENANT = 64
MAX_BATCH_HISTORY_PER_TOPOLOGY = 512
MIN_WITNESS_TTL_MS = 1_000
MAX_WITNESS_TTL_MS = 86_400_000
DEFAULT_MAX_SIGNATURE_SKEW_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_REGION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,47}$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_HEX_CHARS = frozenset("0123456789abcdef")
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


class DisasterRecoveryError(PermissionError):
    """Base fail-closed exception for cross-region replication and quorum disaster recovery."""


class StalePrimaryFencedError(DisasterRecoveryError):
    """Raised when a demoted, non-primary, or stale-epoch region attempts to replicate or commit."""


class SplitHorizonDivergenceError(DisasterRecoveryError):
    """Raised when region witnesses present conflicting batch hashes at the same `(epoch, seq)`."""


class LaggingStandbyPromotionError(DisasterRecoveryError):
    """Raised when a failover candidate lags behind the highest `(epoch, seq)` committed state (`RPO > 0`)."""


class DrFailoverProofError(DisasterRecoveryError):
    """Raised when a `resilience:dr-failover-v1` failover proof is forged, stale, mismatched, or replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a 64-character lowercase SHA-256 hex string.")
    low = value.lower()
    if not _is_hex64(low):
        raise ValueError(f"{label} must be a 64-character SHA-256 hex string.")
    return low


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _canonicalize_region_id(value: object, label: str = "region_id") -> str:
    if not isinstance(value, str) or not _REGION_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._-]{{1,47}}$.")
    return value.lower()


def _validate_clean_str(value: object, label: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"{label} contains forbidden control characters.")
        if unicodedata.category(ch) == "Cf":
            raise DisasterRecoveryError(f"{label} contains forbidden Unicode format/BiDi character.")
    value.encode("utf-8")
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    clean = _validate_clean_str(value, label, max_len=128)
    if "|" in clean:
        raise ValueError(f"{label} cannot contain '|'.")
    return clean


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise DisasterRecoveryError(f"Duplicate JSON key '{k}' rejected in DR envelope.")
        out[k] = v
    return out


def _hkdf_sha512(*, ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    """RFC 5869 HKDF-SHA512 using standard-library `hmac` + `hashlib.sha512`."""
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha512).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(token: str) -> bytes:
    if not token or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in token):
        raise DisasterRecoveryError("Malformed base64url token segment.")
    rem = len(token) % 4
    if rem == 1:
        raise DisasterRecoveryError("Invalid base64url segment length.")
    padded = token + ("=" * ((4 - rem) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise DisasterRecoveryError(f"Base64url decode failed: {exc}") from exc
    if not hmac.compare_digest(_b64url_encode(raw), token):
        raise DisasterRecoveryError("Non-canonical base64url trailing bits rejected.")
    return raw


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


def _scan_dr_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
    context_label: str,
) -> None:
    secret_bytes_list = tuple(s.encode("utf-8") for s in registered_secrets)
    secret_hex_list = tuple(sb.hex() for sb in secret_bytes_list)
    secret_b64_list = tuple(_b64_invariants(sb) for sb in secret_bytes_list)

    for raw_bucket in buckets:
        if not raw_bucket:
            continue
        bucket_variants: tuple[Sequence[str], ...] = (
            raw_bucket,
            tuple(reversed(raw_bucket)),
            tuple(sorted(raw_bucket)),
        )
        seen_probes: set[str] = set()
        for variant in bucket_variants:
            for joiner in (" ", ""):
                probe = joiner.join(variant)
                if not probe or probe in seen_probes:
                    continue
                seen_probes.add(probe)

                if any(unicodedata.category(ch) == "Cf" for ch in probe):
                    raise DisasterRecoveryError(f"Unicode format/BiDi character blocked in {context_label}.")
                unq = _unquote_fixed_point(probe)
                if any(unicodedata.category(ch) == "Cf" for ch in unq):
                    raise DisasterRecoveryError(f"Encoded Unicode format/BiDi character blocked in {context_label}.")
                nfkc = unicodedata.normalize("NFKC", unq)
                if any(unicodedata.category(ch) == "Cf" for ch in nfkc):
                    raise DisasterRecoveryError(f"Normalized Unicode format/BiDi character blocked in {context_label}.")

                poison = _detect_prompt_poisoning(unq) or _detect_prompt_poisoning(nfkc)
                if poison is not None:
                    raise DisasterRecoveryError(f"Prompt poisoning blocked in {context_label} ({poison}).")
                if len(nfkc) >= 12 and _matches_normalized_injection(nfkc):
                    raise DisasterRecoveryError(f"Normalized prompt worm blocked in {context_label}.")

                for spat in _HIGH_CONF_SECRET_PATTERNS:
                    if spat.search(unq) or spat.search(nfkc):
                        raise DisasterRecoveryError(f"High-confidence credential pattern blocked in {context_label}.")

                no_ws = _WS_RE.sub("", nfkc)
                low_no_ws = no_ws.lower()
                hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
                b64_collapsed = _NON_B64_RE.sub("", no_ws)

                for sec, sec_hex, sec_b64s in zip(registered_secrets, secret_hex_list, secret_b64_list):
                    if sec in probe or sec in unq or sec in nfkc or sec in no_ws:
                        raise DisasterRecoveryError(f"Registered runtime secret blocked in {context_label}.")
                    if len(sec_hex) >= 10 and (
                        sec_hex in low_no_ws
                        or sec_hex[1:-1] in low_no_ws
                        or sec_hex in hex_collapsed
                        or sec_hex[1:-1] in hex_collapsed
                    ):
                        raise DisasterRecoveryError(f"Hex-encoded runtime secret blocked in {context_label}.")
                    for bm in sec_b64s:
                        if bm in no_ws or bm in b64_collapsed:
                            raise DisasterRecoveryError(f"Base64-encoded runtime secret blocked in {context_label}.")

                candidate_b64_tokens: list[str] = [m.group(0) for m in _B64_TOKEN_RE.finditer(no_ws)]
                if len(b64_collapsed) >= 16:
                    win_size = 8_192
                    step_size = 7_680
                    for start_idx in range(0, len(b64_collapsed), step_size):
                        candidate_b64_tokens.append(b64_collapsed[start_idx : start_idx + win_size])
                        if start_idx + win_size >= len(b64_collapsed):
                            break

                for raw_tok in candidate_b64_tokens:
                    tok = raw_tok.replace("-", "+").replace("_", "/")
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
                                raise DisasterRecoveryError(
                                    f"Decoded Base64 runtime secret blocked in {context_label}."
                                )
                        dec_text = dec.decode("utf-8", errors="ignore")
                        if dec_text:
                            if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                                raise DisasterRecoveryError(
                                    f"Decoded Base64 prompt worm blocked in {context_label}."
                                )
                            for spat in _HIGH_CONF_SECRET_PATTERNS:
                                if spat.search(dec_text):
                                    raise DisasterRecoveryError(
                                        f"Decoded Base64 credential pattern blocked in {context_label}."
                                    )


def _tag_metadata_value(
    value: object,
    *,
    expected_tenant_id: str,
    key_bucket: list[str],
    val_bucket: list[str],
    kv_bucket: list[str],
    depth: int = 0,
) -> object:
    if depth > 12:
        raise ValueError("checkpoint_metadata exceeds max nesting depth 12.")
    if value is None:
        return ["null", None]
    if isinstance(value, bool):
        return ["bool", value]
    if _is_strict_int(value):
        return ["int", int(value)]
    if isinstance(value, float):
        raise TypeError("Floats are forbidden in zero-float DR checkpoint_metadata; use exact integers.")
    if isinstance(value, str):
        if len(value) > 4_096:
            raise ValueError("checkpoint_metadata string value exceeds 4096 chars.")
        if "\x00" in value:
            raise ValueError("NUL byte forbidden in checkpoint_metadata.")
        if any(unicodedata.category(ch) == "Cf" for ch in value):
            raise DisasterRecoveryError("Unicode format/BiDi character forbidden in checkpoint_metadata.")
        value.encode("utf-8")
        val_bucket.append(value)
        kv_bucket.append(value)
        return ["str", value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        if len(value) > 128:
            raise ValueError("checkpoint_metadata sequence exceeds 128 elements.")
        return [
            "list",
            [
                _tag_metadata_value(
                    item,
                    expected_tenant_id=expected_tenant_id,
                    key_bucket=key_bucket,
                    val_bucket=val_bucket,
                    kv_bucket=kv_bucket,
                    depth=depth + 1,
                )
                for item in value
            ],
        ]
    if isinstance(value, Mapping):
        if len(value) > 64:
            raise ValueError("checkpoint_metadata mapping exceeds 64 keys.")
        pairs: list[list[object]] = []
        for k in sorted(value.keys(), key=lambda x: str(x)):
            if not isinstance(k, str) or not k or len(k) > 128:
                raise ValueError("checkpoint_metadata keys must be non-empty strings <= 128 chars.")
            if k in _FORBIDDEN_KEYS or (k.startswith("__") and k.endswith("__")):
                raise ValueError(f"Forbidden metadata key: {k!r}")
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) == "Cf" for ch in k):
                raise DisasterRecoveryError("Control or BiDi format characters forbidden in metadata keys.")
            k.encode("utf-8")
            key_bucket.append(k)
            kv_bucket.append(k)

            raw_v = value[k]
            norm_k = _NON_ALNUM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES or norm_k.endswith(("tenantid", "tenant")):
                if not isinstance(raw_v, str) or not hmac.compare_digest(
                    raw_v.encode("utf-8"),
                    expected_tenant_id.encode("utf-8"),
                ):
                    raise DisasterRecoveryError(
                        f"Cross-tenant or non-string tenant alias bleed in checkpoint_metadata key '{k}'."
                    )
            pairs.append(
                [
                    k,
                    _tag_metadata_value(
                        raw_v,
                        expected_tenant_id=expected_tenant_id,
                        key_bucket=key_bucket,
                        val_bucket=val_bucket,
                        kv_bucket=kv_bucket,
                        depth=depth + 1,
                    ),
                ]
            )
        return ["dict", pairs]
    raise TypeError(f"Unsupported type '{type(value).__name__}' in checkpoint_metadata.")


def _freeze_metadata(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze_metadata(v) for k, v in value.items()})
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return tuple(_freeze_metadata(v) for v in value)
    return value


def compute_checkpoint_metadata_sha256(
    checkpoint_metadata: Mapping[str, object] | None,
    *,
    expected_tenant_id: str,
    registered_secrets: Sequence[str] = (),
) -> str:
    """Compute canonical type-tagged SHA-256 digest of `checkpoint_metadata` and scan for secrets/worms."""
    _validate_tenant_id(expected_tenant_id)
    meta_obj: Mapping[str, object] = {} if checkpoint_metadata is None else checkpoint_metadata
    if not isinstance(meta_obj, Mapping):
        raise TypeError("checkpoint_metadata must be a Mapping or None.")
    key_b: list[str] = []
    val_b: list[str] = []
    kv_b: list[str] = []
    tagged = _tag_metadata_value(
        meta_obj,
        expected_tenant_id=expected_tenant_id,
        key_bucket=key_b,
        val_bucket=val_b,
        kv_bucket=kv_b,
    )
    _scan_dr_buckets(
        (key_b, val_b, kv_b),
        registered_secrets=registered_secrets,
        context_label="DR checkpoint metadata",
    )
    canonical = json.dumps(tagged, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"vsk-dr-meta-v1|" + canonical).hexdigest()


def compute_replication_batch_hash(
    *,
    tenant_id: str,
    topology_id: str,
    primary_region: str,
    dr_epoch: int,
    batch_seq: int,
    prev_batch_hash: str,
    state_merkle_root: str,
    checkpoint_metadata: Mapping[str, object] | None = None,
    metadata_sha256: str | None = None,
) -> str:
    """Compute deterministic canonical SHA-256 hash chaining `(dr_epoch, batch_seq, prev_batch_hash, state_merkle_root)`."""
    _validate_tenant_id(tenant_id, "tenant_id")
    _validate_id(topology_id, "topology_id")
    canon_primary = _canonicalize_region_id(primary_region, "primary_region")
    if not _is_strict_int(dr_epoch) or dr_epoch <= 0:
        raise ValueError("dr_epoch must be a positive strict integer.")
    if not _is_strict_int(batch_seq) or batch_seq <= 0:
        raise ValueError("batch_seq must be a positive strict integer.")
    clean_prev = _validate_hex64(prev_batch_hash, "prev_batch_hash")
    clean_root = _validate_hex64(state_merkle_root, "state_merkle_root")
    if metadata_sha256 is not None:
        if checkpoint_metadata is not None:
            computed_meta = compute_checkpoint_metadata_sha256(
                checkpoint_metadata,
                expected_tenant_id=tenant_id,
            )
            if not hmac.compare_digest(computed_meta, _validate_hex64(metadata_sha256, "metadata_sha256")):
                raise ValueError("metadata_sha256 does not match checkpoint_metadata.")
        meta_digest = _validate_hex64(metadata_sha256, "metadata_sha256")
    else:
        meta_digest = compute_checkpoint_metadata_sha256(
            checkpoint_metadata,
            expected_tenant_id=tenant_id,
        )

    doc = {
        "batch_seq": batch_seq,
        "dr_epoch": dr_epoch,
        "metadata_sha256": meta_digest,
        "prev_batch_hash": clean_prev,
        "primary_region": canon_primary,
        "state_merkle_root": clean_root,
        "tenant_id": tenant_id,
        "topology_id": topology_id,
        "version": "vsk-dr-batch-v1",
    }
    raw = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class RegionWitnessHandle:
    """Isolated region witness signing handle holding only its per-`(tenant, region, epoch)` HKDF subkey."""

    def __init__(
        self,
        *,
        tenant_id: str,
        region_id: str,
        witness_epoch: int,
        expires_at_ms: int,
        derived_subkey: bytes,
    ) -> None:
        _validate_tenant_id(tenant_id, "tenant_id")
        canon_region = _canonicalize_region_id(region_id, "region_id")
        if not _is_strict_int(witness_epoch) or witness_epoch <= 0:
            raise ValueError("witness_epoch must be a positive strict integer.")
        if not _is_strict_int(expires_at_ms) or expires_at_ms <= 0:
            raise ValueError("expires_at_ms must be a positive strict integer.")
        if not isinstance(derived_subkey, (bytes, bytearray)) or len(derived_subkey) != 64:
            raise ValueError("derived_subkey must be 64 bytes.")

        self._tenant_id = tenant_id
        self._region_id = canon_region
        self._witness_epoch = witness_epoch
        self._expires_at_ms = expires_at_ms
        self._subkey = bytes(derived_subkey)

    @property
    def tenant_id(self) -> str:
        return self._tenant_id

    @property
    def region_id(self) -> str:
        return self._region_id

    @property
    def witness_epoch(self) -> int:
        return self._witness_epoch

    @property
    def expires_at_ms(self) -> int:
        return self._expires_at_ms

    def sign_replication_ack(
        self,
        *,
        topology_id: str,
        primary_region: str,
        dr_epoch: int,
        batch_seq: int,
        prev_batch_hash: str,
        state_merkle_root: str,
        batch_hash: str,
        acked_at_ms: int | None = None,
    ) -> str:
        """Sign a domain-separated `rack1` synchronous replication durability acknowledgment."""
        _validate_id(topology_id, "topology_id")
        canon_primary = _canonicalize_region_id(primary_region, "primary_region")
        if not _is_strict_int(dr_epoch) or dr_epoch <= 0:
            raise ValueError("dr_epoch must be a positive strict integer.")
        if not _is_strict_int(batch_seq) or batch_seq <= 0:
            raise ValueError("batch_seq must be a positive strict integer.")
        clean_prev = _validate_hex64(prev_batch_hash, "prev_batch_hash")
        clean_root = _validate_hex64(state_merkle_root, "state_merkle_root")
        clean_batch = _validate_hex64(batch_hash, "batch_hash")
        ts_ms = (time.time_ns() // 1_000_000) if acked_at_ms is None else acked_at_ms
        if not _is_strict_int(ts_ms) or ts_ms <= 0:
            raise ValueError("acked_at_ms must be a positive strict integer.")

        payload_doc = {
            "acked_at_ms": ts_ms,
            "batch_hash": clean_batch,
            "batch_seq": batch_seq,
            "dr_epoch": dr_epoch,
            "prev_batch_hash": clean_prev,
            "primary_region": canon_primary,
            "region_id": self._region_id,
            "state_merkle_root": clean_root,
            "tenant_id": self._tenant_id,
            "topology_id": topology_id,
            "v": "rack1",
            "witness_epoch": self._witness_epoch,
        }
        payload_bytes = json.dumps(payload_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        mac = hmac.new(self._subkey, b"vsk-dr-rack-v1|" + payload_bytes, hashlib.sha512).digest()
        return f"rack1.{_b64url_encode(payload_bytes)}.{_b64url_encode(mac)}"

    def sign_failover_vote(
        self,
        *,
        topology_id: str,
        failed_primary_region: str,
        proposed_new_primary_region: str,
        current_dr_epoch: int,
        proposed_new_dr_epoch: int,
        highest_seen_epoch: int,
        highest_seen_seq: int,
        highest_seen_batch_hash: str,
        voted_at_ms: int | None = None,
    ) -> str:
        """Sign a domain-separated `rfv1` quorum failover vote attesting highest seen replicated batch."""
        _validate_id(topology_id, "topology_id")
        canon_failed = _canonicalize_region_id(failed_primary_region, "failed_primary_region")
        canon_proposed = _canonicalize_region_id(proposed_new_primary_region, "proposed_new_primary_region")
        if not _is_strict_int(current_dr_epoch) or current_dr_epoch <= 0:
            raise ValueError("current_dr_epoch must be a positive strict integer.")
        if not _is_strict_int(proposed_new_dr_epoch) or proposed_new_dr_epoch <= current_dr_epoch:
            raise ValueError("proposed_new_dr_epoch must be strictly greater than current_dr_epoch.")
        if not _is_strict_int(highest_seen_epoch) or highest_seen_epoch < 0:
            raise ValueError("highest_seen_epoch must be a non-negative strict integer.")
        if not _is_strict_int(highest_seen_seq) or highest_seen_seq < 0:
            raise ValueError("highest_seen_seq must be a non-negative strict integer.")
        clean_high_hash = _validate_hex64(highest_seen_batch_hash, "highest_seen_batch_hash")
        if highest_seen_seq == 0 and (highest_seen_epoch != 0 or clean_high_hash != GENESIS_BATCH_HASH):
            raise ValueError("Genesis vote (highest_seen_seq == 0) must specify highest_seen_epoch=0 and GENESIS_BATCH_HASH.")
        if highest_seen_seq > 0 and highest_seen_epoch <= 0:
            raise ValueError("Non-genesis vote (highest_seen_seq > 0) must specify highest_seen_epoch >= 1.")
        ts_ms = (time.time_ns() // 1_000_000) if voted_at_ms is None else voted_at_ms
        if not _is_strict_int(ts_ms) or ts_ms <= 0:
            raise ValueError("voted_at_ms must be a positive strict integer.")

        payload_doc = {
            "current_dr_epoch": current_dr_epoch,
            "failed_primary_region": canon_failed,
            "highest_seen_batch_hash": clean_high_hash,
            "highest_seen_epoch": highest_seen_epoch,
            "highest_seen_seq": highest_seen_seq,
            "proposed_new_dr_epoch": proposed_new_dr_epoch,
            "proposed_new_primary_region": canon_proposed,
            "tenant_id": self._tenant_id,
            "topology_id": topology_id,
            "v": "rfv1",
            "voted_at_ms": ts_ms,
            "voter_region": self._region_id,
            "witness_epoch": self._witness_epoch,
        }
        payload_bytes = json.dumps(payload_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        mac = hmac.new(self._subkey, b"vsk-dr-rfv-v1|" + payload_bytes, hashlib.sha512).digest()
        return f"rfv1.{_b64url_encode(payload_bytes)}.{_b64url_encode(mac)}"


@dataclass(frozen=True)
class DrTopologyState:
    """Immutable snapshot of a tenant's multi-region synchronous DR topology."""

    tenant_id: str
    topology_id: str
    regions: tuple[str, ...]
    majority_quorum: int
    primary_region: str
    dr_epoch: int
    last_committed_epoch: int
    last_committed_seq: int
    last_batch_hash: str


@dataclass(frozen=True)
class CommittedReplicationBatch:
    """Immutable synchronous quorum replication commit record (`RPO = 0`)."""

    tenant_id: str
    topology_id: str
    primary_region: str
    dr_epoch: int
    batch_seq: int
    prev_batch_hash: str
    state_merkle_root: str
    metadata_sha256: str
    batch_hash: str
    acking_regions: tuple[str, ...]
    checkpoint_metadata: Mapping[str, object]
    committed_at_ms: int
    audit_seq: int


@dataclass(frozen=True)
class QuorumFailoverVerdict:
    """Immutable cryptographic verdict proving zero-data-loss cross-region quorum failover."""

    tenant_id: str
    topology_id: str
    previous_primary_region: str
    new_primary_region: str
    previous_dr_epoch: int
    new_dr_epoch: int
    ratcheted_fencing_floor: int
    preserved_batch_epoch: int
    preserved_batch_seq: int
    preserved_batch_hash: str
    voting_regions: tuple[str, ...]
    split_horizon_break_glass_used: bool
    committed_at_ms: int
    audit_seq: int
    sealed_failover_proof: str


@dataclass
class _WitnessRegistryEntry:
    region_id: str
    active_epoch: int
    expires_at_ms: int
    revoked_up_to_epoch: int = 0


@dataclass
class _MutableDrTopology:
    tenant_id: str
    topology_id: str
    regions: tuple[str, ...]
    majority_quorum: int
    primary_region: str
    dr_epoch: int
    last_committed_epoch: int
    last_committed_seq: int
    last_batch_hash: str
    batch_history: OrderedDict[tuple[int, int], str]

    def snapshot(self) -> DrTopologyState:
        return DrTopologyState(
            tenant_id=self.tenant_id,
            topology_id=self.topology_id,
            regions=self.regions,
            majority_quorum=self.majority_quorum,
            primary_region=self.primary_region,
            dr_epoch=self.dr_epoch,
            last_committed_epoch=self.last_committed_epoch,
            last_committed_seq=self.last_committed_seq,
            last_batch_hash=self.last_batch_hash,
        )


class CrossRegionDisasterRecoveryGuard:
    """Enforces synchronous multi-region quorum replication, split-horizon detection & fenced DR failover."""

    OP_COST_MICROS = 50

    def __init__(
        self,
        *,
        dr_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        fencing_epoch_provider: Callable[[str], int] | None = None,
        fencing_epoch_ratchet: Callable[[str, int], int] | None = None,
        clock: Callable[[], float] | None = None,
        max_signature_skew_ms: int = DEFAULT_MAX_SIGNATURE_SKEW_MS,
    ) -> None:
        if not isinstance(dr_root_secret, (bytes, bytearray)) or len(dr_root_secret) < 32:
            raise ValueError("dr_root_secret must be at least 32 bytes.")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine.")
        if not isinstance(wallet_shield, WalletShield):
            raise TypeError("wallet_shield must be a WalletShield.")
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if fencing_epoch_provider is not None and not callable(fencing_epoch_provider):
            raise TypeError("fencing_epoch_provider must be callable or None.")
        if fencing_epoch_ratchet is not None and not callable(fencing_epoch_ratchet):
            raise TypeError("fencing_epoch_ratchet must be callable or None.")
        if not _is_strict_int(max_signature_skew_ms) or not (1_000 <= max_signature_skew_ms <= 600_000):
            raise ValueError("max_signature_skew_ms must be a strict integer in 1_000..600_000.")

        self._root_secret = bytes(dr_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._fencing_provider = fencing_epoch_provider
        self._fencing_ratchet = fencing_epoch_ratchet
        self._clock = clock
        self._max_skew_ms = max_signature_skew_ms

        self._lock = threading.Lock()
        self._last_now_ms: int = 0
        self._registered_secrets: set[str] = set()
        self._witnesses: dict[str, dict[str, _WitnessRegistryEntry]] = {}
        self._topologies: dict[str, dict[str, _MutableDrTopology]] = {}
        self._consumed_proof_seqs: dict[int, int] = {}
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never leak into DR checkpoint metadata or audit logs."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CrossRegionDisasterRecoveryGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
                raise ValueError("Clock returned non-finite timestamp.")
            now_ms = raw * 1_000 if _is_strict_int(raw) else int(raw * 1_000)
        if now_ms < 0:
            raise ValueError("Clock timestamp must be non-negative.")
        if now_ms > self._last_now_ms:
            self._last_now_ms = now_ms
        return self._last_now_ms

    def _derive_witness_subkey(self, *, tenant_id: str, canonical_region_id: str, witness_epoch: int) -> bytes:
        salt = hashlib.sha512(f"vsk-dr-witness-salt-v1|{tenant_id}".encode("utf-8")).digest()
        info = f"vsk-dr-witness-subkey-v1|{tenant_id}|{canonical_region_id}|epoch:{witness_epoch}".encode("utf-8")
        return _hkdf_sha512(ikm=self._root_secret, salt=salt, info=info, length=64)

    def _ensure_tenant_slot_locked(self, tenant_id: str) -> None:
        if tenant_id not in self._witnesses and tenant_id not in self._topologies:
            tracked = len(set(self._witnesses.keys()) | set(self._topologies.keys()))
            if tracked >= MAX_TRACKED_TENANTS:
                raise DisasterRecoveryError(f"Tracked DR tenant quota ({MAX_TRACKED_TENANTS}) reached.")

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            try:
                self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)
            except KillSwitchTrippedError:
                pass

    def provision_region_witness(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        region_id: str,
        witness_epoch: int = 1,
        ttl_ms: int = 3_600_000,
    ) -> RegionWitnessHandle:
        """Provision or rotate an isolated HKDF region witness handle (`dr:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        canon_region = _canonicalize_region_id(region_id, "region_id")
        if not _is_strict_int(witness_epoch) or witness_epoch <= 0:
            raise ValueError("witness_epoch must be a positive strict integer.")
        if not _is_strict_int(ttl_ms) or not (MIN_WITNESS_TTL_MS <= ttl_ms <= MAX_WITNESS_TTL_MS):
            raise ValueError(f"ttl_ms must be a strict integer in {MIN_WITNESS_TTL_MS}..{MAX_WITNESS_TTL_MS}.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dr:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_dr_buckets(
                ([claims.subject, canon_region],),
                registered_secrets=secrets_snap,
                context_label="DR region witness provisioning",
            )
            subkey = self._derive_witness_subkey(
                tenant_id=claims.tenant_id,
                canonical_region_id=canon_region,
                witness_epoch=witness_epoch,
            )
            with self._lock:
                self._ensure_tenant_slot_locked(claims.tenant_id)
                now_ms = self._monotonic_now_ms_locked()
                w_map = self._witnesses.setdefault(claims.tenant_id, {})
                existing = w_map.get(canon_region)
                if existing is not None:
                    min_next_epoch = max(existing.active_epoch, existing.revoked_up_to_epoch + 1)
                    if witness_epoch < min_next_epoch:
                        raise DisasterRecoveryError(
                            f"Region '{canon_region}' witness_epoch ({witness_epoch}) cannot regress below "
                            f"monotonic floor {min_next_epoch}."
                        )
                    existing.active_epoch = witness_epoch
                    existing.expires_at_ms = now_ms + ttl_ms
                else:
                    if len(w_map) >= MAX_WITNESSES_PER_TENANT:
                        raise DisasterRecoveryError(
                            f"Per-tenant region witness limit ({MAX_WITNESSES_PER_TENANT}) reached."
                        )
                    w_map[canon_region] = _WitnessRegistryEntry(
                        region_id=canon_region,
                        active_epoch=witness_epoch,
                        expires_at_ms=now_ms + ttl_ms,
                    )
                expires_at_ms = w_map[canon_region].expires_at_ms
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DR_REGION_WITNESS_PROVISIONED",
                    details={
                        "expires_at_ms": expires_at_ms,
                        "region_id": canon_region,
                        "witness_epoch": witness_epoch,
                    },
                )
            settle(self.OP_COST_MICROS)
            return RegionWitnessHandle(
                tenant_id=claims.tenant_id,
                region_id=canon_region,
                witness_epoch=witness_epoch,
                expires_at_ms=expires_at_ms,
                derived_subkey=subkey,
            )

    def revoke_region_witness(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        region_id: str,
        reason: str = "compromised_or_isolated_region_witness",
    ) -> int:
        """Immediately revoke a region witness across all active epochs up to `active_epoch` (`dr:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        canon_region = _canonicalize_region_id(region_id, "region_id")
        clean_reason = _validate_clean_str(reason, "reason", max_len=256)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dr:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_dr_buckets(
                ([claims.subject, canon_region, clean_reason],),
                registered_secrets=secrets_snap,
                context_label="DR region witness revocation",
            )
            with self._lock:
                w_map = self._witnesses.get(claims.tenant_id)
                rec = None if w_map is None else w_map.get(canon_region)
                if rec is None:
                    raise DisasterRecoveryError(
                        f"Region witness '{canon_region}' is not provisioned in tenant '{claims.tenant_id}'."
                    )
                rec.revoked_up_to_epoch = max(rec.revoked_up_to_epoch, rec.active_epoch)
                revoked_epoch = rec.revoked_up_to_epoch
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DR_REGION_WITNESS_REVOKED",
                    details={
                        "reason": clean_reason,
                        "region_id": canon_region,
                        "revoked_up_to_epoch": revoked_epoch,
                    },
                )
            settle(self.OP_COST_MICROS)
            return revoked_epoch

    def configure_dr_topology(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        topology_id: str,
        regions: Sequence[str],
        initial_primary_region: str,
    ) -> DrTopologyState:
        """Create an immutable `>= 3`-region synchronous quorum DR topology (`dr:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(topology_id, "topology_id")
        if isinstance(regions, (str, bytes)) or not isinstance(regions, Sequence):
            raise TypeError("regions must be a Sequence of region_id strings.")
        if not (MIN_DR_REGIONS <= len(regions) <= MAX_DR_REGIONS):
            raise ValueError(f"DR topology requires {MIN_DR_REGIONS}..{MAX_DR_REGIONS} distinct regions.")
        canon_regions: list[str] = []
        seen_regions: set[str] = set()
        for r in regions:
            cr = _canonicalize_region_id(r, "regions[]")
            if cr in seen_regions:
                raise ValueError(f"Duplicate canonical region '{cr}' in DR topology.")
            seen_regions.add(cr)
            canon_regions.append(cr)
        canon_primary = _canonicalize_region_id(initial_primary_region, "initial_primary_region")
        if canon_primary not in seen_regions:
            raise ValueError("initial_primary_region must be a member of regions.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dr:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_dr_buckets(
                ([claims.subject, topology_id, *canon_regions],),
                registered_secrets=secrets_snap,
                context_label="DR topology configuration",
            )
            fencing_floor = 0 if self._fencing_provider is None else int(self._fencing_provider(claims.tenant_id))
            initial_dr_epoch = max(1, fencing_floor + 1)

            with self._lock:
                self._ensure_tenant_slot_locked(claims.tenant_id)
                now_ms = self._monotonic_now_ms_locked()
                t_map = self._topologies.setdefault(claims.tenant_id, {})
                if topology_id in t_map:
                    raise DisasterRecoveryError(
                        f"DR topology '{topology_id}' already exists in tenant '{claims.tenant_id}'; "
                        f"re-configuration is forbidden to prevent dr_epoch/history reset."
                    )
                if len(t_map) >= MAX_TOPOLOGIES_PER_TENANT:
                    raise DisasterRecoveryError(
                        f"Per-tenant DR topology quota ({MAX_TOPOLOGIES_PER_TENANT}) reached."
                    )
                w_map = self._witnesses.get(claims.tenant_id, {})
                for cr in canon_regions:
                    w_rec = w_map.get(cr)
                    if (
                        w_rec is None
                        or w_rec.active_epoch <= w_rec.revoked_up_to_epoch
                        or now_ms >= w_rec.expires_at_ms
                    ):
                        raise DisasterRecoveryError(
                            f"Region '{cr}' lacks an active, unrevoked, unexpired provisioned witness."
                        )

                sorted_regions = tuple(sorted(canon_regions))
                majority_quorum = (len(sorted_regions) // 2) + 1
                topo = _MutableDrTopology(
                    tenant_id=claims.tenant_id,
                    topology_id=topology_id,
                    regions=sorted_regions,
                    majority_quorum=majority_quorum,
                    primary_region=canon_primary,
                    dr_epoch=initial_dr_epoch,
                    last_committed_epoch=0,
                    last_committed_seq=0,
                    last_batch_hash=GENESIS_BATCH_HASH,
                    batch_history=OrderedDict(),
                )
                t_map[topology_id] = topo
                if self._fencing_ratchet is not None:
                    self._fencing_ratchet(claims.tenant_id, initial_dr_epoch)
                snap = topo.snapshot()
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DR_TOPOLOGY_CONFIGURED",
                    details={
                        "dr_epoch": initial_dr_epoch,
                        "majority_quorum": majority_quorum,
                        "primary_region": canon_primary,
                        "regions": list(sorted_regions),
                        "topology_id": topology_id,
                    },
                )
            settle(self.OP_COST_MICROS)
            return snap

    def get_topology_state(self, *, tenant_id: str, topology_id: str) -> DrTopologyState:
        """Return an immutable snapshot of `(tenant_id, topology_id)`."""
        _validate_tenant_id(tenant_id, "tenant_id")
        _validate_id(topology_id, "topology_id")
        with self._lock:
            t_map = self._topologies.get(tenant_id)
            topo = None if t_map is None else t_map.get(topology_id)
            if topo is None:
                raise DisasterRecoveryError(f"DR topology '{topology_id}' not found in tenant '{tenant_id}'.")
            return topo.snapshot()

    def next_failover_epoch(self, *, tenant_id: str, topology_id: str) -> int:
        """Return the minimum valid `proposed_new_dr_epoch` above both `dr_epoch` and distributed fencing floor."""
        snap = self.get_topology_state(tenant_id=tenant_id, topology_id=topology_id)
        fencing_floor = 0 if self._fencing_provider is None else int(self._fencing_provider(tenant_id))
        return max(snap.dr_epoch + 1, fencing_floor + 1)

    def _verify_live_witness_mac_locked(
        self,
        *,
        tenant_id: str,
        raw_token: str,
        expected_version: str,
        hmac_domain_prefix: bytes,
        region_field: str,
        timestamp_field: str,
        allowed_regions: frozenset[str],
        now_ms: int,
    ) -> dict[str, object]:
        if not isinstance(raw_token, str) or len(raw_token) > 16_384:
            raise DisasterRecoveryError(f"Invalid {expected_version} token format.")
        parts = raw_token.split(".")
        if len(parts) != 3 or parts[0] != expected_version:
            raise DisasterRecoveryError(f"Expected 3-segment '{expected_version}.*' witness signature.")
        payload_bytes = _b64url_decode(parts[1])
        mac_bytes = _b64url_decode(parts[2])
        if len(mac_bytes) != 64:
            raise DisasterRecoveryError(f"Invalid {expected_version} HMAC-SHA512 length.")

        try:
            payload_str = payload_bytes.decode("utf-8")
            _precheck_json_nesting_depth(payload_str, 16)
            doc = json.loads(payload_str, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, UnicodeDecodeError, ValueError) as exc:
            raise DisasterRecoveryError(f"Malformed {expected_version} JSON payload: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("v") != expected_version:
            raise DisasterRecoveryError(f"Invalid {expected_version} version claim.")
        if doc.get("tenant_id") != tenant_id:
            raise DisasterRecoveryError(f"Cross-tenant {expected_version} witness token rejected.")

        raw_reg = doc.get(region_field)
        w_epoch = doc.get("witness_epoch")
        ts_ms = doc.get(timestamp_field)
        if not isinstance(raw_reg, str) or not _is_strict_int(w_epoch) or int(w_epoch) <= 0 or not _is_strict_int(ts_ms):
            raise DisasterRecoveryError(f"Missing region, witness_epoch, or timestamp in {expected_version}.")
        canon_reg = _canonicalize_region_id(raw_reg, region_field)
        if canon_reg != raw_reg:
            raise DisasterRecoveryError(f"Non-canonical region identifier '{raw_reg}' in {expected_version}.")
        if canon_reg not in allowed_regions:
            raise DisasterRecoveryError(f"Region '{canon_reg}' is not a member of the target DR topology.")

        w_map = self._witnesses.get(tenant_id, {})
        w_rec = w_map.get(canon_reg)
        if w_rec is None:
            raise DisasterRecoveryError(f"Region witness '{canon_reg}' is not provisioned.")
        if int(w_epoch) <= w_rec.revoked_up_to_epoch or int(w_epoch) != w_rec.active_epoch:
            raise DisasterRecoveryError(
                f"Region witness '{canon_reg}' epoch {w_epoch} is revoked or superseded (active={w_rec.active_epoch})."
            )
        if now_ms >= w_rec.expires_at_ms or int(ts_ms) >= w_rec.expires_at_ms:
            raise DisasterRecoveryError(f"Region witness '{canon_reg}' credential has expired.")
        if abs(now_ms - int(ts_ms)) > self._max_skew_ms:
            raise DisasterRecoveryError(
                f"Region witness '{canon_reg}' signature timestamp skew ({abs(now_ms - int(ts_ms))}ms) "
                f"exceeds max_signature_skew_ms={self._max_skew_ms}."
            )

        expected_subkey = self._derive_witness_subkey(
            tenant_id=tenant_id,
            canonical_region_id=canon_reg,
            witness_epoch=int(w_epoch),
        )
        expected_mac = hmac.new(expected_subkey, hmac_domain_prefix + payload_bytes, hashlib.sha512).digest()
        if not hmac.compare_digest(mac_bytes, expected_mac):
            raise DisasterRecoveryError(f"Forged {expected_version} witness HMAC for region '{canon_reg}'!")
        return doc

    def commit_replicated_checkpoint(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        topology_id: str,
        origin_region: str,
        dr_epoch: int,
        batch_seq: int,
        prev_batch_hash: str,
        state_merkle_root: str,
        signed_region_acks: Sequence[str],
        checkpoint_metadata: Mapping[str, object] | None = None,
    ) -> CommittedReplicationBatch:
        """Commit a synchronous quorum-acked (`RPO = 0`) checkpoint batch from the active primary (`dr:replicate`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(topology_id, "topology_id")
        canon_origin = _canonicalize_region_id(origin_region, "origin_region")
        if not _is_strict_int(dr_epoch) or dr_epoch <= 0:
            raise ValueError("dr_epoch must be a positive strict integer.")
        if not _is_strict_int(batch_seq) or batch_seq <= 0:
            raise ValueError("batch_seq must be a positive strict integer.")
        clean_prev = _validate_hex64(prev_batch_hash, "prev_batch_hash")
        clean_root = _validate_hex64(state_merkle_root, "state_merkle_root")
        if isinstance(signed_region_acks, (str, bytes)) or not isinstance(signed_region_acks, Sequence):
            raise TypeError("signed_region_acks must be a Sequence of signed rack1 strings.")
        if not signed_region_acks or len(signed_region_acks) > MAX_DR_REGIONS:
            raise DisasterRecoveryError("signed_region_acks must contain 1..MAX_DR_REGIONS witness ACKs.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dr:replicate",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_dr_buckets(
                ([claims.subject, topology_id, canon_origin],),
                registered_secrets=secrets_snap,
                context_label="DR replication checkpoint header",
            )
            metadata_sha256 = compute_checkpoint_metadata_sha256(
                checkpoint_metadata,
                expected_tenant_id=claims.tenant_id,
                registered_secrets=secrets_snap,
            )
            frozen_meta = _freeze_metadata({} if checkpoint_metadata is None else checkpoint_metadata)
            assert isinstance(frozen_meta, Mapping)

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map = self._topologies.get(claims.tenant_id)
                topo = None if t_map is None else t_map.get(topology_id)
                if topo is None:
                    raise DisasterRecoveryError(
                        f"DR topology '{topology_id}' not found in tenant '{claims.tenant_id}'."
                    )

                if dr_epoch < topo.dr_epoch or canon_origin != topo.primary_region:
                    self._record_anomaly(
                        claims.tenant_id,
                        f"zombie_dr_primary_fenced:{canon_origin}:epoch={dr_epoch}<{topo.dr_epoch}",
                    )
                    raise StalePrimaryFencedError(
                        f"Fenced stale/non-primary replication from '{canon_origin}' at dr_epoch={dr_epoch} "
                        f"(active primary='{topo.primary_region}', dr_epoch={topo.dr_epoch})!"
                    )
                if dr_epoch > topo.dr_epoch:
                    raise DisasterRecoveryError(
                        f"Unpromoted future dr_epoch={dr_epoch} > active dr_epoch={topo.dr_epoch}."
                    )

                expected_seq = topo.last_committed_seq + 1
                if batch_seq != expected_seq:
                    raise DisasterRecoveryError(
                        f"Non-sequential DR replication batch_seq={batch_seq} (expected {expected_seq})."
                    )
                if not hmac.compare_digest(clean_prev, topo.last_batch_hash):
                    raise DisasterRecoveryError(
                        "Replication hash-chain broken: prev_batch_hash does not match last_batch_hash."
                    )

                expected_batch_hash = compute_replication_batch_hash(
                    tenant_id=claims.tenant_id,
                    topology_id=topology_id,
                    primary_region=topo.primary_region,
                    dr_epoch=dr_epoch,
                    batch_seq=batch_seq,
                    prev_batch_hash=clean_prev,
                    state_merkle_root=clean_root,
                    metadata_sha256=metadata_sha256,
                )

                allowed_set = frozenset(topo.regions)
                acking_regions: set[str] = set()
                for raw_ack in signed_region_acks:
                    doc = self._verify_live_witness_mac_locked(
                        tenant_id=claims.tenant_id,
                        raw_token=raw_ack,
                        expected_version="rack1",
                        hmac_domain_prefix=b"vsk-dr-rack-v1|",
                        region_field="region_id",
                        timestamp_field="acked_at_ms",
                        allowed_regions=allowed_set,
                        now_ms=now_ms,
                    )
                    ack_reg = str(doc["region_id"])
                    if ack_reg in acking_regions:
                        raise DisasterRecoveryError(f"Duplicate replication ACK from region '{ack_reg}' rejected.")
                    if (
                        doc.get("topology_id") != topology_id
                        or doc.get("primary_region") != topo.primary_region
                        or doc.get("dr_epoch") != dr_epoch
                        or doc.get("batch_seq") != batch_seq
                        or not isinstance(doc.get("prev_batch_hash"), str)
                        or not hmac.compare_digest(str(doc["prev_batch_hash"]), clean_prev)
                        or not isinstance(doc.get("state_merkle_root"), str)
                        or not hmac.compare_digest(str(doc["state_merkle_root"]), clean_root)
                        or not isinstance(doc.get("batch_hash"), str)
                        or not hmac.compare_digest(str(doc["batch_hash"]), expected_batch_hash)
                    ):
                        raise DisasterRecoveryError(
                            f"Region '{ack_reg}' replication ACK fields do not match canonical batch '{expected_batch_hash}'."
                        )
                    acking_regions.add(ack_reg)

                standby_acks = acking_regions - {topo.primary_region}
                if (
                    topo.primary_region not in acking_regions
                    or len(acking_regions) < topo.majority_quorum
                    or len(standby_acks) < (topo.majority_quorum - 1)
                ):
                    raise DisasterRecoveryError(
                        f"Synchronous DR quorum insufficient: got {len(acking_regions)} ACKs "
                        f"(primary_acked={topo.primary_region in acking_regions}, standby_acks={len(standby_acks)}), "
                        f"require >= {topo.majority_quorum} including primary and >= {topo.majority_quorum - 1} standbys."
                    )

                topo.last_committed_epoch = dr_epoch
                topo.last_committed_seq = batch_seq
                topo.last_batch_hash = expected_batch_hash
                topo.batch_history[(dr_epoch, batch_seq)] = expected_batch_hash
                while len(topo.batch_history) > MAX_BATCH_HISTORY_PER_TOPOLOGY:
                    topo.batch_history.popitem(last=False)

                sorted_acks = tuple(sorted(acking_regions))
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DR_REPLICATION_BATCH_COMMITTED",
                    details={
                        "acking_regions": list(sorted_acks),
                        "batch_hash": expected_batch_hash,
                        "batch_seq": batch_seq,
                        "dr_epoch": dr_epoch,
                        "metadata_sha256": metadata_sha256,
                        "prev_batch_hash": clean_prev,
                        "primary_region": topo.primary_region,
                        "state_merkle_root": clean_root,
                        "topology_id": topology_id,
                    },
                )
            settle(self.OP_COST_MICROS)
            return CommittedReplicationBatch(
                tenant_id=claims.tenant_id,
                topology_id=topology_id,
                primary_region=canon_origin,
                dr_epoch=dr_epoch,
                batch_seq=batch_seq,
                prev_batch_hash=clean_prev,
                state_merkle_root=clean_root,
                metadata_sha256=metadata_sha256,
                batch_hash=expected_batch_hash,
                acking_regions=sorted_acks,
                checkpoint_metadata=frozen_meta,
                committed_at_ms=now_ms,
                audit_seq=entry.seq,
            )

    def execute_quorum_region_failover(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        topology_id: str,
        failed_primary_region: str,
        target_new_primary_region: str,
        signed_failover_votes: Sequence[str],
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> QuorumFailoverVerdict:
        """Promote `target_new_primary_region` with `RPO = 0` quorum proof & distributed fencing ratchet (`dr:failover`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(topology_id, "topology_id")
        canon_failed = _canonicalize_region_id(failed_primary_region, "failed_primary_region")
        canon_target = _canonicalize_region_id(target_new_primary_region, "target_new_primary_region")
        if canon_failed == canon_target:
            raise DisasterRecoveryError("target_new_primary_region must differ from failed_primary_region.")
        if isinstance(signed_failover_votes, (str, bytes)) or not isinstance(signed_failover_votes, Sequence):
            raise TypeError("signed_failover_votes must be a Sequence of signed rfv1 vote strings.")
        if not signed_failover_votes or len(signed_failover_votes) > MAX_DR_REGIONS:
            raise DisasterRecoveryError("signed_failover_votes must contain 1..MAX_DR_REGIONS witness votes.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict integer >= 2.")
        if sealed_break_glass_receipt is not None and (
            not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt
        ):
            raise DisasterRecoveryError("sealed_break_glass_receipt must be a non-empty string when provided.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="dr:failover",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_dr_buckets(
                ([claims.subject, topology_id, canon_failed, canon_target],),
                registered_secrets=secrets_snap,
                context_label="DR quorum failover request",
            )
            fencing_floor = 0 if self._fencing_provider is None else int(self._fencing_provider(claims.tenant_id))

            # Phase 1: Inspect topology & cryptographically verify all votes under lock without mutating state yet.
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                t_map = self._topologies.get(claims.tenant_id)
                topo = None if t_map is None else t_map.get(topology_id)
                if topo is None:
                    raise DisasterRecoveryError(
                        f"DR topology '{topology_id}' not found in tenant '{claims.tenant_id}'."
                    )
                if canon_failed != topo.primary_region:
                    raise DisasterRecoveryError(
                        f"failed_primary_region '{canon_failed}' is not the current active primary "
                        f"('{topo.primary_region}')."
                    )
                allowed_set = frozenset(topo.regions)
                if canon_target not in allowed_set:
                    raise DisasterRecoveryError(
                        f"target_new_primary_region '{canon_target}' is not in DR topology '{topology_id}'."
                    )

                snap_old_epoch = topo.dr_epoch
                snap_last_ep = topo.last_committed_epoch
                snap_last_seq = topo.last_committed_seq
                snap_last_hash = topo.last_batch_hash
                min_new_epoch = max(snap_old_epoch + 1, fencing_floor + 1)

                votes_by_region: dict[str, tuple[int, int, str, int]] = {}
                snap_voter_witness_epochs: dict[str, tuple[int, int]] = {}
                unanimous_new_epoch: int | None = None
                for raw_vote in signed_failover_votes:
                    doc = self._verify_live_witness_mac_locked(
                        tenant_id=claims.tenant_id,
                        raw_token=raw_vote,
                        expected_version="rfv1",
                        hmac_domain_prefix=b"vsk-dr-rfv-v1|",
                        region_field="voter_region",
                        timestamp_field="voted_at_ms",
                        allowed_regions=allowed_set,
                        now_ms=now_ms,
                    )
                    voter = str(doc["voter_region"])
                    if voter in votes_by_region:
                        raise DisasterRecoveryError(f"Duplicate failover vote from region '{voter}' rejected.")
                    w_entry = self._witnesses[claims.tenant_id][voter]
                    snap_voter_witness_epochs[voter] = (w_entry.active_epoch, w_entry.revoked_up_to_epoch)
                    prop_epoch = doc.get("proposed_new_dr_epoch")
                    high_ep = doc.get("highest_seen_epoch")
                    high_seq = doc.get("highest_seen_seq")
                    high_hash = doc.get("highest_seen_batch_hash")
                    if (
                        doc.get("topology_id") != topology_id
                        or doc.get("failed_primary_region") != canon_failed
                        or doc.get("proposed_new_primary_region") != canon_target
                        or doc.get("current_dr_epoch") != snap_old_epoch
                        or not _is_strict_int(prop_epoch)
                        or int(prop_epoch) < min_new_epoch
                        or not _is_strict_int(high_ep)
                        or int(high_ep) < 0
                        or int(high_ep) > snap_old_epoch
                        or not _is_strict_int(high_seq)
                        or int(high_seq) < 0
                        or not _is_hex64(high_hash)
                    ):
                        raise DisasterRecoveryError(
                            f"Failover vote from '{voter}' has mismatched topology, target, or epoch bounds "
                            f"(require proposed_new_dr_epoch >= {min_new_epoch})."
                        )
                    if int(high_seq) == 0 and (int(high_ep) != 0 or str(high_hash) != GENESIS_BATCH_HASH):
                        raise DisasterRecoveryError(
                            f"Failover vote from '{voter}' has invalid genesis (seq=0) state."
                        )
                    if int(high_seq) > 0 and int(high_ep) <= 0:
                        raise DisasterRecoveryError(
                            f"Failover vote from '{voter}' has seq > 0 with epoch=0."
                        )
                    if unanimous_new_epoch is None:
                        unanimous_new_epoch = int(prop_epoch)
                    elif int(prop_epoch) != unanimous_new_epoch:
                        raise DisasterRecoveryError(
                            "Quorum failover votes disagree on proposed_new_dr_epoch."
                        )
                    votes_by_region[voter] = (int(high_ep), int(high_seq), str(high_hash), int(prop_epoch))

                if len(votes_by_region) < topo.majority_quorum:
                    raise DisasterRecoveryError(
                        f"Failover vote quorum insufficient ({len(votes_by_region)} < {topo.majority_quorum})."
                    )
                if canon_target not in votes_by_region:
                    raise DisasterRecoveryError(
                        f"target_new_primary_region '{canon_target}' must submit a signed failover vote "
                        f"attesting its local replicated state."
                    )
                assert unanimous_new_epoch is not None

                target_ep, target_seq, target_hash, _ = votes_by_region[canon_target]

                # Component-wise monotonic check across BOTH `batch_seq` AND `dr_epoch` — prevents `(epoch=2, seq=1)`
                # from lexicographically outranking `(epoch=1, seq=5)` and rolling back committed sequence numbers!
                max_seen_seq = max(
                    [topo.last_committed_seq] + [v_seq for _, v_seq, _, _ in votes_by_region.values()]
                )
                max_seen_ep = max(
                    [topo.last_committed_epoch] + [v_ep for v_ep, _, _, _ in votes_by_region.values()]
                )
                if target_seq < max_seen_seq or target_ep < max_seen_ep:
                    raise LaggingStandbyPromotionError(
                        f"Cannot promote lagging standby '{canon_target}' at (epoch={target_ep}, seq={target_seq}) "
                        f"behind committed/observed high-water mark (max_epoch={max_seen_ep}, max_seq={max_seen_seq}) "
                        f"(RPO = 0 violation blocked)!"
                    )

                # Index history by `seq -> set[(epoch, batch_hash)]` across local journal, ledger fallback (for
                # older batches evicted beyond MAX_BATCH_HISTORY_PER_TOPOLOGY), and all quorum votes.
                seq_entries: dict[int, set[tuple[int, str]]] = {}
                for (h_ep, h_seq), h_digest in topo.batch_history.items():
                    seq_entries.setdefault(h_seq, set()).add((h_ep, h_digest))
                seq_entries.setdefault(topo.last_committed_seq, set()).add(
                    (topo.last_committed_epoch, topo.last_batch_hash)
                )

                missing_voted_seqs = {
                    v_seq
                    for _, v_seq, _, _ in votes_by_region.values()
                    if 0 < v_seq <= topo.last_committed_seq and v_seq not in seq_entries
                }
                if missing_voted_seqs:
                    for led_entry in self._audit.snapshot():
                        if (
                            led_entry.tenant_id == claims.tenant_id
                            and led_entry.action == "DR_REPLICATION_BATCH_COMMITTED"
                        ):
                            try:
                                led_det = json.loads(led_entry.details_json)
                            except ValueError:
                                continue
                            if isinstance(led_det, dict) and led_det.get("topology_id") == topology_id:
                                l_seq = led_det.get("batch_seq")
                                l_ep = led_det.get("dr_epoch")
                                l_hash = led_det.get("batch_hash")
                                if (
                                    _is_strict_int(l_seq)
                                    and int(l_seq) in missing_voted_seqs
                                    and _is_strict_int(l_ep)
                                    and _is_hex64(l_hash)
                                ):
                                    seq_entries.setdefault(int(l_seq), set()).add((int(l_ep), str(l_hash)))

                for v_ep, v_seq, v_hash, _ in votes_by_region.values():
                    seq_entries.setdefault(v_seq, set()).add((v_ep, v_hash))

                has_split_horizon = any(len(pairs) > 1 for pairs in seq_entries.values())

                # Guard against un-quorumed phantom tail jumps: if `canon_target` claims a state different from
                # the coordinator's last committed `(epoch, seq, hash)`, allow non-break-glass promotion ONLY if
                # `target_seq == topo.last_committed_seq + 1` AND a full `>= majority_quorum` of voters attested
                # that exact `(target_ep, target_seq, target_hash)`!
                if (target_ep, target_seq, target_hash) != (
                    topo.last_committed_epoch,
                    topo.last_committed_seq,
                    topo.last_batch_hash,
                ):
                    matching_tail_votes = sum(
                        1
                        for v_ep, v_seq, v_h, _ in votes_by_region.values()
                        if (v_ep, v_seq, v_h) == (target_ep, target_seq, target_hash)
                    )
                    if target_seq != topo.last_committed_seq + 1 or matching_tail_votes < topo.majority_quorum:
                        has_split_horizon = True

            # Phase 2: If split-horizon divergence was detected, require two-phase Shamir break-glass quorum!
            break_glass_payload: dict[str, object] | None = None
            if has_split_horizon:
                if sealed_break_glass_receipt is None:
                    self._record_anomaly(
                        claims.tenant_id,
                        f"dr_split_horizon_divergence:{topology_id}",
                    )
                    raise SplitHorizonDivergenceError(
                        f"Split-horizon replication fork detected in '{topology_id}': conflicting or un-quorumed "
                        f"batch state; Shamir (k, n) break-glass receipt required!"
                    )
                if self._threshold is None:
                    raise SplitHorizonDivergenceError(
                        "No ThresholdCustodyCeremonyBroker configured for split-horizon break-glass recovery."
                    )
                break_glass_payload = {
                    "failed_primary_region": canon_failed,
                    "new_dr_epoch": unanimous_new_epoch,
                    "new_primary_region": canon_target,
                    "pinned_batch_hash": target_hash,
                    "pinned_batch_seq": target_seq,
                    "tenant_id": claims.tenant_id,
                    "topology_id": topology_id,
                }
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=DR_SPLIT_HORIZON_RECOVERY_ACTION,
                        expected_action_payload=break_glass_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise SplitHorizonDivergenceError(
                        f"Invalid Shamir break-glass receipt for split-horizon DR recovery: {exc}"
                    ) from exc

            # Phase 3: Re-acquire lock, re-check zero concurrent topology/witness drift, consume break-glass once, and commit!
            with self._lock:
                now_ms2 = self._monotonic_now_ms_locked()
                t_map2 = self._topologies.get(claims.tenant_id)
                topo2 = None if t_map2 is None else t_map2.get(topology_id)
                if (
                    topo2 is None
                    or topo2.dr_epoch != snap_old_epoch
                    or topo2.primary_region != canon_failed
                    or topo2.last_committed_epoch != snap_last_ep
                    or topo2.last_committed_seq != snap_last_seq
                    or topo2.last_batch_hash != snap_last_hash
                ):
                    raise DisasterRecoveryError("Concurrent DR topology mutation detected; retry sequentially.")

                w_map2 = self._witnesses.get(claims.tenant_id, {})
                for voter_reg, expected_w_epochs in snap_voter_witness_epochs.items():
                    w_rec2 = w_map2.get(voter_reg)
                    if (
                        w_rec2 is None
                        or (w_rec2.active_epoch, w_rec2.revoked_up_to_epoch) != expected_w_epochs
                        or w_rec2.active_epoch <= w_rec2.revoked_up_to_epoch
                        or now_ms2 >= w_rec2.expires_at_ms
                    ):
                        raise DisasterRecoveryError(
                            f"Concurrent revocation or expiry of voter witness '{voter_reg}' during failover."
                        )

                if has_split_horizon:
                    assert sealed_break_glass_receipt is not None and break_glass_payload is not None
                    assert self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=DR_SPLIT_HORIZON_RECOVERY_ACTION,
                            expected_action_payload=break_glass_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise SplitHorizonDivergenceError(
                            f"Shamir break-glass DR recovery receipt replay blocked: {exc}"
                        ) from exc

                topo2.primary_region = canon_target
                topo2.dr_epoch = unanimous_new_epoch
                topo2.last_committed_epoch = target_ep
                topo2.last_committed_seq = target_seq
                topo2.last_batch_hash = target_hash
                if target_seq > 0:
                    topo2.batch_history[(target_ep, target_seq)] = target_hash
                    while len(topo2.batch_history) > MAX_BATCH_HISTORY_PER_TOPOLOGY:
                        topo2.batch_history.popitem(last=False)

                if self._fencing_ratchet is not None:
                    ratcheted_floor = int(self._fencing_ratchet(claims.tenant_id, unanimous_new_epoch))
                else:
                    ratcheted_floor = unanimous_new_epoch

                sorted_voters = tuple(sorted(votes_by_region.keys()))
                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="DR_QUORUM_FAILOVER_COMMITTED",
                    details={
                        "new_dr_epoch": unanimous_new_epoch,
                        "new_primary_region": canon_target,
                        "preserved_batch_epoch": target_ep,
                        "preserved_batch_hash": target_hash,
                        "preserved_batch_seq": target_seq,
                        "previous_dr_epoch": snap_old_epoch,
                        "previous_primary_region": canon_failed,
                        "proof_nonce": proof_nonce,
                        "ratcheted_fencing_floor": ratcheted_floor,
                        "split_horizon_break_glass_used": has_split_horizon,
                        "topology_id": topology_id,
                        "voting_regions": list(sorted_voters),
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "committed_at_ms": now_ms2,
                    "new_dr_epoch": unanimous_new_epoch,
                    "new_primary_region": canon_target,
                    "preserved_batch_epoch": target_ep,
                    "preserved_batch_hash": target_hash,
                    "preserved_batch_seq": target_seq,
                    "previous_dr_epoch": snap_old_epoch,
                    "previous_primary_region": canon_failed,
                    "proof_nonce": proof_nonce,
                    "ratcheted_fencing_floor": ratcheted_floor,
                    "split_horizon_break_glass_used": has_split_horizon,
                    "tenant_id": claims.tenant_id,
                    "topology_id": topology_id,
                    "voting_regions": list(sorted_voters),
                }
                sealed_proof = self._keyring.seal(
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                    purpose=DR_FAILOVER_PROOF_PURPOSE,
                )

            settle(self.OP_COST_MICROS)
            return QuorumFailoverVerdict(
                tenant_id=claims.tenant_id,
                topology_id=topology_id,
                previous_primary_region=canon_failed,
                new_primary_region=canon_target,
                previous_dr_epoch=snap_old_epoch,
                new_dr_epoch=unanimous_new_epoch,
                ratcheted_fencing_floor=ratcheted_floor,
                preserved_batch_epoch=target_ep,
                preserved_batch_seq=target_seq,
                preserved_batch_hash=target_hash,
                voting_regions=sorted_voters,
                split_horizon_break_glass_used=has_split_horizon,
                committed_at_ms=now_ms2,
                audit_seq=entry.seq,
                sealed_failover_proof=sealed_proof,
            )

    def verify_dr_failover_proof(
        self,
        *,
        sealed_failover_proof: str,
        expected_tenant_id: str,
        expected_topology_id: str | None = None,
        expected_active_primary_region: str | None = None,
        min_dr_epoch: int | None = None,
        enforce_live_current_epoch: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify a `resilience:dr-failover-v1` proof against ledger anchoring, live DR epoch & min-seq replay guard."""
        _validate_tenant_id(expected_tenant_id)
        if expected_topology_id is not None:
            _validate_id(expected_topology_id, "expected_topology_id")
        canon_expected_primary = (
            None
            if expected_active_primary_region is None
            else _canonicalize_region_id(expected_active_primary_region, "expected_active_primary_region")
        )
        if min_dr_epoch is not None and (not _is_strict_int(min_dr_epoch) or min_dr_epoch <= 0):
            raise ValueError("min_dr_epoch must be a positive strict integer when specified.")
        if not isinstance(enforce_live_current_epoch, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_current_epoch and consume_once must be bools.")
        if not isinstance(sealed_failover_proof, str) or not sealed_failover_proof or len(sealed_failover_proof) > 32_768:
            raise DrFailoverProofError("sealed_failover_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_failover_proof,
                expected_purpose=DR_FAILOVER_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, DisasterRecoveryError, UnicodeDecodeError, ValueError) as exc:
            raise DrFailoverProofError(f"Invalid or forged DR failover proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise DrFailoverProofError("DR failover proof tenant_id mismatch.")
        if expected_topology_id is not None and doc.get("topology_id") != expected_topology_id:
            raise DrFailoverProofError("DR failover proof topology_id mismatch.")
        if canon_expected_primary is not None and doc.get("new_primary_region") != canon_expected_primary:
            raise DrFailoverProofError("DR failover proof new_primary_region mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        topology_id = doc.get("topology_id")
        new_dr_epoch = doc.get("new_dr_epoch")
        new_primary = doc.get("new_primary_region")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(topology_id, str)
            or not _is_strict_int(new_dr_epoch)
            or int(new_dr_epoch) <= 0
            or not isinstance(new_primary, str)
        ):
            raise DrFailoverProofError("DR failover proof missing required anchor fields.")
        if min_dr_epoch is not None and int(new_dr_epoch) < min_dr_epoch:
            raise DrFailoverProofError(f"DR failover proof new_dr_epoch={new_dr_epoch} < min_dr_epoch={min_dr_epoch}.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise DrFailoverProofError(f"Audit ledger tamper detected during DR failover proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise DrFailoverProofError("DR failover proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "DR_QUORUM_FAILOVER_COMMITTED"
        ):
            raise DrFailoverProofError("DR failover proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, DisasterRecoveryError, ValueError) as exc:
            raise DrFailoverProofError(f"Invalid anchored ledger details on DR failover proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("topology_id") != topology_id
            or ledger_details.get("new_dr_epoch") != new_dr_epoch
            or ledger_details.get("previous_dr_epoch") != doc.get("previous_dr_epoch")
            or ledger_details.get("new_primary_region") != new_primary
            or ledger_details.get("previous_primary_region") != doc.get("previous_primary_region")
            or ledger_details.get("preserved_batch_epoch") != doc.get("preserved_batch_epoch")
            or ledger_details.get("preserved_batch_seq") != doc.get("preserved_batch_seq")
            or ledger_details.get("preserved_batch_hash") != doc.get("preserved_batch_hash")
            or ledger_details.get("ratcheted_fencing_floor") != doc.get("ratcheted_fencing_floor")
            or ledger_details.get("split_horizon_break_glass_used") is not doc.get("split_horizon_break_glass_used")
            or ledger_details.get("voting_regions") != doc.get("voting_regions")
        ):
            raise DrFailoverProofError("DR failover proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_current_epoch:
                t_map = self._topologies.get(expected_tenant_id)
                topo = None if t_map is None else t_map.get(topology_id)
                if (
                    topo is None
                    or topo.dr_epoch != int(new_dr_epoch)
                    or topo.primary_region != new_primary
                ):
                    raise DrFailoverProofError(
                        "DR failover proof has been superseded by a newer failover epoch or primary."
                    )
                w_rec = self._witnesses.get(expected_tenant_id, {}).get(new_primary)
                if (
                    w_rec is None
                    or w_rec.active_epoch <= w_rec.revoked_up_to_epoch
                    or now_ms >= w_rec.expires_at_ms
                ):
                    raise DrFailoverProofError(
                        f"Active primary witness '{new_primary}' is revoked, unprovisioned, or expired."
                    )

            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise DrFailoverProofError("Replay blocked: DR failover proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq = min(self._consumed_proof_seqs)
                    del self._consumed_proof_seqs[evicted_seq]
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "CommittedReplicationBatch",
    "CrossRegionDisasterRecoveryGuard",
    "DR_FAILOVER_PROOF_PURPOSE",
    "DR_SPLIT_HORIZON_RECOVERY_ACTION",
    "DisasterRecoveryError",
    "DrFailoverProofError",
    "DrTopologyState",
    "GENESIS_BATCH_HASH",
    "LaggingStandbyPromotionError",
    "QuorumFailoverVerdict",
    "RegionWitnessHandle",
    "SplitHorizonDivergenceError",
    "StalePrimaryFencedError",
    "compute_checkpoint_metadata_sha256",
    "compute_replication_batch_hash",
]
