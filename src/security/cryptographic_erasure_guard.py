"""Phase 21 (North Star 12.0): Verifiable Cryptographic Erasure, Key-Shredding & Anti-Resurrection Guard.

Defeats incomplete Right-to-Be-Forgotten deletion (GDPR Art. 17 / CCPA), plaintext subject-ID leakage in
deletion audit logs, and post-erasure Zombie Resurrection (stale workers, retry queues, or backup replays
re-ingesting or decrypting a shredded subject's records):
1. Per-Subject Blinded Ephemeral DEK Wrapping & Encrypt-then-MAC Retention (`seal_subject_record`, `open_subject_record`):
   - Normalizes and HMAC-blinds `subject_id` under an isolated per-tenant HKDF blinding subkey so raw
     `subject_id` NEVER enters memory dicts, exception messages, or `TamperEvidentAuditLog`!
   - Holds a mutable `bytearray(32)` Data-Encryption Key (`subject_dek`) per `(tenant_id, blinded_subject_id,
     key_generation)` exclusively in volatile RAM, encrypting canonical type-tagged records with an RFC 5869
     `HKDF-SHA512` counter-mode stream + domain-separated `HMAC-SHA512` Encrypt-then-MAC (`cek1` envelope).
   - Re-scans decrypted payloads on `open_subject_record` against late-registered `register_sensitive_value` secrets!
2. In-Place Key Zeroization & RFC 6962 Tombstone Transparency Certificates (`execute_subject_erasure`):
   - Overwrites every byte of the subject's `bytearray` DEK in place (`0x00`), purges retained ciphertexts,
     appends an immutable tombstone leaf to the per-tenant RFC 6962 (`0x00`/`0x01`) Tombstone Transparency Tree
     (hydrated from `CRYPTO_ERASURE_SHREDDED` audit entries on cold start!), and issues a single-use
     `security:crypto-erasure-v1` Certificate of Destruction with exact `(leaf_index, total_leaves)` geometry!
3. Anti-Resurrection Zombie Barrier & Generation-Ratcheted Shamir Re-Onboarding (`authorize_subject_reonboarding`):
   - Blocks post-shred `open_subject_record` (`ShreddedDataUnrecoverableError`) AND post-shred `seal_subject_record`
     (`PostErasureResurrectionBlockedError`) unless authorized by a two-phase `(k, n)` Shamir break-glass quorum
     receipt (`CRYPTO_ERASURE_REONBOARD_ACTION`) that ratchets `key_generation = tombstoned_up_to_generation + 1`,
     keeping all pre-erasure `cek1` ciphertexts permanently undecryptable forever!
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import html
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
from src.security.crypto_agility import (
    CryptoAgileKeyRing,
    CryptoAgilityError,
    KeyLifecycleError,
    KeyState,
    hkdf_extract_and_expand,
)
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


CRYPTO_ERASURE_PROOF_PURPOSE = "security:crypto-erasure-v1"
CRYPTO_ERASURE_REONBOARD_ACTION = "crypto_erasure:subject_reonboard_v1"

MAX_TRACKED_TENANTS = 256
MAX_ACTIVE_SUBJECTS_PER_TENANT = 4_096
MAX_RECORDS_PER_SUBJECT = 256
MAX_RECORD_CHARS = 32_768

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_KEY_NORM_RE = re.compile(r"[^a-z0-9]")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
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


class CryptographicErasureError(PermissionError):
    """Base fail-closed exception for verifiable cryptographic erasure & anti-resurrection."""


class ShreddedDataUnrecoverableError(CryptographicErasureError):
    """Raised when attempting to decrypt or read a `cek1` record whose subject DEK was cryptographically shredded."""


class PostErasureResurrectionBlockedError(CryptographicErasureError):
    """Raised when a lagging worker or replay attempts to write data for a tombstoned erased subject."""


class CryptoErasureProofError(CryptographicErasureError):
    """Raised when a `security:crypto-erasure-v1` Certificate of Destruction fails Merkle/ledger verification."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_tenant_id(tenant_id: object, label: str = "expected_tenant_id") -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return tenant_id


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _normalize_subject_id(subject_id: object) -> str:
    if not isinstance(subject_id, str):
        raise ValueError("subject_id must be a string.")
    stripped = subject_id.strip()
    if not stripped or stripped != subject_id or len(stripped) > 128:
        raise ValueError("subject_id must be a non-empty unpadded string <= 128 chars.")
    for ch in stripped:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or unicodedata.category(ch) in ("Cf", "Cs", "Cc"):
            raise ValueError("subject_id contains forbidden control, format, or surrogate characters.")
    stripped.encode("utf-8")
    return unicodedata.normalize("NFKC", stripped).casefold()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(token: str) -> bytes:
    if not isinstance(token, str) or not token or "=" in token:
        raise CryptographicErasureError("Non-canonical or padded base64url segment rejected.")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise CryptographicErasureError("Invalid character in base64url segment.")
    rem = len(token) % 4
    if rem == 1:
        raise CryptographicErasureError("Impossible base64url segment length.")
    pad = "=" * ((4 - rem) % 4)
    try:
        decoded = base64.urlsafe_b64decode((token + pad).encode("ascii"))
    except Exception as exc:
        raise CryptographicErasureError("Malformed base64url encoding.") from exc
    if _b64url_encode(decoded) != token:
        raise CryptographicErasureError("Non-canonical base64url trailing bits rejected.")
    return decoded


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise CryptographicErasureError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _unquote_and_unescape_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(cur))
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_cf_and_nfkc(text: str) -> str:
    cleaned = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", cleaned)


def _decode_possible_b64_blobs(blob: str) -> tuple[list[str], list[bytes]]:
    texts: list[str] = []
    raw_chunks: list[bytes] = []
    for m in _B64_TOKEN_RE.finditer(blob):
        tok = m.group(0).replace("-", "+").replace("_", "/")
        for offset in (0, 1, 2, 3):
            sub = tok[offset:]
            if len(sub) < 8:
                continue
            rem = len(sub) % 4
            if rem == 1:
                sub = sub[:-1]
            elif rem in (2, 3):
                sub = sub + ("=" * (4 - rem))
            try:
                raw = base64.b64decode(sub.encode("ascii"), validate=False)
            except Exception:
                continue
            if not raw:
                continue
            raw_chunks.append(raw)
            txt = raw.decode("utf-8", errors="ignore")
            if txt:
                texts.append(txt)
    return texts, raw_chunks


def _probe_text_for_secrets_and_worms(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    if not text:
        return
    unquoted = _unquote_and_unescape_fixed_point(text)
    nfkc_view = _strip_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    hex_collapsed = _NON_HEX_RE.sub("", nfkc_view.lower())
    b64_collapsed = _NON_B64_RE.sub("", unquoted)

    views = [text, unquoted, nfkc_view, compact_view, no_ws_view]
    raw_b64_blobs: list[bytes] = []
    if 12 <= len(hex_collapsed) <= 65_536:
        for nibble_shift in (0, 1):
            sliced = hex_collapsed[nibble_shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 12:
                try:
                    raw_hx = bytes.fromhex(sliced[:even_len])
                    raw_b64_blobs.append(raw_hx)
                    hx_txt = raw_hx.decode("utf-8", errors="ignore")
                    if hx_txt:
                        clean_hx = _strip_cf_and_nfkc(_unquote_and_unescape_fixed_point(hx_txt))
                        views.append(clean_hx)
                        views.append(_WS_RE.sub("", clean_hx))
                except ValueError:
                    pass

    if len(b64_collapsed) >= 8:
        step = 4_096
        win = 8_192
        limit = min(len(b64_collapsed), 131_072)
        for start in range(0, limit, step):
            chunk = b64_collapsed[start : start + win]
            decs, raws = _decode_possible_b64_blobs(chunk)
            raw_b64_blobs.extend(raws)
            for dec in decs:
                views.append(dec)
                clean_dec = _strip_cf_and_nfkc(_unquote_and_unescape_fixed_point(dec))
                views.append(clean_dec)
                views.append(_WS_RE.sub("", clean_dec))

    for idx, v in enumerate(views):
        if idx < 4:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise CryptographicErasureError(f"Prompt-injection worm blocked in {context_label}.")
        elif idx >= 5:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise CryptographicErasureError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise CryptographicErasureError(f"High-confidence credential exfiltration blocked in {context_label}.")
        for sec in registered_secrets:
            if sec and (sec in v or _WS_RE.sub("", sec) in v):
                raise CryptographicErasureError(f"Registered runtime secret blocked in {context_label}.")

    if raw_b64_blobs and registered_secrets:
        sec_bytes_list = [sec.encode("utf-8") for sec in registered_secrets if sec]
        for raw_blob in raw_b64_blobs:
            for sb in sec_bytes_list:
                if sb in raw_blob:
                    raise CryptographicErasureError(f"Encoded runtime secret blocked in {context_label}.")


def _scan_erasure_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    for bucket in buckets:
        items = [s for s in bucket if isinstance(s, str) and s]
        if not items:
            continue
        for item in items:
            _probe_text_for_secrets_and_worms(
                item,
                registered_secrets=registered_secrets,
                context_label=context_label,
            )
        if len(items) > 1:
            rev_items = list(reversed(items))
            sort_items = sorted(items)
            for ordering in (items, rev_items, sort_items):
                for sep in (" ", ""):
                    _probe_text_for_secrets_and_worms(
                        sep.join(ordering),
                        registered_secrets=registered_secrets,
                        context_label=context_label,
                    )


def _freeze_and_validate_record(
    value: object,
    *,
    expected_tenant_id: str,
    key_bucket: list[str],
    val_bucket: list[str],
    kv_bucket: list[str],
    char_counter: list[int],
    depth: int = 0,
) -> object:
    if depth > 20:
        raise CryptographicErasureError("Subject record exceeds maximum nesting depth (20).")
    if value is None or isinstance(value, bool):
        return value
    if _is_strict_int(value):
        if abs(int(value)) > (1 << 127):
            raise CryptographicErasureError("Integer magnitude exceeds 127-bit limit.")
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise CryptographicErasureError("NaN/Infinity forbidden in subject record.")
        return 0.0 if value == 0.0 else float(value)
    if isinstance(value, str):
        for ch in value:
            code = ord(ch)
            if (code < 0x20 and ch not in ("\n", "\t")) or code == 0x7F:
                raise CryptographicErasureError("Forbidden ASCII control character in subject record.")
            if unicodedata.category(ch) in ("Cf", "Cs"):
                raise CryptographicErasureError("Forbidden Unicode format/surrogate character in subject record.")
        value.encode("utf-8")
        char_counter[0] += len(value)
        if char_counter[0] > MAX_RECORD_CHARS:
            raise CryptographicErasureError(f"Subject record exceeds {MAX_RECORD_CHARS} characters.")
        val_bucket.append(value)
        return value
    if isinstance(value, Mapping):
        if len(value) > 128:
            raise CryptographicErasureError("Subject record mapping exceeds 128 keys.")
        frozen: dict[str, object] = {}
        for k in sorted(value.keys(), key=lambda x: str(x)):
            if not isinstance(k, str) or not k or len(k) > 128:
                raise CryptographicErasureError("Record keys must be non-empty strings <= 128 chars.")
            if k in ("__proto__", "constructor", "prototype") or (k.startswith("__") and k.endswith("__")):
                raise CryptographicErasureError(f"Forbidden prototype/dunder key '{k}' in record.")
            for ch in k:
                if ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) in ("Cf", "Cs"):
                    raise CryptographicErasureError("Forbidden control/format character in record key.")
            char_counter[0] += len(k)
            if char_counter[0] > MAX_RECORD_CHARS:
                raise CryptographicErasureError(f"Subject record exceeds {MAX_RECORD_CHARS} characters.")
            raw_v = value[k]
            norm_k = _KEY_NORM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES or norm_k.endswith(("tenantid", "tenant")):
                if not isinstance(raw_v, str) or not hmac.compare_digest(
                    raw_v.encode("utf-8"), expected_tenant_id.encode("utf-8")
                ):
                    raise CryptographicErasureError(
                        f"Cross-tenant or non-string tenant alias '{k}' rejected in subject record."
                    )
            key_bucket.append(k)
            kv_bucket.append(k)
            if isinstance(raw_v, str):
                kv_bucket.append(raw_v)
            frozen[k] = _freeze_and_validate_record(
                raw_v,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        if len(value) > 256:
            raise CryptographicErasureError("Subject record sequence exceeds 256 items.")
        return tuple(
            _freeze_and_validate_record(
                item,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            for item in value
        )
    raise TypeError(f"Unsupported value type '{type(value).__name__}' in subject record.")


def _thaw_for_json(value: object) -> object:
    if isinstance(value, Mapping):
        return {str(k): _thaw_for_json(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw_for_json(v) for v in value]
    return value


def _xor_hkdf_stream(*, dek: bytes, salt: bytes, aad: bytes, data: bytes) -> bytes:
    """XOR `data` with 64-byte RFC 5869 `HKDF-SHA512` counter blocks derived from `(dek, salt, aad)`."""
    prk = hmac.new(salt, dek, hashlib.sha512).digest()
    out = bytearray(len(data))
    offset = 0
    block_idx = 0
    while offset < len(data):
        block_key = hmac.new(
            prk,
            b"vsk-cek1-stream-v1|" + aad + f"|blk={block_idx}".encode("ascii"),
            hashlib.sha512,
        ).digest()
        take = min(64, len(data) - offset)
        for i in range(take):
            out[offset + i] = data[offset + i] ^ block_key[i]
        offset += take
        block_idx += 1
    return bytes(out)


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _rfc6962_tombstone_leaf_hash(
    *,
    leaf_index: int,
    tenant_id: str,
    blinded_subject_id: str,
    tombstoned_up_to_generation: int,
    erased_records_count: int,
    shredded_at_ms: int,
) -> bytes:
    payload = (
        f"vsk-erasure-tombstone-v1|{tenant_id}|idx={leaf_index}|subj={blinded_subject_id}|"
        f"gen={tombstoned_up_to_generation}|cnt={erased_records_count}|ts={shredded_at_ms}"
    ).encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).digest()


def _rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _build_rfc6962_root_and_proof(
    leaves: Sequence[bytes],
    target_index: int | None,
) -> tuple[str, tuple[tuple[str, str], ...]]:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"vsk-erasure-empty-tree-v1").hexdigest(), ()

    def _rec(lo: int, hi: int, tgt: int | None) -> tuple[bytes, list[tuple[str, str]]]:
        count = hi - lo
        if count == 1:
            return leaves[lo], []
        split = _largest_power_of_two_less_than(count)
        mid = lo + split
        if tgt is None:
            l_h, _ = _rec(lo, mid, None)
            r_h, _ = _rec(mid, hi, None)
            return _rfc6962_node_hash(l_h, r_h), []
        if tgt < mid:
            l_h, path = _rec(lo, mid, tgt)
            r_h, _ = _rec(mid, hi, None)
            path.append(("R", r_h.hex()))
            return _rfc6962_node_hash(l_h, r_h), path
        l_h, _ = _rec(lo, mid, None)
        r_h, path = _rec(mid, hi, tgt)
        path.append(("L", l_h.hex()))
        return _rfc6962_node_hash(l_h, r_h), path

    root_b, proof_l = _rec(0, n, target_index)
    return root_b.hex(), tuple(proof_l)


def _expected_rfc6962_sides(leaf_index: int, total_leaves: int) -> tuple[str, ...]:
    if leaf_index < 0 or total_leaves <= 0 or leaf_index >= total_leaves:
        return ()
    sides: list[str] = []
    lo = 0
    hi = total_leaves
    while (hi - lo) > 1:
        split = _largest_power_of_two_less_than(hi - lo)
        mid = lo + split
        if leaf_index < mid:
            sides.append("R")
            hi = mid
        else:
            sides.append("L")
            lo = mid
    return tuple(reversed(sides))


def verify_tombstone_merkle_inclusion(
    *,
    leaf_index: int,
    total_leaves: int,
    tenant_id: str,
    blinded_subject_id: str,
    tombstoned_up_to_generation: int,
    erased_records_count: int,
    shredded_at_ms: int,
    audit_path: Sequence[tuple[str, str]],
    expected_root_hex: str,
) -> bool:
    """Verify RFC 6962 `0x00`/`0x01` tombstone Merkle inclusion with exact `(leaf_index, total_leaves)` geometry."""
    if (
        not _is_strict_int(leaf_index)
        or not _is_strict_int(total_leaves)
        or leaf_index < 0
        or total_leaves <= 0
        or leaf_index >= total_leaves
        or not _is_hex64(expected_root_hex)
        or isinstance(audit_path, (str, bytes))
    ):
        return False
    expected_sides = _expected_rfc6962_sides(leaf_index, total_leaves)
    if len(audit_path) != len(expected_sides):
        return False
    acc = _rfc6962_tombstone_leaf_hash(
        leaf_index=leaf_index,
        tenant_id=tenant_id,
        blinded_subject_id=blinded_subject_id,
        tombstoned_up_to_generation=tombstoned_up_to_generation,
        erased_records_count=erased_records_count,
        shredded_at_ms=shredded_at_ms,
    )
    for (side, sib_hex), exp_side in zip(audit_path, expected_sides):
        if side != exp_side or not _is_hex64(sib_hex):
            return False
        sib = bytes.fromhex(sib_hex)
        acc = _rfc6962_node_hash(acc, sib) if side == "R" else _rfc6962_node_hash(sib, acc)
    return hmac.compare_digest(acc.hex(), expected_root_hex)


@dataclass(frozen=True)
class SealedSubjectRecord:
    """Encrypted per-subject `cek1` retention envelope."""

    tenant_id: str
    blinded_subject_id: str
    record_id: str
    key_generation: int
    sealed_cek_envelope: str
    sealed_at_ms: int
    audit_seq: int


@dataclass(frozen=True)
class SubjectErasureCertificate:
    """Cryptographic Certificate of Destruction & RFC 6962 Tombstone Inclusion Proof."""

    tenant_id: str
    blinded_subject_id: str
    tombstoned_up_to_generation: int
    erased_records_count: int
    dek_zeroized: bool
    tombstone_leaf_index: int
    tombstone_tree_size: int
    tombstone_merkle_root: str
    tombstone_audit_path: tuple[tuple[str, str], ...]
    shredded_at_ms: int
    audit_seq: int
    sealed_erasure_proof: str


@dataclass
class _SubjectKeySlot:
    key_generation: int
    dek_buffer: bytearray
    zeroized: bool
    records: dict[str, str]


@dataclass(frozen=True)
class _TombstoneLeafMeta:
    leaf_index: int
    blinded_subject_id: str
    tombstoned_up_to_generation: int
    erased_records_count: int
    shredded_at_ms: int


class CryptographicErasureLifecycleGuard:
    """Enforces per-subject DEK wrapping, in-place key zeroization, RFC 6962 tombstones & anti-resurrection."""

    OP_COST_MICROS = 35

    def __init__(
        self,
        *,
        erasure_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], int | float] | None = None,
    ) -> None:
        if not isinstance(erasure_root_secret, (bytes, bytearray)) or len(erasure_root_secret) < 64:
            raise ValueError("erasure_root_secret must be at least 64 random bytes.")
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
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")

        self._root_secret = bytes(erasure_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._clock = clock

        self._lock = threading.Lock()
        self._last_ms = 0
        self._registered_secrets: set[str] = set()
        self._active_slots: dict[str, dict[str, _SubjectKeySlot]] = {}
        self._tombstoned_generations: dict[str, dict[str, int]] = {}
        self._reonboarded_generations: dict[str, dict[str, int]] = {}
        self._max_seen_generations: dict[str, dict[str, int]] = {}
        self._tombstone_leaves: dict[str, list[_TombstoneLeafMeta]] = {}
        self._hydrated_tenants: set[str] = set()
        self._consumed_proof_seqs: dict[int, int] = {}
        self._evicted_proof_seq_watermark = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _ensure_active_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicErasureLifecycleGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise CryptographicErasureError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise CryptographicErasureError("Clock returned negative integer timestamp.")
                now_ms = int(raw) if int(raw) >= 100_000_000_000 else int(raw) * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise CryptographicErasureError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    def blind_subject_id(self, *, tenant_id: str, subject_id: str) -> str:
        """Compute epoch-invariant per-tenant HKDF-HMAC blinded subject commitment (zero raw subject logging)."""
        _validate_tenant_id(tenant_id, "tenant_id")
        norm_subj = _normalize_subject_id(subject_id)
        blind_subkey = hkdf_extract_and_expand(
            ikm=self._root_secret,
            salt=hashlib.sha512(f"vsk-erasure-blind-salt-v1|{tenant_id}".encode("utf-8")).digest(),
            info=f"vsk-erasure-blind-key-v1|{tenant_id}".encode("utf-8"),
            length=32,
            hash_name="sha512",
        )
        return hmac.new(blind_subkey, norm_subj.encode("utf-8"), hashlib.sha256).hexdigest()

    def tombstoned_generation_for_blinded_subject(
        self,
        *,
        tenant_id: str,
        blinded_subject_id: str,
    ) -> int:
        """Return live ledger-hydrated tombstoned generation floor (`0` if unshredded) for `blinded_subject_id`."""
        _validate_tenant_id(tenant_id, "tenant_id")
        if not _is_hex64(blinded_subject_id):
            raise ValueError("blinded_subject_id must be canonical 64-character lowercase SHA-256 hex.")
        with self._lock:
            self._hydrate_tombstones_from_ledger_locked(tenant_id)
            return int(self._tombstoned_generations.get(tenant_id, {}).get(blinded_subject_id, 0))

    def subject_generation_bounds_for_blinded_subject(
        self,
        *,
        tenant_id: str,
        blinded_subject_id: str,
    ) -> tuple[int, int]:
        """Return `(tombstoned_up_to_gen, max_authorized_gen)` for `blinded_subject_id` (defeating future-gen inflation)."""
        _validate_tenant_id(tenant_id, "tenant_id")
        if not _is_hex64(blinded_subject_id):
            raise ValueError("blinded_subject_id must be canonical 64-character lowercase SHA-256 hex.")
        with self._lock:
            self._hydrate_tombstones_from_ledger_locked(tenant_id)
            tomb_gen = int(self._tombstoned_generations.get(tenant_id, {}).get(blinded_subject_id, 0))
            reonb_gen = int(self._reonboarded_generations.get(tenant_id, {}).get(blinded_subject_id, 0))
            seen_gen = int(self._max_seen_generations.get(tenant_id, {}).get(blinded_subject_id, 0))
            slot = self._active_slots.get(tenant_id, {}).get(blinded_subject_id)
            slot_gen = 0 if slot is None else int(slot.key_generation)
            max_valid_gen = max(1, tomb_gen, reonb_gen, seen_gen, slot_gen)
            return tomb_gen, max_valid_gen

    def _hydrate_tombstones_from_ledger_locked(self, tenant_id: str) -> None:
        """Fail-closed cold-start hydration of tombstones, re-onboardings, max generations & RFC 6962 tree."""
        if tenant_id in self._hydrated_tenants:
            return
        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise CryptographicErasureError(f"Audit ledger tamper detected during tombstone hydration: {exc}") from exc

        t_floors = self._tombstoned_generations.setdefault(tenant_id, {})
        r_floors = self._reonboarded_generations.setdefault(tenant_id, {})
        m_floors = self._max_seen_generations.setdefault(tenant_id, {})
        leaves = self._tombstone_leaves.setdefault(tenant_id, [])

        for entry in entries:
            if entry.tenant_id != tenant_id or entry.action not in (
                "SUBJECT_RECORD_SEALED",
                "CRYPTO_ERASURE_SHREDDED",
                "CRYPTO_ERASURE_SUBJECT_REONBOARDED",
            ):
                continue
            try:
                _precheck_json_nesting_depth(entry.details_json, 16)
                det = json.loads(entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, CryptographicErasureError, ValueError) as exc:
                raise CryptographicErasureError(
                    f"Corrupted {entry.action} ledger entry at seq={entry.seq}: {exc}"
                ) from exc
            if not isinstance(det, dict):
                raise CryptographicErasureError(f"Non-object {entry.action} ledger details at seq={entry.seq}.")

            b_subj = det.get("blinded_subject_id")
            if not _is_hex64(b_subj):
                raise CryptographicErasureError(f"Invalid blinded_subject_id in {entry.action} at seq={entry.seq}.")
            b_str = str(b_subj)

            if entry.action == "SUBJECT_RECORD_SEALED":
                k_gen = det.get("key_generation")
                if not _is_strict_int(k_gen) or int(k_gen) <= 0:
                    raise CryptographicErasureError(f"Invalid key_generation in SUBJECT_RECORD_SEALED seq={entry.seq}.")
                if int(k_gen) > m_floors.get(b_str, 0):
                    m_floors[b_str] = int(k_gen)
            elif entry.action == "CRYPTO_ERASURE_SHREDDED":
                gen = det.get("tombstoned_up_to_generation")
                cnt = det.get("erased_records_count")
                ts_ms = det.get("shredded_at_ms")
                l_idx = det.get("tombstone_leaf_index")
                if (
                    not _is_strict_int(gen)
                    or int(gen) <= 0
                    or not _is_strict_int(cnt)
                    or int(cnt) < 0
                    or not _is_strict_int(ts_ms)
                    or int(ts_ms) <= 0
                    or not _is_strict_int(l_idx)
                    or int(l_idx) != len(leaves)
                ):
                    raise CryptographicErasureError(
                        f"Corrupted or out-of-order CRYPTO_ERASURE_SHREDDED ledger entry at seq={entry.seq}."
                    )
                prev_f = t_floors.get(b_str, 0)
                if int(gen) > prev_f:
                    t_floors[b_str] = int(gen)
                if int(gen) > m_floors.get(b_str, 0):
                    m_floors[b_str] = int(gen)
                if r_floors.get(b_str, 0) <= t_floors.get(b_str, 0):
                    r_floors.pop(b_str, None)
                leaves.append(
                    _TombstoneLeafMeta(
                        leaf_index=int(l_idx),
                        blinded_subject_id=b_str,
                        tombstoned_up_to_generation=int(gen),
                        erased_records_count=int(cnt),
                        shredded_at_ms=int(ts_ms),
                    )
                )
            else:
                new_gen = det.get("new_key_generation")
                prev_tomb_det = det.get("permanently_tombstoned_up_to_generation")
                cur_tomb = t_floors.get(b_str, 0)
                if (
                    not _is_strict_int(new_gen)
                    or not _is_strict_int(prev_tomb_det)
                    or int(prev_tomb_det) != cur_tomb
                    or int(new_gen) <= cur_tomb
                ):
                    raise CryptographicErasureError(
                        f"Invalid CRYPTO_ERASURE_SUBJECT_REONBOARDED generation floor at seq={entry.seq}."
                    )
                r_floors[b_str] = int(new_gen)
                if int(new_gen) > m_floors.get(b_str, 0):
                    m_floors[b_str] = int(new_gen)

        self._hydrated_tenants.add(tenant_id)

    def seal_subject_record(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        subject_id: str,
        record_id: str,
        payload: Mapping[str, object],
    ) -> SealedSubjectRecord:
        """Encrypt `payload` under `subject_id`'s volatile DEK while enforcing anti-resurrection tombstone barriers."""
        _validate_tenant_id(expected_tenant_id)
        norm_subj = _normalize_subject_id(subject_id)
        _validate_id(record_id, "record_id")
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a Mapping.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="erasure:write",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            key_b: list[str] = []
            val_b: list[str] = []
            kv_b: list[str] = []
            frozen_payload = _freeze_and_validate_record(
                payload,
                expected_tenant_id=claims.tenant_id,
                key_bucket=key_b,
                val_bucket=val_b,
                kv_bucket=kv_b,
                char_counter=[0],
            )
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_erasure_buckets(
                ([claims.subject, subject_id, norm_subj, record_id], key_b, val_b, kv_b),
                registered_secrets=secrets_snap,
                context_label="subject record seal",
            )
            blinded_subj = self.blind_subject_id(tenant_id=claims.tenant_id, subject_id=subject_id)
            plaintext_bytes = json.dumps(
                _thaw_for_json(frozen_payload),
                separators=(",", ":"),
                sort_keys=True,
                allow_nan=False,
            ).encode("utf-8")

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                if claims.tenant_id not in self._hydrated_tenants and len(self._hydrated_tenants) >= MAX_TRACKED_TENANTS:
                    raise CryptographicErasureError("Maximum tracked tenants reached.")
                self._hydrate_tombstones_from_ledger_locked(claims.tenant_id)

                tomb_gen = self._tombstoned_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                allowed_reonboard_gen = self._reonboarded_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                if tomb_gen > 0 and allowed_reonboard_gen <= tomb_gen:
                    self._record_anomaly(claims.tenant_id, f"post_erasure_resurrection_blocked:{blinded_subj[:16]}")
                    raise PostErasureResurrectionBlockedError(
                        "Post-erasure zombie resurrection blocked: subject was cryptographically shredded and "
                        "tombstoned; Shamir break-glass re-onboarding required!"
                    )

                s_map = self._active_slots.setdefault(claims.tenant_id, {})
                slot = s_map.get(blinded_subj)
                if slot is None or slot.zeroized:
                    if len(s_map) >= MAX_ACTIVE_SUBJECTS_PER_TENANT and blinded_subj not in s_map:
                        raise CryptographicErasureError("Per-tenant active subject quota reached.")
                    target_gen = allowed_reonboard_gen if allowed_reonboard_gen > tomb_gen else 1
                    slot = _SubjectKeySlot(
                        key_generation=target_gen,
                        dek_buffer=bytearray(secrets.token_bytes(32)),
                        zeroized=False,
                        records={},
                    )
                    s_map[blinded_subj] = slot

                m_map = self._max_seen_generations.setdefault(claims.tenant_id, {})
                if slot.key_generation > m_map.get(blinded_subj, 0):
                    m_map[blinded_subj] = slot.key_generation

                if record_id not in slot.records and len(slot.records) >= MAX_RECORDS_PER_SUBJECT:
                    raise CryptographicErasureError(f"Per-subject record quota ({MAX_RECORDS_PER_SUBJECT}) reached.")

                nonce_bytes = secrets.token_bytes(16)
                header_doc = {
                    "blinded_subject_id": blinded_subject_id if (blinded_subject_id := blinded_subj) else "",
                    "key_generation": slot.key_generation,
                    "nonce_hex": nonce_bytes.hex(),
                    "record_id": record_id,
                    "sealed_at_ms": now_ms,
                    "tenant_id": claims.tenant_id,
                    "v": "cek1",
                }
                header_bytes = json.dumps(header_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                    "utf-8"
                )
                dek_bytes = bytes(slot.dek_buffer)
                ciphertext = _xor_hkdf_stream(
                    dek=dek_bytes,
                    salt=nonce_bytes,
                    aad=header_bytes,
                    data=plaintext_bytes,
                )
                mac_key = hkdf_extract_and_expand(
                    ikm=dek_bytes,
                    salt=nonce_bytes,
                    info=b"vsk-cek1-mac-key-v1|" + header_bytes,
                    length=64,
                    hash_name="sha512",
                )
                mac = hmac.new(mac_key, b"vsk-cek1-etm-v1|" + header_bytes + b"." + ciphertext, hashlib.sha512).digest()
                envelope = f"cek1.{_b64url_encode(header_bytes)}.{_b64url_encode(ciphertext)}.{_b64url_encode(mac)}"
                slot.records[record_id] = envelope
                key_gen = slot.key_generation

                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="SUBJECT_RECORD_SEALED",
                    details={
                        "blinded_subject_id": blinded_subj,
                        "key_generation": key_gen,
                        "record_id": record_id,
                        "sealed_at_ms": now_ms,
                    },
                )
            settle(self.OP_COST_MICROS)
            return SealedSubjectRecord(
                tenant_id=claims.tenant_id,
                blinded_subject_id=blinded_subj,
                record_id=record_id,
                key_generation=key_gen,
                sealed_cek_envelope=envelope,
                sealed_at_ms=now_ms,
                audit_seq=entry.seq,
            )

    def open_subject_record(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        subject_id: str,
        record_id: str,
        sealed_cek_envelope: str,
    ) -> Mapping[str, object]:
        """Authenticate, decrypt & re-scan a `cek1` record; raises `ShreddedDataUnrecoverableError` after erasure."""
        _validate_tenant_id(expected_tenant_id)
        norm_subj = _normalize_subject_id(subject_id)
        _validate_id(record_id, "record_id")
        if not isinstance(sealed_cek_envelope, str) or not sealed_cek_envelope or len(sealed_cek_envelope) > 131_072:
            raise CryptographicErasureError("sealed_cek_envelope must be a non-empty bounded string.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="erasure:read",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap0 = tuple(self._registered_secrets)
            _scan_erasure_buckets(
                ([claims.subject, subject_id, norm_subj, record_id],),
                registered_secrets=secrets_snap0,
                context_label="subject record open request",
            )
            parts = sealed_cek_envelope.split(".")
            if len(parts) != 4 or parts[0] != "cek1":
                raise CryptographicErasureError("Expected 4-segment 'cek1.<header>.<ct>.<mac>' envelope.")
            header_bytes = _b64url_decode(parts[1])
            ciphertext = _b64url_decode(parts[2])
            mac_bytes = _b64url_decode(parts[3])
            if len(mac_bytes) != 64:
                raise CryptographicErasureError("Invalid cek1 HMAC-SHA512 length.")

            try:
                header_str = header_bytes.decode("utf-8")
                _precheck_json_nesting_depth(header_str, 8)
                hdr = json.loads(header_str, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, UnicodeDecodeError, ValueError) as exc:
                raise CryptographicErasureError(f"Malformed cek1 header JSON: {exc}") from exc
            if not isinstance(hdr, dict) or hdr.get("v") != "cek1":
                raise CryptographicErasureError("Invalid cek1 version claim.")
            if hdr.get("tenant_id") != claims.tenant_id:
                raise CryptographicErasureError("Cross-tenant cek1 envelope rejected.")

            blinded_subj = self.blind_subject_id(tenant_id=claims.tenant_id, subject_id=subject_id)
            env_subj = hdr.get("blinded_subject_id")
            env_rec_id = hdr.get("record_id")
            env_gen = hdr.get("key_generation")
            nonce_hex = hdr.get("nonce_hex")
            if (
                not _is_hex64(env_subj)
                or not hmac.compare_digest(str(env_subj), blinded_subj)
                or env_rec_id != record_id
                or not _is_strict_int(env_gen)
                or int(env_gen) <= 0
                or not isinstance(nonce_hex, str)
                or len(nonce_hex) != 32
                or not all(c in _HEX_CHARS for c in nonce_hex)
            ):
                raise CryptographicErasureError("cek1 envelope subject, record_id, or generation header mismatch.")

            with self._lock:
                self._hydrate_tombstones_from_ledger_locked(claims.tenant_id)
                secrets_snap = tuple(self._registered_secrets)
                tomb_gen = self._tombstoned_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                if int(env_gen) <= tomb_gen:
                    raise ShreddedDataUnrecoverableError(
                        f"Cryptographic erasure enforced: subject DEK generation {env_gen} was irreversibly shredded!"
                    )
                slot = self._active_slots.get(claims.tenant_id, {}).get(blinded_subj)
                if slot is None or slot.zeroized or slot.key_generation != int(env_gen):
                    raise ShreddedDataUnrecoverableError(
                        "Subject DEK is zeroized or absent; ciphertext is permanently unrecoverable."
                    )
                dek_bytes = bytes(slot.dek_buffer)
                if dek_bytes == (b"\x00" * len(dek_bytes)):
                    raise ShreddedDataUnrecoverableError("Subject DEK buffer is zeroized.")

            nonce_bytes = bytes.fromhex(nonce_hex)
            mac_key = hkdf_extract_and_expand(
                ikm=dek_bytes,
                salt=nonce_bytes,
                info=b"vsk-cek1-mac-key-v1|" + header_bytes,
                length=64,
                hash_name="sha512",
            )
            expected_mac = hmac.new(
                mac_key, b"vsk-cek1-etm-v1|" + header_bytes + b"." + ciphertext, hashlib.sha512
            ).digest()
            if not hmac.compare_digest(mac_bytes, expected_mac):
                self._record_anomaly(claims.tenant_id, f"forged_cek1_ciphertext:{blinded_subj[:16]}")
                raise CryptographicErasureError("Forged or tampered cek1 ciphertext MAC rejected!")

            plaintext_bytes = _xor_hkdf_stream(
                dek=dek_bytes,
                salt=nonce_bytes,
                aad=header_bytes,
                data=ciphertext,
            )
            try:
                pt_str = plaintext_bytes.decode("utf-8")
                _precheck_json_nesting_depth(pt_str, 24)
                parsed = json.loads(pt_str, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, UnicodeDecodeError, ValueError) as exc:
                raise CryptographicErasureError(f"Corrupted cek1 plaintext payload: {exc}") from exc
            if not isinstance(parsed, dict):
                raise CryptographicErasureError("Decrypted cek1 record must be a JSON object.")

            # Re-scan decrypted record against late-registered runtime secrets before returning!
            key_b: list[str] = []
            val_b: list[str] = []
            kv_b: list[str] = []
            frozen = _freeze_and_validate_record(
                parsed,
                expected_tenant_id=claims.tenant_id,
                key_bucket=key_b,
                val_bucket=val_b,
                kv_bucket=kv_b,
                char_counter=[0],
            )
            _scan_erasure_buckets(
                (key_b, val_b, kv_b),
                registered_secrets=secrets_snap,
                context_label="decrypted subject record",
            )
            assert isinstance(frozen, Mapping)
            settle(self.OP_COST_MICROS)
            return frozen

    def execute_subject_erasure(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        subject_id: str,
    ) -> SubjectErasureCertificate:
        """Zeroize subject DEK in place, purge retained ciphertexts, and issue RFC 6962 Tombstone Certificate."""
        _validate_tenant_id(expected_tenant_id)
        norm_subj = _normalize_subject_id(subject_id)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="erasure:shred",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_erasure_buckets(
                ([claims.subject, subject_id, norm_subj],),
                registered_secrets=secrets_snap,
                context_label="subject erasure request",
            )
            blinded_subj = self.blind_subject_id(tenant_id=claims.tenant_id, subject_id=subject_id)

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                if claims.tenant_id not in self._hydrated_tenants and len(self._hydrated_tenants) >= MAX_TRACKED_TENANTS:
                    raise CryptographicErasureError("Maximum tracked tenants reached.")
                self._hydrate_tombstones_from_ledger_locked(claims.tenant_id)

                s_map = self._active_slots.setdefault(claims.tenant_id, {})
                slot = s_map.pop(blinded_subj, None)
                prev_tomb = self._tombstoned_generations.setdefault(claims.tenant_id, {}).get(blinded_subj, 0)
                prev_reonb = self._reonboarded_generations.setdefault(claims.tenant_id, {}).get(blinded_subj, 0)
                max_seen_gen = self._max_seen_generations.setdefault(claims.tenant_id, {}).get(blinded_subj, 0)

                if slot is not None:
                    # Zeroize mutable bytearray DEK in place before releasing reference!
                    for idx in range(len(slot.dek_buffer)):
                        slot.dek_buffer[idx] = 0
                    slot.zeroized = True
                    erased_cnt = len(slot.records)
                    slot.records.clear()
                    tomb_gen = max(prev_tomb, prev_reonb, max_seen_gen, slot.key_generation)
                else:
                    # Allow pre-emptive Right-to-Be-Forgotten tombstoning or post-restart generation tombstoning!
                    erased_cnt = 0
                    tomb_gen = max(prev_tomb, prev_reonb, max_seen_gen, 1)

                self._tombstoned_generations[claims.tenant_id][blinded_subj] = tomb_gen
                self._max_seen_generations[claims.tenant_id][blinded_subj] = tomb_gen
                self._reonboarded_generations[claims.tenant_id].pop(blinded_subj, None)

                leaves_meta = self._tombstone_leaves.setdefault(claims.tenant_id, [])
                leaf_idx = len(leaves_meta)
                new_leaf_meta = _TombstoneLeafMeta(
                    leaf_index=leaf_idx,
                    blinded_subject_id=blinded_subj,
                    tombstoned_up_to_generation=tomb_gen,
                    erased_records_count=erased_cnt,
                    shredded_at_ms=now_ms,
                )
                leaves_meta.append(new_leaf_meta)
                leaf_hashes = [
                    _rfc6962_tombstone_leaf_hash(
                        leaf_index=m.leaf_index,
                        tenant_id=claims.tenant_id,
                        blinded_subject_id=m.blinded_subject_id,
                        tombstoned_up_to_generation=m.tombstoned_up_to_generation,
                        erased_records_count=m.erased_records_count,
                        shredded_at_ms=m.shredded_at_ms,
                    )
                    for m in leaves_meta
                ]
                tree_size = len(leaf_hashes)
                merkle_root, audit_path = _build_rfc6962_root_and_proof(leaf_hashes, leaf_idx)
                serialized_path = [[side, sib] for side, sib in audit_path]

                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CRYPTO_ERASURE_SHREDDED",
                    details={
                        "blinded_subject_id": blinded_subj,
                        "dek_zeroized": True,
                        "erased_records_count": erased_cnt,
                        "proof_nonce": proof_nonce,
                        "shredded_at_ms": now_ms,
                        "tombstone_audit_path": serialized_path,
                        "tombstone_leaf_index": leaf_idx,
                        "tombstone_merkle_root": merkle_root,
                        "tombstone_tree_size": tree_size,
                        "tombstoned_up_to_generation": tomb_gen,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "blinded_subject_id": blinded_subj,
                    "dek_zeroized": True,
                    "erased_records_count": erased_cnt,
                    "proof_nonce": proof_nonce,
                    "shredded_at_ms": now_ms,
                    "tenant_id": claims.tenant_id,
                    "tombstone_audit_path": serialized_path,
                    "tombstone_leaf_index": leaf_idx,
                    "tombstone_merkle_root": merkle_root,
                    "tombstone_tree_size": tree_size,
                    "tombstoned_up_to_generation": tomb_gen,
                }
                sealed_proof = self._keyring.seal(
                    purpose=CRYPTO_ERASURE_PROOF_PURPOSE,
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                )

            settle(self.OP_COST_MICROS)
            return SubjectErasureCertificate(
                tenant_id=claims.tenant_id,
                blinded_subject_id=blinded_subj,
                tombstoned_up_to_generation=tomb_gen,
                erased_records_count=erased_cnt,
                dek_zeroized=True,
                tombstone_leaf_index=leaf_idx,
                tombstone_tree_size=tree_size,
                tombstone_merkle_root=merkle_root,
                tombstone_audit_path=audit_path,
                shredded_at_ms=now_ms,
                audit_seq=entry.seq,
                sealed_erasure_proof=sealed_proof,
            )

    def authorize_subject_reonboarding(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        subject_id: str,
        sealed_break_glass_receipt: str,
        min_threshold_k: int = 2,
    ) -> int:
        """Authorize fresh post-erasure generation (`max(tombstoned, max_seen) + 1`) via Shamir break-glass."""
        _validate_tenant_id(expected_tenant_id)
        norm_subj = _normalize_subject_id(subject_id)
        if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
            raise CryptographicErasureError("sealed_break_glass_receipt must be a non-empty string.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")
        if self._threshold is None:
            raise CryptographicErasureError("No ThresholdCustodyCeremonyBroker configured for subject re-onboarding.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="erasure:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_erasure_buckets(
                ([claims.subject, subject_id, norm_subj],),
                registered_secrets=secrets_snap,
                context_label="subject re-onboarding request",
            )
            blinded_subj = self.blind_subject_id(tenant_id=claims.tenant_id, subject_id=subject_id)
            with self._lock:
                self._hydrate_tombstones_from_ledger_locked(claims.tenant_id)
                tomb_gen = self._tombstoned_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                if tomb_gen <= 0:
                    raise CryptographicErasureError("Subject is not tombstoned; break-glass re-onboarding unnecessary.")
                cur_reonb = self._reonboarded_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                if cur_reonb > tomb_gen:
                    raise CryptographicErasureError("Subject is already re-onboarded at a post-tombstone generation.")
                max_seen_gen = self._max_seen_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                proposed_gen = max(tomb_gen, max_seen_gen) + 1

            bg_payload = {
                "blinded_subject_id": blinded_subj,
                "new_key_generation": proposed_gen,
                "previous_tombstone_generation": tomb_gen,
                "tenant_id": claims.tenant_id,
            }
            try:
                self._threshold.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=claims.tenant_id,
                    expected_action_name=CRYPTO_ERASURE_REONBOARD_ACTION,
                    expected_action_payload=bg_payload,
                    min_threshold_k=min_threshold_k,
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise PostErasureResurrectionBlockedError(
                    f"Invalid Shamir break-glass receipt for subject re-onboarding: {exc}"
                ) from exc

            with self._lock:
                tomb_gen2 = self._tombstoned_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                cur_reonb2 = self._reonboarded_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                max_seen2 = self._max_seen_generations.get(claims.tenant_id, {}).get(blinded_subj, 0)
                if tomb_gen2 != tomb_gen or cur_reonb2 > tomb_gen2 or max(tomb_gen2, max_seen2) + 1 != proposed_gen:
                    raise CryptographicErasureError("Concurrent erasure/re-onboarding drift; retry sequentially.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=CRYPTO_ERASURE_REONBOARD_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise PostErasureResurrectionBlockedError(
                        f"Shamir break-glass receipt replay blocked on subject re-onboarding: {exc}"
                    ) from exc

                self._reonboarded_generations.setdefault(claims.tenant_id, {})[blinded_subj] = proposed_gen
                self._max_seen_generations.setdefault(claims.tenant_id, {})[blinded_subj] = proposed_gen
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CRYPTO_ERASURE_SUBJECT_REONBOARDED",
                    details={
                        "blinded_subject_id": blinded_subj,
                        "new_key_generation": proposed_gen,
                        "permanently_tombstoned_up_to_generation": tomb_gen,
                    },
                )
            settle(self.OP_COST_MICROS)
            return proposed_gen

    def verify_crypto_erasure_proof(
        self,
        *,
        sealed_erasure_proof: str,
        expected_tenant_id: str,
        expected_subject_id: str | None = None,
        expected_blinded_subject_id: str | None = None,
        enforce_live_tombstone: bool = True,
        allow_post_erasure_reonboarded: bool = False,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify Certificate of Destruction, RFC 6962 tombstone inclusion geometry, ledger anchor & replay guard."""
        _validate_tenant_id(expected_tenant_id)
        computed_blind = (
            None
            if expected_subject_id is None
            else self.blind_subject_id(tenant_id=expected_tenant_id, subject_id=expected_subject_id)
        )
        if expected_blinded_subject_id is not None and not _is_hex64(expected_blinded_subject_id):
            raise ValueError("expected_blinded_subject_id must be 64-char lowercase SHA-256 hex.")
        if computed_blind is not None and expected_blinded_subject_id is not None:
            if not hmac.compare_digest(computed_blind, expected_blinded_subject_id):
                raise CryptoErasureProofError("expected_subject_id does not match expected_blinded_subject_id.")
        target_blind = computed_blind if computed_blind is not None else expected_blinded_subject_id
        if (
            not isinstance(enforce_live_tombstone, bool)
            or not isinstance(allow_post_erasure_reonboarded, bool)
            or not isinstance(consume_once, bool)
        ):
            raise TypeError("enforce_live_tombstone, allow_post_erasure_reonboarded, and consume_once must be bools.")
        if not isinstance(sealed_erasure_proof, str) or not sealed_erasure_proof or len(sealed_erasure_proof) > 32_768:
            raise CryptoErasureProofError("sealed_erasure_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_erasure_proof,
                expected_purpose=CRYPTO_ERASURE_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, CryptographicErasureError, UnicodeDecodeError, ValueError) as exc:
            raise CryptoErasureProofError(f"Invalid or forged cryptographic erasure proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise CryptoErasureProofError("Cryptographic erasure proof tenant_id mismatch.")
        blinded_subj = doc.get("blinded_subject_id")
        if not _is_hex64(blinded_subj):
            raise CryptoErasureProofError("Cryptographic erasure proof missing valid blinded_subject_id.")
        if target_blind is not None and not hmac.compare_digest(str(blinded_subj), target_blind):
            raise CryptoErasureProofError("Cryptographic erasure proof subject commitment mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        tomb_gen = doc.get("tombstoned_up_to_generation")
        erased_cnt = doc.get("erased_records_count")
        shredded_ms = doc.get("shredded_at_ms")
        leaf_idx = doc.get("tombstone_leaf_index")
        tree_sz = doc.get("tombstone_tree_size")
        m_root = doc.get("tombstone_merkle_root")
        raw_path = doc.get("tombstone_audit_path")
        if (
            doc.get("dek_zeroized") is not True
            or not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not _is_strict_int(tomb_gen)
            or int(tomb_gen) <= 0
            or not _is_strict_int(erased_cnt)
            or int(erased_cnt) < 0
            or not _is_strict_int(shredded_ms)
            or int(shredded_ms) <= 0
            or not _is_strict_int(leaf_idx)
            or not _is_strict_int(tree_sz)
            or not _is_hex64(m_root)
            or not isinstance(raw_path, list)
        ):
            raise CryptoErasureProofError("Cryptographic erasure proof missing required tombstone fields.")

        parsed_path: list[tuple[str, str]] = []
        for node in raw_path:
            if (
                not isinstance(node, list)
                or len(node) != 2
                or not isinstance(node[0], str)
                or not isinstance(node[1], str)
            ):
                raise CryptoErasureProofError("Malformed tombstone_audit_path entry in erasure proof.")
            parsed_path.append((node[0], node[1]))

        if not verify_tombstone_merkle_inclusion(
            leaf_index=int(leaf_idx),
            total_leaves=int(tree_sz),
            tenant_id=expected_tenant_id,
            blinded_subject_id=str(blinded_subj),
            tombstoned_up_to_generation=int(tomb_gen),
            erased_records_count=int(erased_cnt),
            shredded_at_ms=int(shredded_ms),
            audit_path=parsed_path,
            expected_root_hex=str(m_root),
        ):
            raise CryptoErasureProofError("RFC 6962 tombstone Merkle inclusion verification failed!")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise CryptoErasureProofError(f"Audit ledger tamper detected during erasure proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise CryptoErasureProofError("Erasure proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "CRYPTO_ERASURE_SHREDDED"
        ):
            raise CryptoErasureProofError("Erasure proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, CryptographicErasureError, ValueError) as exc:
            raise CryptoErasureProofError(f"Invalid anchored ledger details on erasure proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("blinded_subject_id") != blinded_subj
            or ledger_details.get("dek_zeroized") is not True
            or ledger_details.get("erased_records_count") != erased_cnt
            or ledger_details.get("shredded_at_ms") != shredded_ms
            or ledger_details.get("tombstoned_up_to_generation") != tomb_gen
            or ledger_details.get("tombstone_leaf_index") != leaf_idx
            or ledger_details.get("tombstone_tree_size") != tree_sz
            or ledger_details.get("tombstone_merkle_root") != m_root
            or ledger_details.get("tombstone_audit_path") != raw_path
        ):
            raise CryptoErasureProofError("Erasure proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            self._hydrate_tombstones_from_ledger_locked(expected_tenant_id)
            if enforce_live_tombstone:
                live_tomb = self._tombstoned_generations.get(expected_tenant_id, {}).get(str(blinded_subj), 0)
                if live_tomb < int(tomb_gen):
                    raise CryptoErasureProofError("Live tombstone watermark regression detected!")
                active_slot = self._active_slots.get(expected_tenant_id, {}).get(str(blinded_subj))
                if active_slot is not None and not active_slot.zeroized and active_slot.key_generation <= int(tomb_gen):
                    raise CryptoErasureProofError("Subject DEK at tombstoned generation is still live!")
                live_reonb = self._reonboarded_generations.get(expected_tenant_id, {}).get(str(blinded_subj), 0)
                if not allow_post_erasure_reonboarded and (
                    live_reonb > int(tomb_gen) or (active_slot is not None and not active_slot.zeroized)
                ):
                    raise CryptoErasureProofError(
                        "Stale pre-reonboarding erasure certificate rejected: subject was subsequently re-onboarded!"
                    )

            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise CryptoErasureProofError("Replay blocked: cryptographic erasure proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq = min(self._consumed_proof_seqs)
                    del self._consumed_proof_seqs[evicted_seq]
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "CRYPTO_ERASURE_PROOF_PURPOSE",
    "CRYPTO_ERASURE_REONBOARD_ACTION",
    "CryptoErasureProofError",
    "CryptographicErasureError",
    "CryptographicErasureLifecycleGuard",
    "PostErasureResurrectionBlockedError",
    "SealedSubjectRecord",
    "ShreddedDataUnrecoverableError",
    "SubjectErasureCertificate",
    "verify_tombstone_merkle_inclusion",
]
