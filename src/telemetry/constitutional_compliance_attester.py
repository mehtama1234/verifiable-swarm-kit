"""Phase 22 (North Star 13.0): Continuous Zero-Knowledge Constitutional Compliance & Blinded Posture Attester.

Proves live runtime compliance with enterprise & regulatory control matrices (EU AI Act, NIST AI RMF,
ISO/IEC 42001, SOC 2 Type II) directly from `TamperEvidentAuditLog` WITHOUT leaking tenant PII, raw
`details_json` payloads, prompts, tool arguments, or internal actor identities:
1. Monotonic Control Framework Policies (`ComplianceControlRequirement`, `ComplianceFrameworkPolicy`):
   - Maps each `control_id` to `required_audit_actions`, `forbidden_violation_actions`, `min_evidence_count`,
     and `max_evidence_age_ms`.
   - Enforces monotonic policy tightening (cannot drop controls, drop required/forbidden actions, lower
     `min_evidence_count`, or widen `max_evidence_age_ms` without two-phase `(k, n)` Shamir break-glass quorum
     `COMPLIANCE_POLICY_RELAXATION_ACTION`).
2. Zero-Float Blinded RFC 6962 Control-Evidence Merkle Bundle (`compile_compliance_attestation`):
   - Verifies full `TamperEvidentAuditLog` HMAC chain integrity first.
   - Evaluates live controls over `[now_ms - max_evidence_age_ms, now_ms]` in pure integer arithmetic.
   - Commits each satisfied control's ledger evidence into an HKDF-blinded RFC 6962 `0x00`/`0x01` Merkle tree
     (`evidence_merkle_root`) with selective-disclosure `ComplianceControlOpening`s (`O(log N)` inclusion proofs
     revealing ZERO raw `details_json`, actor names, or tenant identifiers).
   - Signs a canonical unpadded base64url `zkcomp1` external auditor bundle using an HKDF-isolated verifier key
     AND mints a single-use `telemetry:constitutional-compliance-v1` runtime proof.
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
import struct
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


COMPLIANCE_ATTESTATION_PROOF_PURPOSE = "telemetry:constitutional-compliance-v1"
COMPLIANCE_POLICY_RELAXATION_ACTION = "compliance:framework_relaxation_v1"

MAX_TRACKED_TENANTS = 256
MAX_FRAMEWORKS_PER_TENANT = 32
MAX_CONTROLS_PER_FRAMEWORK = 128
DEFAULT_MAX_PROOF_AGE_MS = 120_000

ZKCOMP1_MSS_TREE_CAPACITY = 32
ZKCOMP1_MSS_TREE_HEIGHT = 5
ZKCOMP1_PUBLIC_KEY_MAGIC = b"vsk-zkcomp1-mss-pub-root-v1|"  # 28B + 4B epoch + 32B root = 64B public key
ZKCOMP1_SIGNATURE_BYTES = 8 + (256 * 64) + (ZKCOMP1_MSS_TREE_HEIGHT * 32)

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_ACTION_RE = re.compile(r"^[A-Z0-9_]{3,64}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class ConstitutionalComplianceError(PermissionError):
    """Base fail-closed exception for continuous constitutional compliance attestation."""


class ComplianceControlUnsatisfiedError(ConstitutionalComplianceError):
    """Raised when required live audit evidence is missing/stale or a forbidden violation occurred in window."""


class CompliancePolicyRatchetError(ConstitutionalComplianceError):
    """Raised when an unapproved update attempts to weaken an existing compliance framework policy."""


class ComplianceAttestationProofError(ConstitutionalComplianceError):
    """Raised when a `telemetry:constitutional-compliance-v1` proof or `zkcomp1` bundle is forged, stale, or replayed."""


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


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(token: str) -> bytes:
    if not isinstance(token, str) or not token or "=" in token:
        raise ComplianceAttestationProofError("Non-canonical or padded base64url segment rejected.")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise ComplianceAttestationProofError("Invalid character in base64url segment.")
    rem = len(token) % 4
    if rem == 1:
        raise ComplianceAttestationProofError("Impossible base64url segment length.")
    pad = "=" * ((4 - rem) % 4)
    try:
        decoded = base64.urlsafe_b64decode((token + pad).encode("ascii"))
    except Exception as exc:
        raise ComplianceAttestationProofError("Malformed base64url encoding.") from exc
    if _b64url_encode(decoded) != token:
        raise ComplianceAttestationProofError("Non-canonical base64url trailing bits rejected.")
    return decoded


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ConstitutionalComplianceError(f"Duplicate JSON key '{k}' rejected.")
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
    cleaned = "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _strip_marks_cf_and_nfkc(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    cleaned = "".join(
        ch
        for ch in decomposed
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf") and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _decode_possible_b64_blobs(blob: str) -> tuple[list[str], list[bytes]]:
    out_txt: list[str] = []
    out_raw: list[bytes] = []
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
            out_raw.append(raw)
            txt = raw.decode("utf-8", errors="ignore")
            if txt:
                out_txt.append(txt)
    return out_txt, out_raw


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
    markless_view = _strip_marks_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    markless_no_ws = _WS_RE.sub("", markless_view)
    hex_collapsed = _NON_HEX_RE.sub("", markless_view.lower())
    b64_collapsed = _NON_B64_RE.sub("", unquoted)

    views = [text, unquoted, nfkc_view, markless_view, compact_view]
    raw_blobs: list[bytes] = []
    if 16 <= len(hex_collapsed) <= 65_536:
        for nibble_shift in (0, 1):
            sliced = hex_collapsed[nibble_shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 12:
                try:
                    raw_hx = bytes.fromhex(sliced[:even_len])
                    raw_blobs.append(raw_hx)
                    hx_txt = raw_hx.decode("utf-8", errors="ignore")
                    if hx_txt:
                        unq_hx = _unquote_and_unescape_fixed_point(hx_txt)
                        views.append(_strip_cf_and_nfkc(unq_hx))
                        views.append(_strip_marks_cf_and_nfkc(unq_hx))
                except ValueError:
                    pass

    if len(b64_collapsed) >= 8:
        step = 4_096
        win = 8_192
        limit = min(len(b64_collapsed), 131_072)
        for start in range(0, limit, step):
            chunk = b64_collapsed[start : start + win]
            dec_txts, dec_raws = _decode_possible_b64_blobs(chunk)
            raw_blobs.extend(dec_raws)
            for dec in dec_txts:
                unq_dec = _unquote_and_unescape_fixed_point(dec)
                views.append(dec)
                views.append(_strip_cf_and_nfkc(unq_dec))
                views.append(_strip_marks_cf_and_nfkc(unq_dec))

    sec_variants: list[tuple[str, str, bytes]] = [
        (sec, _WS_RE.sub("", sec), sec.encode("utf-8")) for sec in registered_secrets if sec
    ]
    for sec, sec_nows, _ in sec_variants:
        if sec_nows and len(sec_nows) >= 6 and (sec_nows in no_ws_view or sec_nows in markless_no_ws):
            raise ConstitutionalComplianceError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise ConstitutionalComplianceError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise ConstitutionalComplianceError(f"Prompt-injection worm blocked in {context_label}.")
        else:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise ConstitutionalComplianceError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise ConstitutionalComplianceError(f"High-confidence credential exfiltration blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        v_markless_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (
                len(sec_nows) >= 6 and (sec_nows in v_nows or sec_nows in v_markless_nows)
            ):
                raise ConstitutionalComplianceError(f"Registered runtime secret blocked in {context_label}.")


def _scan_compliance_buckets(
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


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _expected_rfc6962_audit_sides(leaf_index: int, total_leaves: int) -> tuple[str, ...]:
    if total_leaves <= 1:
        return ()
    sides_top_down: list[str] = []
    idx = leaf_index
    size = total_leaves
    while size > 1:
        k = _largest_power_of_two_less_than(size)
        if idx < k:
            sides_top_down.append("R")
            size = k
        else:
            sides_top_down.append("L")
            idx -= k
            size -= k
    sides_top_down.reverse()
    return tuple(sides_top_down)


def _rfc6962_blinded_control_leaf_hash(
    *,
    leaf_index: int,
    tenant_commitment: str,
    framework_id: str,
    control_id: str,
    matched_evidence_count: int,
    latest_audit_seq: int,
    blinded_evidence_mac_hex: str,
) -> str:
    doc = {
        "blinded_evidence_mac": blinded_evidence_mac_hex,
        "control_id": control_id,
        "framework_id": framework_id,
        "latest_audit_seq": int(latest_audit_seq),
        "leaf_index": int(leaf_index),
        "matched_evidence_count": int(matched_evidence_count),
        "schema": "vsk-zkcomp-control-leaf-v1",
        "tenant_commitment": tenant_commitment,
    }
    payload = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def _rfc6962_node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def _build_rfc6962_root_and_proof(leaf_hashes: Sequence[str], target_index: int) -> tuple[str, tuple[tuple[str, str], ...]]:
    n = len(leaf_hashes)
    if n == 0 or not (0 <= target_index < n):
        raise ValueError("Invalid RFC 6962 leaf_hashes or target_index.")

    def _rec(lo: int, hi: int, idx: int) -> tuple[str, list[tuple[str, str]]]:
        span = hi - lo
        if span == 1:
            return leaf_hashes[lo], []
        k = _largest_power_of_two_less_than(span)
        mid = lo + k
        if idx < mid:
            left_h, path = _rec(lo, mid, idx)
            right_h, _ = _rec(mid, hi, mid)
            path.append(("R", right_h))
        else:
            left_h, _ = _rec(lo, mid, lo)
            right_h, path = _rec(mid, hi, idx)
            path.append(("L", left_h))
        return _rfc6962_node_hash(left_h, right_h), path

    root_h, audit_path = _rec(0, n, target_index)
    return root_h, tuple(audit_path)


def _derive_lamport_leaf_keypair(
    epoch_seed: bytes,
    leaf_index: int,
) -> tuple[list[tuple[bytes, bytes]], list[tuple[bytes, bytes]], str]:
    leaf_seed = hmac.new(
        epoch_seed,
        b"vsk-zkcomp1-leaf-seed|" + struct.pack(">I", leaf_index),
        hashlib.sha256,
    ).digest()
    sk_pairs: list[tuple[bytes, bytes]] = []
    pk_pairs: list[tuple[bytes, bytes]] = []
    pk_chunks: list[bytes] = []
    for bit_idx in range(256):
        sk0 = hashlib.sha256(b"vsk-zkcomp1-ots-sk|" + leaf_seed + struct.pack(">HB", bit_idx, 0)).digest()
        sk1 = hashlib.sha256(b"vsk-zkcomp1-ots-sk|" + leaf_seed + struct.pack(">HB", bit_idx, 1)).digest()
        pk0 = hashlib.sha256(
            b"\x00vsk-zkcomp1-ots-pk|" + struct.pack(">IHB", leaf_index, bit_idx, 0) + sk0
        ).digest()
        pk1 = hashlib.sha256(
            b"\x00vsk-zkcomp1-ots-pk|" + struct.pack(">IHB", leaf_index, bit_idx, 1) + sk1
        ).digest()
        sk_pairs.append((sk0, sk1))
        pk_pairs.append((pk0, pk1))
        pk_chunks.append(pk0)
        pk_chunks.append(pk1)
    leaf_hash_hex = hashlib.sha256(
        b"\x00vsk-zkcomp1-mss-leaf|" + struct.pack(">I", leaf_index) + b"".join(pk_chunks)
    ).hexdigest()
    return sk_pairs, pk_pairs, leaf_hash_hex


def verify_blinded_control_merkle_opening(
    *,
    opening: "ComplianceControlOpening",
    tenant_commitment: str,
    framework_id: str,
    expected_root_hex: str,
) -> bool:
    """Verify selective-disclosure RFC 6962 inclusion of one blinded control without exposing sibling controls or PII."""
    if (
        not isinstance(opening, ComplianceControlOpening)
        or not _is_hex64(tenant_commitment)
        or not _is_hex64(expected_root_hex)
        or not _is_hex64(opening.blinded_evidence_mac_hex)
        or not _is_strict_int(opening.leaf_index)
        or not _is_strict_int(opening.total_leaves)
        or opening.total_leaves <= 0
        or not (0 <= opening.leaf_index < opening.total_leaves)
        or not _is_strict_int(opening.matched_evidence_count)
        or opening.matched_evidence_count <= 0
        or not _is_strict_int(opening.latest_audit_seq)
        or opening.latest_audit_seq <= 0
    ):
        return False
    expected_sides = _expected_rfc6962_audit_sides(opening.leaf_index, opening.total_leaves)
    if len(opening.audit_path) != len(expected_sides):
        return False
    cur = _rfc6962_blinded_control_leaf_hash(
        leaf_index=opening.leaf_index,
        tenant_commitment=tenant_commitment,
        framework_id=framework_id,
        control_id=opening.control_id,
        matched_evidence_count=opening.matched_evidence_count,
        latest_audit_seq=opening.latest_audit_seq,
        blinded_evidence_mac_hex=opening.blinded_evidence_mac_hex,
    )
    for (side, sib_hex), exp_side in zip(opening.audit_path, expected_sides):
        if side != exp_side or not _is_hex64(sib_hex):
            return False
        if side == "R":
            cur = _rfc6962_node_hash(cur, sib_hex)
        else:
            cur = _rfc6962_node_hash(sib_hex, cur)
    return hmac.compare_digest(cur, expected_root_hex)


def verify_external_compliance_bundle(
    *,
    signed_auditor_bundle: str,
    auditor_verification_key: bytes,
    expected_framework_id: str,
    expected_tenant_commitment: str | None = None,
) -> Mapping[str, object]:
    """Verify an external `zkcomp1` zero-knowledge bundle against a zero-shared-secret 64B `MSS-Lamport-SHA256` public key."""
    if not isinstance(auditor_verification_key, (bytes, bytearray)) or len(auditor_verification_key) != 64:
        raise ValueError("auditor_verification_key must be a 64-byte MSS-Lamport public verification token.")
    _validate_id(expected_framework_id, "expected_framework_id")
    if expected_tenant_commitment is not None and not _is_hex64(expected_tenant_commitment):
        raise ValueError("expected_tenant_commitment must be canonical 64-char SHA-256 hex.")
    if not isinstance(signed_auditor_bundle, str) or not signed_auditor_bundle or len(signed_auditor_bundle) > 40_960:
        raise ComplianceAttestationProofError("signed_auditor_bundle must be a non-empty bounded zkcomp1 string.")

    pub_bytes = bytes(auditor_verification_key)
    if not hmac.compare_digest(pub_bytes[:28], ZKCOMP1_PUBLIC_KEY_MAGIC):
        raise ComplianceAttestationProofError("Invalid or forged zkcomp1 MSS-Lamport public verification key header!")
    (expected_key_epoch,) = struct.unpack(">I", pub_bytes[28:32])
    expected_mss_root_hex = pub_bytes[32:64].hex()

    parts = signed_auditor_bundle.split(".")
    if len(parts) != 3 or parts[0] != "zkcomp1":
        raise ComplianceAttestationProofError("Expected 3-segment 'zkcomp1.<payload>.<mss_sig>' compliance bundle.")
    payload_b = _b64url_decode(parts[1])
    sig_b = _b64url_decode(parts[2])
    if len(sig_b) != ZKCOMP1_SIGNATURE_BYTES:
        raise ComplianceAttestationProofError("Invalid zkcomp1 MSS-Lamport-SHA256 signature length.")

    sig_epoch, ots_leaf_idx = struct.unpack(">II", sig_b[:8])
    if sig_epoch != expected_key_epoch or not (0 <= ots_leaf_idx < ZKCOMP1_MSS_TREE_CAPACITY):
        raise ComplianceAttestationProofError("zkcomp1 MSS-Lamport epoch or OTS leaf index out of bounds!")

    msg_digest = hashlib.sha256(b"vsk-zkcomp1-mss-msg-v1|" + payload_b).digest()
    pk_chunks: list[bytes] = []
    for bit_idx in range(256):
        off = 8 + (bit_idx * 64)
        sk_rev = sig_b[off : off + 32]
        pk_sib = sig_b[off + 32 : off + 64]
        bit = (msg_digest[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1
        pk_rev = hashlib.sha256(
            b"\x00vsk-zkcomp1-ots-pk|" + struct.pack(">IHB", ots_leaf_idx, bit_idx, bit) + sk_rev
        ).digest()
        if bit == 0:
            pk_chunks.append(pk_rev)
            pk_chunks.append(pk_sib)
        else:
            pk_chunks.append(pk_sib)
            pk_chunks.append(pk_rev)

    cur_hex = hashlib.sha256(
        b"\x00vsk-zkcomp1-mss-leaf|" + struct.pack(">I", ots_leaf_idx) + b"".join(pk_chunks)
    ).hexdigest()
    expected_sides = _expected_rfc6962_audit_sides(ots_leaf_idx, ZKCOMP1_MSS_TREE_CAPACITY)
    path_base = 8 + (256 * 64)
    for lvl, exp_side in enumerate(expected_sides):
        sib_hex = sig_b[path_base + (lvl * 32) : path_base + ((lvl + 1) * 32)].hex()
        if exp_side == "R":
            cur_hex = _rfc6962_node_hash(cur_hex, sib_hex)
        else:
            cur_hex = _rfc6962_node_hash(sib_hex, cur_hex)

    if not hmac.compare_digest(cur_hex, expected_mss_root_hex):
        raise ComplianceAttestationProofError("Forged or tampered zkcomp1 MSS-Lamport-SHA256 external compliance signature!")

    try:
        payload_s = payload_b.decode("utf-8")
        _precheck_json_nesting_depth(payload_s, 12)
        doc = json.loads(payload_s, object_pairs_hook=_reject_duplicate_json_keys)
    except (FirewallBlockedError, ConstitutionalComplianceError, UnicodeDecodeError, ValueError) as exc:
        raise ComplianceAttestationProofError(f"Malformed zkcomp1 JSON payload: {exc}") from exc

    if not isinstance(doc, dict) or doc.get("v") != "zkcomp1":
        raise ComplianceAttestationProofError("Invalid zkcomp1 version header.")
    if doc.get("framework_id") != expected_framework_id:
        raise ComplianceAttestationProofError("zkcomp1 framework_id mismatch.")
    if (
        doc.get("compliance_epoch") != expected_key_epoch
        or doc.get("ots_leaf_index") != ots_leaf_idx
        or not _is_hex64(doc.get("tenant_commitment"))
        or not _is_hex64(doc.get("evidence_merkle_root"))
        or not isinstance(doc.get("bundle_nonce"), str)
        or len(str(doc.get("bundle_nonce"))) < 16
        or not _is_strict_int(doc.get("satisfied_controls_count"))
        or int(doc["satisfied_controls_count"]) <= 0
        or not _is_strict_int(doc.get("policy_generation"))
        or int(doc["policy_generation"]) <= 0
        or not _is_strict_int(doc.get("ledger_head_seq"))
        or int(doc["ledger_head_seq"]) < 0
        or not _is_strict_int(doc.get("window_start_ms"))
        or not _is_strict_int(doc.get("window_end_ms"))
        or int(doc["window_start_ms"]) < 0
        or int(doc["window_end_ms"]) < int(doc["window_start_ms"])
    ):
        raise ComplianceAttestationProofError("zkcomp1 payload missing or invalid structural commitment fields.")
    if expected_tenant_commitment is not None and not hmac.compare_digest(
        str(doc.get("tenant_commitment", "")), expected_tenant_commitment
    ):
        raise ComplianceAttestationProofError("zkcomp1 tenant_commitment mismatch.")
    return MappingProxyType(dict(doc))


@dataclass(frozen=True)
class ComplianceControlRequirement:
    """Single constitutional control rule mapping required & forbidden audit actions."""

    control_id: str
    required_audit_actions: frozenset[str]
    forbidden_violation_actions: frozenset[str] = frozenset()
    min_evidence_count: int = 1

    def __post_init__(self) -> None:
        _validate_id(self.control_id, "control_id")
        if not isinstance(self.required_audit_actions, (frozenset, set, list, tuple)) or not self.required_audit_actions:
            raise ValueError(f"Control '{self.control_id}' must specify >= 1 required_audit_actions.")
        req_set: set[str] = set()
        for act in self.required_audit_actions:
            if not isinstance(act, str) or not _ACTION_RE.match(act):
                raise ValueError(f"Invalid required audit action '{act}' in control '{self.control_id}'.")
            req_set.add(act)
        forb_set: set[str] = set()
        if not isinstance(self.forbidden_violation_actions, (frozenset, set, list, tuple)):
            raise TypeError("forbidden_violation_actions must be a collection of action strings.")
        for act in self.forbidden_violation_actions:
            if not isinstance(act, str) or not _ACTION_RE.match(act):
                raise ValueError(f"Invalid forbidden audit action '{act}' in control '{self.control_id}'.")
            forb_set.add(act)
        if req_set & forb_set:
            raise ValueError(f"Control '{self.control_id}' has overlapping required and forbidden actions.")
        if not _is_strict_int(self.min_evidence_count) or not (1 <= self.min_evidence_count <= 10_000):
            raise ValueError("min_evidence_count must be a strict int in 1..10_000.")
        object.__setattr__(self, "required_audit_actions", frozenset(req_set))
        object.__setattr__(self, "forbidden_violation_actions", frozenset(forb_set))


@dataclass(frozen=True)
class ComplianceFrameworkPolicy:
    """Immutable regulatory/enterprise compliance framework policy (`EU-AI-ACT`, `NIST-AI-RMF`, `SOC2`, etc.)."""

    tenant_id: str
    framework_id: str
    controls: tuple[ComplianceControlRequirement, ...]
    max_evidence_age_ms: int = 3_600_000

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        _validate_id(self.framework_id, "framework_id")
        if (
            not isinstance(self.controls, (tuple, list))
            or len(self.controls) == 0
            or len(self.controls) > MAX_CONTROLS_PER_FRAMEWORK
        ):
            raise ValueError(f"controls must contain 1..{MAX_CONTROLS_PER_FRAMEWORK} ComplianceControlRequirement items.")
        seen_ids: set[str] = set()
        ordered: list[ComplianceControlRequirement] = []
        for c in self.controls:
            if not isinstance(c, ComplianceControlRequirement):
                raise TypeError("Every item in controls must be a ComplianceControlRequirement.")
            if c.control_id in seen_ids:
                raise ValueError(f"Duplicate control_id '{c.control_id}' in framework '{self.framework_id}'.")
            seen_ids.add(c.control_id)
            ordered.append(c)
        ordered.sort(key=lambda item: item.control_id)
        object.__setattr__(self, "controls", tuple(ordered))
        if not _is_strict_int(self.max_evidence_age_ms) or not (1_000 <= self.max_evidence_age_ms <= 86_400_000):
            raise ValueError("max_evidence_age_ms must be a strict integer in 1_000..86_400_000.")


@dataclass(frozen=True)
class ComplianceControlOpening:
    """Selective-disclosure RFC 6962 Merkle inclusion opening for one satisfied compliance control."""

    leaf_index: int
    total_leaves: int
    control_id: str
    matched_evidence_count: int
    latest_audit_seq: int
    blinded_evidence_mac_hex: str
    audit_path: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ExternalAuditorComplianceBundle:
    """PII-free zero-knowledge external compliance bundle (`zkcomp1`) + selective-disclosure openings."""

    framework_id: str
    policy_generation: int
    tenant_commitment: str
    satisfied_controls_count: int
    evidence_merkle_root: str
    ledger_head_seq: int
    window_start_ms: int
    window_end_ms: int
    signed_auditor_bundle: str
    control_openings: Mapping[str, ComplianceControlOpening]


@dataclass(frozen=True)
class VerifiedComplianceAttestationOutcome:
    """Verified continuous compliance posture attestation & single-use runtime proof."""

    tenant_id: str
    framework_id: str
    policy_generation: int
    satisfied_controls_count: int
    evidence_merkle_root: str
    external_bundle: ExternalAuditorComplianceBundle
    audit_seq: int
    sealed_compliance_proof: str


class ConstitutionalComplianceAttester:
    """Compiles & verifies zero-float blinded RFC 6962 constitutional compliance posture attestations."""

    OP_COST_MICROS = 45

    def __init__(
        self,
        *,
        compliance_root_secret: bytes | None = None,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], int | float] | None = None,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if compliance_root_secret is not None and (
            not isinstance(compliance_root_secret, (bytes, bytearray)) or len(compliance_root_secret) < 64
        ):
            raise ValueError("compliance_root_secret must be >= 64 random bytes when specified.")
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
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 3_600_000):
            raise ValueError("max_proof_age_ms must be a strict int in 1_000..3_600_000.")

        self._root_secret = (
            secrets.token_bytes(64) if compliance_root_secret is None else bytes(compliance_root_secret)
        )
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._clock = clock
        self._max_proof_age_ms = int(max_proof_age_ms)

        self._lock = threading.Lock()
        self._last_ms = 0
        self._compliance_epoch = 1
        self._min_valid_compliance_epoch = 1
        self._registered_secrets: set[str] = set()
        self._frameworks: dict[str, dict[str, tuple[ComplianceFrameworkPolicy, int]]] = {}
        self._mss_tree_cache: dict[tuple[str, str, int], tuple[bytes, tuple[str, ...]]] = {}
        self._mss_next_leaf: dict[tuple[str, str, int], int] = {}
        self._consumed_proof_seqs_by_tenant: dict[str, dict[int, int]] = {}
        self._evicted_proof_seq_watermark_by_tenant: dict[str, int] = {}

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def rotate_compliance_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        """Advance the compliance attestation & MSS-Lamport tree epoch (`<=30s` rollback & OTS leaf refresh)."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        with self._lock:
            self._compliance_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_compliance_epoch = self._compliance_epoch
            return self._compliance_epoch

    def _ensure_active_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ConstitutionalComplianceAttester requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise ConstitutionalComplianceError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise ConstitutionalComplianceError("Clock returned negative integer timestamp.")
                now_ms = int(raw) * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise ConstitutionalComplianceError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    def compute_tenant_commitment(self, tenant_id: str, *, framework_id: str | None = None) -> str:
        """Compute HKDF-blinded opaque tenant commitment (domain-separated per `framework_id` against cross-auditor linkage)."""
        _validate_tenant_id(tenant_id, "tenant_id")
        if framework_id is not None:
            _validate_id(framework_id, "framework_id")
            salt_b = hashlib.sha512(f"vsk-zkcomp-tenant-salt-v1|{framework_id}".encode("utf-8")).digest()
            info_b = f"vsk-zkcomp-tenant-commit-v1|{framework_id}".encode("utf-8")
        else:
            salt_b = hashlib.sha512(b"vsk-zkcomp-tenant-salt-v1").digest()
            info_b = b"vsk-zkcomp-tenant-commit-v1"
        subkey = hkdf_extract_and_expand(
            ikm=self._root_secret,
            salt=salt_b,
            info=info_b,
            length=32,
            hash_name="sha512",
        )
        return hmac.new(subkey, tenant_id.encode("utf-8"), hashlib.sha256).hexdigest()

    def _derive_mss_epoch_seed(self, *, tenant_id: str, framework_id: str, compliance_epoch: int) -> bytes:
        salt = hashlib.sha512(
            f"vsk-zkcomp1-mss-salt-v1|{tenant_id}|{framework_id}|{compliance_epoch}".encode("utf-8")
        ).digest()
        return hkdf_extract_and_expand(
            ikm=self._root_secret,
            salt=salt,
            info=f"vsk-zkcomp1-mss-seed-v1|{tenant_id}|{framework_id}|{compliance_epoch}".encode("utf-8"),
            length=64,
            hash_name="sha512",
        )

    def _get_or_build_mss_tree_locked(
        self,
        *,
        tenant_id: str,
        framework_id: str,
        compliance_epoch: int,
    ) -> tuple[bytes, tuple[str, ...]]:
        cache_key = (tenant_id, framework_id, compliance_epoch)
        cached = self._mss_tree_cache.get(cache_key)
        if cached is not None:
            return cached
        epoch_seed = self._derive_mss_epoch_seed(
            tenant_id=tenant_id,
            framework_id=framework_id,
            compliance_epoch=compliance_epoch,
        )
        leaf_hashes = tuple(
            _derive_lamport_leaf_keypair(epoch_seed, idx)[2]
            for idx in range(ZKCOMP1_MSS_TREE_CAPACITY)
        )
        root_hex, _ = _build_rfc6962_root_and_proof(leaf_hashes, 0)
        built = (bytes.fromhex(root_hex), leaf_hashes)
        if len(self._mss_tree_cache) >= 512:
            oldest_key = next(iter(self._mss_tree_cache))
            del self._mss_tree_cache[oldest_key]
        self._mss_tree_cache[cache_key] = built
        return built

    def export_auditor_verification_key(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        framework_id: str,
    ) -> bytes:
        """Export zero-shared-secret 64B `MSS-Lamport-SHA256` PUBLIC Merkle root token for external auditors (`compliance:audit`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(framework_id, "framework_id")
        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="compliance:audit",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_compliance_buckets(
                ([claims.subject, framework_id],),
                registered_secrets=secrets_snap,
                context_label="auditor public key export",
            )
            with self._lock:
                c_epoch = self._compliance_epoch
                mss_root_32b, _ = self._get_or_build_mss_tree_locked(
                    tenant_id=claims.tenant_id,
                    framework_id=framework_id,
                    compliance_epoch=c_epoch,
                )
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="COMPLIANCE_AUDITOR_KEY_EXPORTED",
                    details={
                        "compliance_epoch": c_epoch,
                        "framework_id": framework_id,
                        "mss_public_root": mss_root_32b.hex(),
                    },
                )
            settle(self.OP_COST_MICROS)
            return ZKCOMP1_PUBLIC_KEY_MAGIC + struct.pack(">I", c_epoch) + mss_root_32b

    def register_compliance_framework(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: ComplianceFrameworkPolicy,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> int:
        """Register or monotonically tighten a `ComplianceFrameworkPolicy` (`compliance:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(policy, ComplianceFrameworkPolicy):
            raise TypeError("policy must be a ComplianceFrameworkPolicy.")
        if policy.tenant_id != expected_tenant_id:
            raise ConstitutionalComplianceError("policy.tenant_id must match expected_tenant_id.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="compliance:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                existing_pair = self._frameworks.get(claims.tenant_id, {}).get(policy.framework_id)
            _scan_compliance_buckets(
                ([claims.subject, policy.framework_id, *[c.control_id for c in policy.controls]],),
                registered_secrets=secrets_snap,
                context_label="compliance framework registration",
            )

            is_relaxation = False
            prev_gen = 0
            if existing_pair is not None:
                old_pol, prev_gen = existing_pair
                if policy.max_evidence_age_ms > old_pol.max_evidence_age_ms:
                    is_relaxation = True
                new_by_id = {c.control_id: c for c in policy.controls}
                for old_c in old_pol.controls:
                    new_c = new_by_id.get(old_c.control_id)
                    if new_c is None:
                        is_relaxation = True
                        break
                    if (
                        not old_c.required_audit_actions.issubset(new_c.required_audit_actions)
                        or not old_c.forbidden_violation_actions.issubset(new_c.forbidden_violation_actions)
                        or new_c.min_evidence_count < old_c.min_evidence_count
                    ):
                        is_relaxation = True
                        break

            new_gen = prev_gen + 1
            bg_payload = {
                "control_ids": [c.control_id for c in policy.controls],
                "framework_id": policy.framework_id,
                "max_evidence_age_ms": policy.max_evidence_age_ms,
                "new_policy_generation": new_gen,
                "tenant_id": claims.tenant_id,
            }
            if is_relaxation:
                if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise CompliancePolicyRatchetError(
                        f"Monotonic compliance framework ratchet blocks weakening '{policy.framework_id}' "
                        f"without Shamir break-glass quorum!"
                    )
                if self._threshold is None:
                    raise CompliancePolicyRatchetError("No ThresholdCustodyCeremonyBroker configured.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=COMPLIANCE_POLICY_RELAXATION_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise CompliancePolicyRatchetError(f"Invalid Shamir break-glass receipt: {exc}") from exc

            with self._lock:
                cur_pair = self._frameworks.get(claims.tenant_id, {}).get(policy.framework_id)
                cur_gen = 0 if cur_pair is None else cur_pair[1]
                if cur_gen != prev_gen:
                    raise ConstitutionalComplianceError("Concurrent compliance framework update; retry sequentially.")
                f_map = self._frameworks.get(claims.tenant_id)
                if f_map is None:
                    if len(self._frameworks) >= MAX_TRACKED_TENANTS:
                        raise ConstitutionalComplianceError("Maximum tracked tenants reached.")
                    f_map = {}
                    self._frameworks[claims.tenant_id] = f_map
                if policy.framework_id not in f_map and len(f_map) >= MAX_FRAMEWORKS_PER_TENANT:
                    raise ConstitutionalComplianceError(f"Per-tenant framework quota ({MAX_FRAMEWORKS_PER_TENANT}) reached.")

                if is_relaxation:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=COMPLIANCE_POLICY_RELAXATION_ACTION,
                            expected_action_payload=bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise CompliancePolicyRatchetError(f"Shamir break-glass replay blocked: {exc}") from exc

                f_map[policy.framework_id] = (policy, new_gen)
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="COMPLIANCE_FRAMEWORK_REGISTERED",
                    details={
                        "break_glass_relaxation": is_relaxation,
                        "controls_count": len(policy.controls),
                        "framework_id": policy.framework_id,
                        "max_evidence_age_ms": policy.max_evidence_age_ms,
                        "policy_generation": new_gen,
                    },
                )
            settle(self.OP_COST_MICROS)
            return new_gen

    def compile_compliance_attestation(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        framework_id: str,
    ) -> VerifiedComplianceAttestationOutcome:
        """Verify live audit chain & control satisfaction, producing a PII-free `MSS-Lamport-SHA256` `zkcomp1` bundle & single-use proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(framework_id, "framework_id")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="compliance:attest",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                pair = self._frameworks.get(claims.tenant_id, {}).get(framework_id)
            _scan_compliance_buckets(
                ([claims.subject, framework_id],),
                registered_secrets=secrets_snap,
                context_label="compliance posture compilation",
            )
            if pair is None:
                raise ConstitutionalComplianceError(
                    f"Compliance framework '{framework_id}' is not registered for tenant '{claims.tenant_id}'."
                )
            policy, pol_gen = pair

            try:
                entries = self._audit.snapshot()
                self._audit.verify_integrity(entries, expected_count=len(entries))
            except AuditTamperError as exc:
                self._record_anomaly(claims.tenant_id, f"compliance_audit_tamper:{framework_id}")
                raise ConstitutionalComplianceError(
                    f"Audit ledger integrity check failed during compliance attestation: {exc}"
                ) from exc

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()

            max_entry_ts = max(
                (e.timestamp_ms for e in entries if e.tenant_id in (claims.tenant_id, "system")),
                default=now_ms,
            )
            effective_end_ms = max(now_ms, max_entry_ts)
            window_start_ms = max(0, effective_end_ms - policy.max_evidence_age_ms)
            tenant_window_entries = [
                e
                for e in entries
                if e.tenant_id == claims.tenant_id and window_start_ms <= e.timestamp_ms <= effective_end_ms
            ]
            violation_window_entries = [
                e
                for e in entries
                if e.tenant_id in (claims.tenant_id, "system")
                and window_start_ms <= e.timestamp_ms <= effective_end_ms
            ]
            ledger_head_seq = 0 if not entries else entries[-1].seq

            tenant_commitment = self.compute_tenant_commitment(claims.tenant_id, framework_id=framework_id)
            bundle_salt = secrets.token_bytes(32)

            control_records: list[tuple[str, int, int, str]] = []
            for ctrl in policy.controls:
                for e in violation_window_entries:
                    if e.action in ctrl.forbidden_violation_actions:
                        self._record_anomaly(
                            claims.tenant_id, f"compliance_forbidden_violation:{framework_id}:{ctrl.control_id}:{e.action}"
                        )
                        raise ComplianceControlUnsatisfiedError(
                            f"Control '{ctrl.control_id}' failed: forbidden violation '{e.action}' present at seq={e.seq}!"
                        )

                matched_by_action: dict[str, list[tuple[int, str]]] = {act: [] for act in ctrl.required_audit_actions}
                all_matched: list[tuple[int, str, str]] = []
                for e in tenant_window_entries:
                    if e.action in matched_by_action:
                        matched_by_action[e.action].append((e.seq, e.entry_hash))
                        all_matched.append((e.seq, e.action, e.entry_hash))

                missing_actions = [act for act, hits in matched_by_action.items() if not hits]
                if missing_actions:
                    raise ComplianceControlUnsatisfiedError(
                        f"Control '{ctrl.control_id}' unsatisfied: missing required live audit actions "
                        f"{sorted(missing_actions)} within window!"
                    )
                if len(all_matched) < ctrl.min_evidence_count:
                    raise ComplianceControlUnsatisfiedError(
                        f"Control '{ctrl.control_id}' evidence count {len(all_matched)} < "
                        f"min_evidence_count={ctrl.min_evidence_count}!"
                    )

                latest_seq = all_matched[-1][0]
                leaf_blind_key = hkdf_extract_and_expand(
                    ikm=self._root_secret,
                    salt=bundle_salt,
                    info=f"vsk-zkcomp-leaf-blind-v1|{tenant_commitment}|{framework_id}|{ctrl.control_id}".encode("utf-8"),
                    length=32,
                    hash_name="sha512",
                )
                chain_digest = hashlib.sha256(
                    "|".join(f"{sq}:{ac}:{eh}" for sq, ac, eh in all_matched).encode("utf-8")
                ).digest()
                blinded_mac_hex = hmac.new(leaf_blind_key, chain_digest, hashlib.sha256).hexdigest()
                control_records.append((ctrl.control_id, len(all_matched), latest_seq, blinded_mac_hex))

            leaf_hashes = [
                _rfc6962_blinded_control_leaf_hash(
                    leaf_index=i,
                    tenant_commitment=tenant_commitment,
                    framework_id=framework_id,
                    control_id=c_id,
                    matched_evidence_count=m_cnt,
                    latest_audit_seq=l_seq,
                    blinded_evidence_mac_hex=b_mac,
                )
                for i, (c_id, m_cnt, l_seq, b_mac) in enumerate(control_records)
            ]
            total_leaves = len(leaf_hashes)
            openings: dict[str, ComplianceControlOpening] = {}
            merkle_root = ""
            for i, (c_id, m_cnt, l_seq, b_mac) in enumerate(control_records):
                root_h, path = _build_rfc6962_root_and_proof(leaf_hashes, i)
                merkle_root = root_h
                openings[c_id] = ComplianceControlOpening(
                    leaf_index=i,
                    total_leaves=total_leaves,
                    control_id=c_id,
                    matched_evidence_count=m_cnt,
                    latest_audit_seq=l_seq,
                    blinded_evidence_mac_hex=b_mac,
                    audit_path=path,
                )

            with self._lock:
                cur_pair = self._frameworks.get(claims.tenant_id, {}).get(framework_id)
                if cur_pair is None or cur_pair[1] != pol_gen:
                    raise ConstitutionalComplianceError(
                        "Concurrent compliance framework policy update during attestation; retry sequentially."
                    )
                c_epoch = self._compliance_epoch
                mss_key = (claims.tenant_id, framework_id, c_epoch)
                ots_leaf_idx = self._mss_next_leaf.get(mss_key, 0)
                if ots_leaf_idx >= ZKCOMP1_MSS_TREE_CAPACITY:
                    raise ConstitutionalComplianceError(
                        "MSS-Lamport one-time signature capacity exhausted for compliance epoch; call rotate_compliance_epoch()."
                    )
                self._mss_next_leaf[mss_key] = ots_leaf_idx + 1
                _, mss_leaf_hashes = self._get_or_build_mss_tree_locked(
                    tenant_id=claims.tenant_id,
                    framework_id=framework_id,
                    compliance_epoch=c_epoch,
                )

                auditor_doc = {
                    "bundle_nonce": secrets.token_hex(16),
                    "compliance_epoch": c_epoch,
                    "evidence_merkle_root": merkle_root,
                    "framework_id": framework_id,
                    "ledger_head_seq": ledger_head_seq,
                    "ots_leaf_index": ots_leaf_idx,
                    "policy_generation": pol_gen,
                    "satisfied_controls_count": total_leaves,
                    "tenant_commitment": tenant_commitment,
                    "v": "zkcomp1",
                    "window_end_ms": effective_end_ms,
                    "window_start_ms": window_start_ms,
                }
                auditor_payload_b = json.dumps(
                    auditor_doc, separators=(",", ":"), sort_keys=True, allow_nan=False
                ).encode("utf-8")

                epoch_seed = self._derive_mss_epoch_seed(
                    tenant_id=claims.tenant_id,
                    framework_id=framework_id,
                    compliance_epoch=c_epoch,
                )
                sk_pairs, pk_pairs, _ = _derive_lamport_leaf_keypair(epoch_seed, ots_leaf_idx)
                _, mss_path = _build_rfc6962_root_and_proof(mss_leaf_hashes, ots_leaf_idx)
                msg_digest = hashlib.sha256(b"vsk-zkcomp1-mss-msg-v1|" + auditor_payload_b).digest()
                sig_chunks: list[bytes] = [struct.pack(">II", c_epoch, ots_leaf_idx)]
                for bit_idx in range(256):
                    bit = (msg_digest[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1
                    sk_rev = sk_pairs[bit_idx][bit]
                    pk_sib = pk_pairs[bit_idx][1 - bit]
                    sig_chunks.append(sk_rev)
                    sig_chunks.append(pk_sib)
                for _, sib_hex in mss_path:
                    sig_chunks.append(bytes.fromhex(sib_hex))
                sig_bytes = b"".join(sig_chunks)
                signed_bundle = f"zkcomp1.{_b64url_encode(auditor_payload_b)}.{_b64url_encode(sig_bytes)}"

                ext_bundle = ExternalAuditorComplianceBundle(
                    framework_id=framework_id,
                    policy_generation=pol_gen,
                    tenant_commitment=tenant_commitment,
                    satisfied_controls_count=total_leaves,
                    evidence_merkle_root=merkle_root,
                    ledger_head_seq=ledger_head_seq,
                    window_start_ms=window_start_ms,
                    window_end_ms=effective_end_ms,
                    signed_auditor_bundle=signed_bundle,
                    control_openings=MappingProxyType(openings),
                )

                now_ms2 = self._monotonic_now_ms_locked()
                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CONSTITUTIONAL_COMPLIANCE_ATTESTED",
                    details={
                        "compliance_epoch": c_epoch,
                        "evidence_merkle_root": merkle_root,
                        "framework_id": framework_id,
                        "ledger_head_seq": ledger_head_seq,
                        "ots_leaf_index": ots_leaf_idx,
                        "policy_generation": pol_gen,
                        "proof_nonce": proof_nonce,
                        "satisfied_controls_count": total_leaves,
                        "tenant_commitment": tenant_commitment,
                        "window_end_ms": effective_end_ms,
                        "window_start_ms": window_start_ms,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "compliance_epoch": c_epoch,
                    "evidence_merkle_root": merkle_root,
                    "framework_id": framework_id,
                    "issued_at_ms": now_ms2,
                    "ledger_head_seq": ledger_head_seq,
                    "ots_leaf_index": ots_leaf_idx,
                    "policy_generation": pol_gen,
                    "proof_nonce": proof_nonce,
                    "satisfied_controls_count": total_leaves,
                    "tenant_commitment": tenant_commitment,
                    "tenant_id": claims.tenant_id,
                    "window_end_ms": effective_end_ms,
                    "window_start_ms": window_start_ms,
                }
                sealed_proof = self._keyring.seal(
                    purpose=COMPLIANCE_ATTESTATION_PROOF_PURPOSE,
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                )

            settle(self.OP_COST_MICROS)
            return VerifiedComplianceAttestationOutcome(
                tenant_id=claims.tenant_id,
                framework_id=framework_id,
                policy_generation=pol_gen,
                satisfied_controls_count=total_leaves,
                evidence_merkle_root=merkle_root,
                external_bundle=ext_bundle,
                audit_seq=entry.seq,
                sealed_compliance_proof=sealed_proof,
            )

    def verify_compliance_attestation_proof(
        self,
        *,
        sealed_compliance_proof: str,
        expected_tenant_id: str,
        expected_framework_id: str | None = None,
        enforce_live_policy_and_freshness: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `telemetry:constitutional-compliance-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_framework_id is not None:
            _validate_id(expected_framework_id, "expected_framework_id")
        if not isinstance(enforce_live_policy_and_freshness, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_policy_and_freshness and consume_once must be bools.")
        if (
            not isinstance(sealed_compliance_proof, str)
            or not sealed_compliance_proof
            or len(sealed_compliance_proof) > 32_768
        ):
            raise ComplianceAttestationProofError("sealed_compliance_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_compliance_proof,
                expected_purpose=COMPLIANCE_ATTESTATION_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (
            CryptoAgilityError,
            FirewallBlockedError,
            ConstitutionalComplianceError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise ComplianceAttestationProofError(f"Invalid or forged compliance attestation proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise ComplianceAttestationProofError("Compliance attestation proof tenant_id mismatch.")
        if expected_framework_id is not None and doc.get("framework_id") != expected_framework_id:
            raise ComplianceAttestationProofError("Compliance attestation proof framework_id mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        fw_id = doc.get("framework_id")
        pol_gen = doc.get("policy_generation")
        c_epoch = doc.get("compliance_epoch")
        ledger_head_seq = doc.get("ledger_head_seq")
        issued_at_ms = doc.get("issued_at_ms")
        m_root = doc.get("evidence_merkle_root")
        t_comm = doc.get("tenant_commitment")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(fw_id, str)
            or not _is_strict_int(pol_gen)
            or not _is_strict_int(c_epoch)
            or int(c_epoch) <= 0
            or not _is_strict_int(ledger_head_seq)
            or int(ledger_head_seq) < 0
            or not _is_strict_int(issued_at_ms)
            or int(issued_at_ms) <= 0
            or not _is_hex64(m_root)
            or not _is_hex64(t_comm)
        ):
            raise ComplianceAttestationProofError("Compliance attestation proof missing required anchor fields.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise ComplianceAttestationProofError(
                f"Audit ledger tamper detected during compliance proof check: {exc}"
            ) from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise ComplianceAttestationProofError("Compliance attestation proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "CONSTITUTIONAL_COMPLIANCE_ATTESTED"
        ):
            raise ComplianceAttestationProofError("Compliance attestation proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ConstitutionalComplianceError, ValueError) as exc:
            raise ComplianceAttestationProofError(f"Invalid anchored ledger details on compliance proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("framework_id") != fw_id
            or ledger_details.get("policy_generation") != pol_gen
            or ledger_details.get("compliance_epoch") != c_epoch
            or ledger_details.get("ots_leaf_index") != doc.get("ots_leaf_index")
            or ledger_details.get("evidence_merkle_root") != m_root
            or ledger_details.get("tenant_commitment") != t_comm
            or ledger_details.get("satisfied_controls_count") != doc.get("satisfied_controls_count")
            or ledger_details.get("ledger_head_seq") != ledger_head_seq
            or ledger_details.get("window_start_ms") != doc.get("window_start_ms")
            or ledger_details.get("window_end_ms") != doc.get("window_end_ms")
        ):
            raise ComplianceAttestationProofError("Compliance proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_policy_and_freshness:
                if int(issued_at_ms) > now_ms or (now_ms - int(issued_at_ms)) > self._max_proof_age_ms:
                    raise ComplianceAttestationProofError(
                        "Compliance attestation proof has expired or carries future timestamp."
                    )
                if int(c_epoch) < self._min_valid_compliance_epoch:
                    raise ComplianceAttestationProofError(
                        "Compliance attestation proof invalidated by compliance_epoch rotation."
                    )
                live_pair = self._frameworks.get(expected_tenant_id, {}).get(fw_id)
                if live_pair is None or live_pair[1] != int(pol_gen):
                    raise ComplianceAttestationProofError(
                        f"Compliance framework '{fw_id}' policy generation rotated after proof issuance."
                    )
                live_forbidden: set[str] = set()
                for ctrl in live_pair[0].controls:
                    live_forbidden.update(ctrl.forbidden_violation_actions)
                if live_forbidden:
                    for e in entries[int(ledger_head_seq) :]:
                        if e.tenant_id in (expected_tenant_id, "system") and e.action in live_forbidden:
                            raise ComplianceAttestationProofError(
                                f"Compliance attestation proof invalidated by post-issuance forbidden violation "
                                f"'{e.action}' at seq={e.seq}!"
                            )

            t_consumed = self._consumed_proof_seqs_by_tenant.setdefault(expected_tenant_id, {})
            t_watermark = self._evicted_proof_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            if seq_int <= t_watermark or seq_int in t_consumed:
                raise ComplianceAttestationProofError("Replay blocked: compliance attestation proof already consumed.")
            if consume_once:
                if len(t_consumed) >= 8_192:
                    evicted_seq = min(t_consumed)
                    del t_consumed[evicted_seq]
                    if evicted_seq > t_watermark:
                        self._evicted_proof_seq_watermark_by_tenant[expected_tenant_id] = evicted_seq
                t_consumed[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "COMPLIANCE_ATTESTATION_PROOF_PURPOSE",
    "COMPLIANCE_POLICY_RELAXATION_ACTION",
    "ComplianceAttestationProofError",
    "ComplianceControlOpening",
    "ComplianceControlRequirement",
    "ComplianceControlUnsatisfiedError",
    "ComplianceFrameworkPolicy",
    "CompliancePolicyRatchetError",
    "ConstitutionalComplianceAttester",
    "ConstitutionalComplianceError",
    "ExternalAuditorComplianceBundle",
    "VerifiedComplianceAttestationOutcome",
    "verify_blinded_control_merkle_opening",
    "verify_external_compliance_bundle",
]
