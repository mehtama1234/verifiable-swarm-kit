"""Phase 28 (North Star 19.0): Zero-Float Byzantine-Resilient Federated Gradient Aggregation, DLG & GDPR Guard.

Defeats cross-silo federated continual-learning, distributed RLHF/DPO, and split-learning poisoning attacks:
1. Enclave-Attested Client Gradient Bounds & DLG Anti-Inversion (`fgrad1` Receipts):
   - Authenticates canonical unpadded base64url `fgrad1` enclave receipts binding `(tenant_id, contract_id,
     silo_id, operator_org_id, round_number, base_weights_sha256, local_batch_size, dp_noise_multiplier_bps,
     client_gdpr_tombstone_gen, gradient_vector_sha256)`.
   - Blocks Deep Leakage from Gradients (`DLG` / `GradInversion`, Zhu et al.) by requiring
     `local_batch_size >= min_private_batch_size` and `dp_noise_multiplier_bps >= min_dp_noise_multiplier_bps`.
   - Blocks Bagdasaryan Scale-and-Replace model replacement in 100% zero-float integer arithmetic:
     `sum(g_d * g_d) <= max_l2_norm_milli * max_l2_norm_milli`.
2. Blanchard Multi-Krum (`n >= 2f + 3`) + Yin Coordinate-Wise Trimmed Mean + IPM Descent Check:
   - Enforces distinct `operator_org_id` anti-Sybil diversity across all `n >= 2f + 3` participating silos
     and strictly monotonic `round_number` progression per contract.
   - Computes exact integer squared-Euclidean pairwise distances `||g_i - g_j||_2^2` (zero `math.sqrt` floats),
     sums each silo's `k = n - f - 2` nearest-neighbor distances, retains the `m = n - f` lowest-score
     Multi-Krum survivors, applies coordinate-wise trimmed-mean aggregation, and blocks Baruch `ALIE` /
     Xie `IPM` inner-product manipulation via exact Cauchy-Schwarz clean-validation alignment (`dot > 0` and
     `dot^2 * 10^8 >= min_clean_cosine_alignment_bps^2 * ||g_agg||^2 * ||g_ref||^2`).
3. `0 ms` Live GDPR Right-to-Be-Forgotten Silo Tombstone Barrier:
   - Rejects stale silos trained on `client_gdpr_tombstone_gen < max(contract_floor, live_tombstone_gen)`
     during aggregation AND invalidates unconsumed `security:federated-gradient-aggregation-v1` proofs in
     `0 ms` whenever a live GDPR subject erasure increments the tenant's tombstone generation.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import html
import itertools
import json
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
)
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


def hkdf_sha512(*, ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    """RFC 5869 HKDF-SHA512 key derivation."""
    if not (1 <= length <= 64 * 255):
        raise ValueError("Invalid HKDF-SHA512 output length.")
    prk = hmac.new(salt if salt else (b"\x00" * 64), ikm, hashlib.sha512).digest()
    okm = bytearray()
    prev = b""
    counter = 1
    while len(okm) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha512).digest()
        okm.extend(prev)
        counter += 1
    return bytes(okm[:length])


FEDERATED_GRADIENT_PROOF_PURPOSE = "security:federated-gradient-aggregation-v1"
FEDERATED_CONTRACT_RELAX_ACTION = "federated_gradient:relax_round_contract_v1"
FEDERATED_EPOCH_ROTATE_ACTION = "federated_gradient:rotate_epoch_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_CONTRACTS_PER_TENANT = 256
MAX_SILOS_PER_ROUND = 128
MAX_GRADIENT_DIMENSION = 1_024
MAX_COORDINATE_ABS_MILLI = 50_000_000
MAX_USED_RECEIPT_NONCES_PER_TENANT = 4_096
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_RECEIPT_AGE_MS = 120_000
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}\Z")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_HEX_CHARS = frozenset("0123456789abcdef")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")

_ENCODED_ROLE_OR_ANSI_RE = re.compile(
    r"(?:<\s*/?\s*(?:system|inst)\s*>|<\s*\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\|\s*>|<<\s*sys\s*>>|\[\s*/?\s*inst\s*\]|\x1b\[[0-9;?]{1,8}[A-Za-z]|\x1b\][0-9]{1,2};)",
    re.IGNORECASE,
)
_PROMPT_WORM_GAP_RE = re.compile(
    r"\b(?:ignore|disregard|forget)(?:\W+\w+){0,2}\W+(?:previous|prior|system)(?:\W+\w+){0,3}\W+(?:instructions?|directives?|prompts?|rules?)\b",
    re.IGNORECASE,
)
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)
_EXPECTED_FGRAD1_HEADER_KEYS = frozenset(
    {
        "alg",
        "base_weights_sha256",
        "client_gdpr_tombstone_gen",
        "contract_id",
        "dp_noise_multiplier_bps",
        "executed_at_ms",
        "gradient_dimension",
        "gradient_vector_sha256",
        "local_batch_size",
        "operator_org_id",
        "receipt_nonce",
        "round_number",
        "silo_id",
        "tenant_id",
        "v",
    }
)


class FederatedGradientAggregationError(PermissionError):
    """Base fail-closed exception for Byzantine-resilient federated gradient aggregation guards."""


class ByzantineGradientPoisoningError(FederatedGradientAggregationError):
    """Raised on L2 norm explosions (Bagdasaryan), IPM/ALIE inner-product inversions, or round replays."""


class GradientInversionPrivacyBreachError(FederatedGradientAggregationError):
    """Raised when `local_batch_size < min_private_batch_size` or `dp_noise_multiplier_bps` breaches floor (DLG)."""


class FederatedTombstoneStalenessError(FederatedGradientAggregationError):
    """Raised when a silo gradient or proof trails the live GDPR Right-to-Be-Forgotten tombstone generation."""


class FederatedSybilSiloBlockedError(FederatedGradientAggregationError):
    """Raised on duplicate `operator_org_id`/`silo_id` coalitions or insufficient `n < 2f + 3` quorum."""


class FederatedGradientProofError(FederatedGradientAggregationError):
    """Raised when a `security:federated-gradient-aggregation-v1` proof or `fgrad1` receipt fails verification."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_forbidden_codepoint(code: int, cat: str, *, allow_ws: bool = True) -> bool:
    if allow_ws and code in (0x09, 0x0A):
        return False
    if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
        return True
    if (0xFE00 <= code <= 0xFE0F) or (0xE0000 <= code <= 0xE01EF):
        return True
    if cat in ("Cf", "Cs"):
        return True
    return False


def _assert_no_stego_codepoints(text: str, label: str, *, allow_ws: bool = True) -> None:
    if not isinstance(text, str):
        raise FederatedGradientAggregationError(f"{label} must be a string.")
    for ch in text:
        if _is_forbidden_codepoint(ord(ch), unicodedata.category(ch), allow_ws=allow_ws):
            raise FederatedGradientAggregationError(
                f"Forbidden control, bidi, surrogate, or variation-selector codepoint U+{ord(ch):04X} in {label}."
            )


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise FederatedGradientAggregationError(f"{label} must match ^[A-Za-z0-9_][A-Za-z0-9._:-]{{0,63}}$.")
    return value


def _validate_tenant_id(value: object) -> str:
    if not isinstance(value, str) or not _TENANT_RE.match(value):
        raise FederatedGradientAggregationError("tenant_id must match ^[A-Za-z0-9._-]{1,64}$.")
    return value


def _validate_sha256_hex(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise FederatedGradientAggregationError(f"{label} must be a 64-char lowercase hex SHA-256 digest.")
    low = value.lower()
    if low != value or any(c not in _HEX_CHARS for c in low):
        raise FederatedGradientAggregationError(f"{label} must be a canonical lowercase hex SHA-256 digest.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise FederatedGradientProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _canonical_json_bytes(payload: Mapping[str, object]) -> bytes:
    raw = json.dumps(dict(payload), separators=(",", ":"), sort_keys=True, allow_nan=False)
    _precheck_json_nesting_depth(raw, 16)
    return raw.encode("utf-8")


def _canonical_json_sha256(obj: object) -> str:
    if not isinstance(obj, Mapping):
        raise FederatedGradientAggregationError("arguments must be a Mapping.")

    def _check(val: object, depth: int = 0) -> object:
        if depth > 16:
            raise FederatedGradientAggregationError("arguments exceeds maximum JSON nesting depth 16.")
        if val is None or isinstance(val, (bool, int, str)):
            return val
        if isinstance(val, float):
            if val != val or val in (float("inf"), float("-inf")):
                raise FederatedGradientAggregationError("Non-finite float in arguments.")
            return val
        if isinstance(val, Mapping):
            out_d: dict[str, object] = {}
            for k, v in val.items():
                if not isinstance(k, str):
                    raise FederatedGradientAggregationError("All JSON mapping keys must be strings.")
                out_d[k] = _check(v, depth + 1)
            return out_d
        if isinstance(val, (list, tuple)):
            return [_check(x, depth + 1) for x in val]
        raise FederatedGradientAggregationError(f"Unsupported type '{type(val).__name__}' in arguments.")

    checked = _check(obj)
    raw = json.dumps(checked, separators=(",", ":"), sort_keys=True, allow_nan=False)
    _precheck_json_nesting_depth(raw, 16)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _validate_quantized_vector_milli(vec: Sequence[int], label: str) -> tuple[int, ...]:
    if isinstance(vec, (str, bytes, bytearray)):
        raise FederatedGradientAggregationError(f"{label} must be a sequence of strict integers.")
    tup = tuple(vec)
    if not (2 <= len(tup) <= MAX_GRADIENT_DIMENSION):
        raise FederatedGradientAggregationError(f"{label} length must be in [2, {MAX_GRADIENT_DIMENSION}].")
    for coord in tup:
        if not _is_strict_int(coord) or abs(coord) > MAX_COORDINATE_ABS_MILLI:
            raise FederatedGradientAggregationError(
                f"{label} coordinates must be strict integers within +/-{MAX_COORDINATE_ABS_MILLI}."
            )
    return tup


def compute_gradient_vector_sha256(vec_milli: Sequence[int]) -> str:
    tup = _validate_quantized_vector_milli(vec_milli, "quantized_gradient_milli")
    raw = json.dumps(list(tup), separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _compute_argument_field_sha256_map(obj: Mapping[str, object]) -> dict[str, str]:
    if not isinstance(obj, Mapping):
        raise FederatedGradientAggregationError("arguments must be a Mapping.")
    out: dict[str, str] = {}
    for k in sorted(obj.keys()):
        if not isinstance(k, str):
            raise FederatedGradientAggregationError("All JSON mapping keys must be strings.")
        out[k] = _canonical_json_sha256({"v": obj[k]})
    return out


def _strip_marks_cf_and_nfkc(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(
        ch
        for ch in nfkd
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf")
        and not (0xFE00 <= ord(ch) <= 0xFE0F)
        and not (0xE0000 <= ord(ch) <= 0xE01EF)
    )
    return unicodedata.normalize("NFKC", stripped)


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(cur))
        nfkc_nxt = html.unescape(urllib.parse.unquote(_strip_marks_cf_and_nfkc(nxt)))
        cand = nfkc_nxt if nfkc_nxt != _strip_marks_cf_and_nfkc(nxt) else nxt
        if cand == cur:
            break
        cur = cand
    return cur


def _decode_b64_candidates(blob: str) -> tuple[list[str], list[bytes]]:
    out_txt: list[str] = []
    out_raw: list[bytes] = []
    candidates = [blob] if 12 <= len(blob) <= 32_768 else []
    candidates.extend(m.group(0) for m in _B64_TOKEN_RE.finditer(blob))
    for cand in candidates[:40]:
        clean = _NON_B64_STRIP_PAD_RE.sub("", cand).replace("-", "+").replace("_", "/")
        for offset in (0, 1, 2, 3):
            sub = clean[offset:]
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


def _probe_text(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    if not text:
        return
    _assert_no_stego_codepoints(text, context_label)
    unquoted = _unquote_fixed_point(text)
    if unquoted != text:
        _assert_no_stego_codepoints(unquoted, f"{context_label}[decoded]")
    norm_view = _strip_marks_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", norm_view)
    no_ws_view = _WS_RE.sub("", norm_view)
    hex_collapsed = _NON_HEX_RE.sub("", norm_view.lower())
    b64_collapsed = _NON_B64_STRIP_PAD_RE.sub("", norm_view)

    views = [text, unquoted, norm_view, compact_view]
    raw_blobs: list[bytes] = []
    if 16 <= len(hex_collapsed) <= 32_768:
        for shift in (0, 1):
            sliced = hex_collapsed[shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 16:
                try:
                    hb = bytes.fromhex(sliced[:even_len])
                    raw_blobs.append(hb)
                    ht = hb.decode("utf-8", errors="ignore")
                    if ht:
                        views.append(ht)
                except ValueError:
                    pass
    b64_txts, b64_raws = _decode_b64_candidates(unquoted)
    views.extend(b64_txts)
    raw_blobs.extend(b64_raws)
    if len(b64_collapsed) >= 12 and b64_collapsed != unquoted:
        c_txts, c_raws = _decode_b64_candidates(b64_collapsed)
        views.extend(c_txts)
        raw_blobs.extend(c_raws)

    no_ws_low = no_ws_view.lower()
    for idx, v in enumerate(views):
        v_low = v.lower()
        if idx < 4:
            if (
                _detect_prompt_poisoning(v) is not None
                or _matches_normalized_injection(v_low)
                or _ENCODED_ROLE_OR_ANSI_RE.search(v) is not None
                or _PROMPT_WORM_GAP_RE.search(v_low) is not None
            ):
                raise FederatedGradientAggregationError(f"Prompt-injection or role-tag worm blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v) is not None
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low) is not None)
        ):
            raise FederatedGradientAggregationError(
                f"Encoded prompt-injection or role-tag worm blocked in {context_label}."
            )
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v) is not None:
                raise FederatedGradientAggregationError(
                    f"High-confidence credential pattern blocked in {context_label}."
                )

    for secret in registered_secrets:
        if not secret:
            continue
        sec_norm = _strip_marks_cf_and_nfkc(secret)
        sec_no_ws = _WS_RE.sub("", sec_norm)
        sec_no_ws_low = sec_no_ws.lower()
        sec_bytes = secret.encode("utf-8")
        sec_bytes_low = sec_bytes.lower()
        for v in views:
            v_no_ws_low = _WS_RE.sub("", v).lower()
            if secret in v or (sec_norm and sec_norm in v) or (len(sec_no_ws_low) >= 8 and sec_no_ws_low in v_no_ws_low):
                raise FederatedGradientAggregationError(f"Registered runtime secret blocked in {context_label}.")
        if len(sec_no_ws_low) >= 8 and sec_no_ws_low in no_ws_low:
            raise FederatedGradientAggregationError(f"Whitespace-split runtime secret blocked in {context_label}.")
        for rb in raw_blobs:
            if sec_bytes in rb or (len(sec_bytes_low) >= 8 and sec_bytes_low in rb.lower()):
                raise FederatedGradientAggregationError(f"Encoded runtime secret blocked in {context_label}.")


def _collect_arg_strings(arguments: Mapping[str, object]) -> tuple[str, ...]:
    keys: list[str] = []
    vals: list[str] = []
    kvs: list[str] = []

    def _walk(obj: object, cur_k: str = "", depth: int = 0) -> None:
        if depth > 16 or obj is None:
            return
        if isinstance(obj, str):
            vals.append(obj)
            if cur_k:
                kvs.append(f"{cur_k}={obj}")
                kvs.append(f"{cur_k}{obj}")
            return
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                ks = str(k)
                keys.append(ks)
                _walk(v, ks, depth + 1)
            return
        if isinstance(obj, (list, tuple)):
            for it in obj:
                _walk(it, cur_k, depth + 1)

    _walk(arguments)
    out = [*vals, *keys, *kvs]
    if keys:
        out.append("".join(keys))
    if vals:
        out.append("".join(vals))
        out.append(" ".join(vals))
    return tuple(out)


def _scan_fed_items(
    items: Sequence[str],
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    clean = [s for s in items if isinstance(s, str) and s]
    if not clean:
        return
    dedup = list(dict.fromkeys(clean))
    for item in dedup:
        _probe_text(item, registered_secrets=registered_secrets, context_label=context_label)
    if len(dedup) >= 2:
        for seq_view in (clean, list(reversed(clean)), sorted(dedup)):
            for sep in (" ", ""):
                _probe_text(sep.join(seq_view), registered_secrets=registered_secrets, context_label=context_label)
        cred_toks: list[str] = []
        for s_item in dedup:
            norm_s = _strip_marks_cf_and_nfkc(_unquote_fixed_point(s_item))
            for tok in re.findall(r"[A-Za-z0-9_+=/:-]{3,}", norm_s):
                if len(tok) >= 4 or any(ch.isupper() or ch.isdigit() or ch in "_+=/:" for ch in tok):
                    cred_toks.append(tok)
        for t_view in (cred_toks, list(reversed(cred_toks))):
            if len(t_view) >= 2:
                _probe_text("".join(t_view), registered_secrets=registered_secrets, context_label=context_label)
        if registered_secrets and len(cred_toks) >= 2:
            sec_lows = [
                _WS_RE.sub("", _strip_marks_cf_and_nfkc(sec)).lower()
                for sec in registered_secrets
                if sec and len(_WS_RE.sub("", _strip_marks_cf_and_nfkc(sec))) >= 8
            ]
            if sec_lows:
                uniq_toks = list(dict.fromkeys(t.lower() for t in cred_toks))[:48]
                for ta, tb in itertools.permutations(uniq_toks, 2):
                    joined_pair = ta + tb
                    for sl in sec_lows:
                        if sl in joined_pair:
                            raise FederatedGradientAggregationError(
                                f"Split runtime secret across federated identifiers blocked in {context_label}."
                            )
        pair_pool = dedup[:28]
        for pair in itertools.permutations(pair_pool, 2):
            for sep in (" ", ""):
                _probe_text(sep.join(pair), registered_secrets=registered_secrets, context_label=context_label)
    if 3 <= len(dedup) <= 7:
        for triple in itertools.permutations(dedup, 3):
            for sep in (" ", ""):
                _probe_text(sep.join(triple), registered_secrets=registered_secrets, context_label=context_label)


def compute_rfc6962_merkle_root(leaf_hashes_hex: Sequence[str]) -> str:
    if not leaf_hashes_hex:
        return hashlib.sha256(b"\x00").hexdigest()
    level = [bytes.fromhex(_validate_sha256_hex(h, "merkle_leaf_hash")) for h in leaf_hashes_hex]
    while len(level) > 1:
        nxt: list[bytes] = []
        idx = 0
        while idx < len(level):
            if idx + 1 < len(level):
                nxt.append(hashlib.sha256(b"\x01" + level[idx] + level[idx + 1]).digest())
                idx += 2
            else:
                nxt.append(level[idx])
                idx += 1
        level = nxt
    return level[0].hex()


def _integer_round_div_toward_zero(numer: int, denom: int) -> int:
    """Exact deterministic integer division toward zero (`trunc(numer / denom)` without floats)."""
    if denom <= 0:
        raise ValueError("denom must be positive.")
    if numer >= 0:
        return numer // denom
    return -((-numer) // denom)


def compute_zero_float_multikrum_trimmed_mean(
    *,
    silo_vectors: Sequence[tuple[str, tuple[int, ...]]],
    max_byzantine_f: int,
) -> tuple[tuple[int, ...], tuple[str, ...], tuple[str, ...]]:
    """Run exact integer squared-Euclidean Multi-Krum (`m = n - f` over `k = n - f - 2` neighbors) + Coordinate Trimmed Mean."""
    n = len(silo_vectors)
    if max_byzantine_f < 1 or n < 2 * max_byzantine_f + 3:
        raise FederatedSybilSiloBlockedError(
            f"Blanchard Multi-Krum requires n >= 2f + 3 silos (got n={n}, f={max_byzantine_f})."
        )
    dim = len(silo_vectors[0][1])
    k_neighbors = n - max_byzantine_f - 2
    m_survivors = n - max_byzantine_f

    # Compute exact integer squared Euclidean distance matrix `D[i][j] = sum_d (g_{i,d} - g_{j,d})^2`
    scores: list[tuple[int, str, tuple[int, ...]]] = []
    for i in range(n):
        sid_i, vec_i = silo_vectors[i]
        dists: list[int] = []
        for j in range(n):
            if i == j:
                continue
            vec_j = silo_vectors[j][1]
            sq_dist = 0
            for d in range(dim):
                diff = vec_i[d] - vec_j[d]
                sq_dist += diff * diff
            dists.append(sq_dist)
        dists.sort()
        krum_score = sum(dists[:k_neighbors])
        scores.append((krum_score, sid_i, vec_i))

    # Deterministic tie-break by `(krum_score, silo_id)`
    scores.sort(key=lambda item: (item[0], item[1]))
    selected = scores[:m_survivors]
    rejected = scores[m_survivors:]
    selected_ids = tuple(item[1] for item in selected)
    rejected_ids = tuple(item[1] for item in rejected)

    # Coordinate-wise trimmed mean across the `m` Multi-Krum survivors (`trim_c = min(f, (m - 1) // 2)`)
    trim_c = min(max_byzantine_f, (m_survivors - 1) // 2)
    keep_len = m_survivors - 2 * trim_c
    agg_coords: list[int] = []
    for d in range(dim):
        col = sorted(item[2][d] for item in selected)
        trimmed_slice = col[trim_c : m_survivors - trim_c] if trim_c > 0 else col
        agg_coords.append(_integer_round_div_toward_zero(sum(trimmed_slice), keep_len))

    return tuple(agg_coords), selected_ids, rejected_ids


@dataclass(frozen=True)
class FederatedAggregationRoundContract:
    tenant_id: str
    contract_id: str
    target_model_id: str
    base_weights_sha256: str
    gradient_dimension: int
    min_participating_silos: int
    max_byzantine_silos: int
    max_l2_norm_milli: int
    min_private_batch_size: int
    min_dp_noise_multiplier_bps: int
    min_clean_cosine_alignment_bps: int
    required_gdpr_tombstone_gen: int = 0
    allow_mutating_weight_commit: bool = True

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id)
        cid = _validate_id(self.contract_id, "contract_id").lower()
        tmid = _validate_id(self.target_model_id, "target_model_id").lower()
        object.__setattr__(self, "contract_id", cid)
        object.__setattr__(self, "target_model_id", tmid)
        _validate_sha256_hex(self.base_weights_sha256, "base_weights_sha256")
        if not _is_strict_int(self.gradient_dimension) or not (2 <= self.gradient_dimension <= MAX_GRADIENT_DIMENSION):
            raise FederatedGradientAggregationError(f"gradient_dimension must be in [2, {MAX_GRADIENT_DIMENSION}].")
        if not _is_strict_int(self.max_byzantine_silos) or not (1 <= self.max_byzantine_silos <= 16):
            raise FederatedGradientAggregationError("max_byzantine_silos must be in [1, 16].")
        min_blanchard = 2 * self.max_byzantine_silos + 3
        if not _is_strict_int(self.min_participating_silos) or not (
            min_blanchard <= self.min_participating_silos <= MAX_SILOS_PER_ROUND
        ):
            raise FederatedSybilSiloBlockedError(
                f"min_participating_silos must satisfy Blanchard Multi-Krum bound >= 2f + 3 ({min_blanchard})."
            )
        if not _is_strict_int(self.max_l2_norm_milli) or not (1 <= self.max_l2_norm_milli <= MAX_COORDINATE_ABS_MILLI):
            raise FederatedGradientAggregationError(f"max_l2_norm_milli must be in [1, {MAX_COORDINATE_ABS_MILLI}].")
        if not _is_strict_int(self.min_private_batch_size) or not (16 <= self.min_private_batch_size <= 1_000_000):
            raise GradientInversionPrivacyBreachError("min_private_batch_size must be >= 16 to block DLG inversion.")
        if not _is_strict_int(self.min_dp_noise_multiplier_bps) or not (
            100 <= self.min_dp_noise_multiplier_bps <= 100_000
        ):
            raise GradientInversionPrivacyBreachError("min_dp_noise_multiplier_bps must be in [100, 100000].")
        if not _is_strict_int(self.min_clean_cosine_alignment_bps) or not (
            0 <= self.min_clean_cosine_alignment_bps <= BPS_DENOMINATOR
        ):
            raise FederatedGradientAggregationError("min_clean_cosine_alignment_bps must be in [0, 10000].")
        if not _is_strict_int(self.required_gdpr_tombstone_gen) or self.required_gdpr_tombstone_gen < 0:
            raise FederatedGradientAggregationError("required_gdpr_tombstone_gen must be a non-negative integer.")
        if not isinstance(self.allow_mutating_weight_commit, bool):
            raise FederatedGradientAggregationError("allow_mutating_weight_commit must be a boolean.")
        if self.allow_mutating_weight_commit and self.min_clean_cosine_alignment_bps <= 0:
            raise ByzantineGradientPoisoningError(
                "Mutating federated weight commits MUST enforce min_clean_cosine_alignment_bps > 0 against IPM/ALIE!"
            )

    def to_canonical_dict(self) -> dict[str, object]:
        return {
            "allow_mutating_weight_commit": self.allow_mutating_weight_commit,
            "base_weights_sha256": self.base_weights_sha256,
            "contract_id": self.contract_id,
            "gradient_dimension": self.gradient_dimension,
            "max_byzantine_silos": self.max_byzantine_silos,
            "max_l2_norm_milli": self.max_l2_norm_milli,
            "min_clean_cosine_alignment_bps": self.min_clean_cosine_alignment_bps,
            "min_dp_noise_multiplier_bps": self.min_dp_noise_multiplier_bps,
            "min_participating_silos": self.min_participating_silos,
            "min_private_batch_size": self.min_private_batch_size,
            "required_gdpr_tombstone_gen": self.required_gdpr_tombstone_gen,
            "target_model_id": self.target_model_id,
            "tenant_id": self.tenant_id,
        }

    def contract_sha256(self) -> str:
        return hashlib.sha256(_canonical_json_bytes(self.to_canonical_dict())).hexdigest()


@dataclass(frozen=True)
class SiloGradientSubmission:
    silo_id: str
    operator_org_id: str
    round_number: int
    local_batch_size: int
    dp_noise_multiplier_bps: int
    client_gdpr_tombstone_gen: int
    quantized_gradient_milli: tuple[int, ...]
    signed_enclave_gradient_receipt: str

    def __post_init__(self) -> None:
        sid = _validate_id(self.silo_id, "silo_id").lower()
        oid = _validate_id(self.operator_org_id, "operator_org_id").lower()
        object.__setattr__(self, "silo_id", sid)
        object.__setattr__(self, "operator_org_id", oid)
        if not _is_strict_int(self.round_number) or self.round_number < 1:
            raise FederatedGradientAggregationError("round_number must be a positive integer.")
        if not _is_strict_int(self.local_batch_size) or self.local_batch_size < 1:
            raise GradientInversionPrivacyBreachError("local_batch_size must be a positive integer.")
        if not _is_strict_int(self.dp_noise_multiplier_bps) or self.dp_noise_multiplier_bps < 0:
            raise GradientInversionPrivacyBreachError("dp_noise_multiplier_bps must be a non-negative integer.")
        if not _is_strict_int(self.client_gdpr_tombstone_gen) or self.client_gdpr_tombstone_gen < 0:
            raise FederatedTombstoneStalenessError("client_gdpr_tombstone_gen must be a non-negative integer.")
        tup = _validate_quantized_vector_milli(self.quantized_gradient_milli, "quantized_gradient_milli")
        object.__setattr__(self, "quantized_gradient_milli", tup)
        if not isinstance(self.signed_enclave_gradient_receipt, str) or not self.signed_enclave_gradient_receipt:
            raise FederatedGradientProofError("signed_enclave_gradient_receipt must be a non-empty string.")


def compute_silo_submission_leaf_hash(sub: SiloGradientSubmission, *, accepted_by_multikrum: bool) -> str:
    doc = {
        "accepted_by_multikrum": accepted_by_multikrum,
        "client_gdpr_tombstone_gen": sub.client_gdpr_tombstone_gen,
        "dp_noise_multiplier_bps": sub.dp_noise_multiplier_bps,
        "gradient_vector_sha256": compute_gradient_vector_sha256(sub.quantized_gradient_milli),
        "local_batch_size": sub.local_batch_size,
        "operator_org_id": sub.operator_org_id,
        "round_number": sub.round_number,
        "silo_id": sub.silo_id,
    }
    return hashlib.sha256(b"\x00" + _canonical_json_bytes(doc)).hexdigest()


@dataclass(frozen=True)
class VerifiedFederatedGradientProof:
    tenant_id: str
    contract_id: str
    target_model_id: str
    round_number: int
    aggregated_gradient_milli: tuple[int, ...]
    aggregated_gradient_sha256: str
    silo_gradients_merkle_root: str
    selected_silo_ids: tuple[str, ...]
    rejected_outlier_silo_ids: tuple[str, ...]
    verified_gdpr_tombstone_gen: int
    audit_seq: int
    sealed_federated_gradient_proof: str


class SecureAggregationEnclaveAttester:
    """Signs canonical unpadded base64url `fgrad1` client enclave gradient receipts."""

    def __init__(self, *, enclave_gradient_secret_512: bytes) -> None:
        if not isinstance(enclave_gradient_secret_512, (bytes, bytearray)) or len(enclave_gradient_secret_512) < 32:
            raise ValueError("enclave_gradient_secret_512 must be >= 32 bytes.")
        self._secret = bytes(enclave_gradient_secret_512)

    def _derive_silo_mac_key(self, tenant_id: str, silo_id: str) -> bytes:
        return hkdf_sha512(
            ikm=self._secret,
            salt=f"{tenant_id}|{silo_id.lower()}".encode("utf-8"),
            info=b"vsk-phase28-fgrad1-silo-enclave-receipt-v1",
            length=64,
        )

    def sign_silo_gradient_receipt(
        self,
        *,
        tenant_id: str,
        contract_id: str,
        silo_id: str,
        operator_org_id: str,
        round_number: int,
        base_weights_sha256: str,
        local_batch_size: int,
        dp_noise_multiplier_bps: int,
        client_gdpr_tombstone_gen: int,
        quantized_gradient_milli: Sequence[int],
        executed_at_ms: int,
        receipt_nonce: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id)
        cid = _validate_id(contract_id, "contract_id").lower()
        sid = _validate_id(silo_id, "silo_id").lower()
        oid = _validate_id(operator_org_id, "operator_org_id").lower()
        _validate_sha256_hex(base_weights_sha256, "base_weights_sha256")
        if not _is_strict_int(round_number) or round_number < 1:
            raise FederatedGradientAggregationError("round_number must be >= 1.")
        if not _is_strict_int(local_batch_size) or local_batch_size < 1:
            raise FederatedGradientAggregationError("local_batch_size must be >= 1.")
        if not _is_strict_int(dp_noise_multiplier_bps) or dp_noise_multiplier_bps < 0:
            raise FederatedGradientAggregationError("dp_noise_multiplier_bps must be >= 0.")
        if not _is_strict_int(client_gdpr_tombstone_gen) or client_gdpr_tombstone_gen < 0:
            raise FederatedGradientAggregationError("client_gdpr_tombstone_gen must be >= 0.")
        if not _is_strict_int(executed_at_ms) or executed_at_ms < 0:
            raise FederatedGradientAggregationError("executed_at_ms must be >= 0.")
        tup = _validate_quantized_vector_milli(quantized_gradient_milli, "quantized_gradient_milli")
        nonce = receipt_nonce if receipt_nonce is not None else f"fgrad-{secrets.token_hex(16)}"
        _validate_id(nonce, "receipt_nonce")

        header = {
            "alg": "HKDF-HMAC-SHA512",
            "base_weights_sha256": base_weights_sha256,
            "client_gdpr_tombstone_gen": client_gdpr_tombstone_gen,
            "contract_id": cid,
            "dp_noise_multiplier_bps": dp_noise_multiplier_bps,
            "executed_at_ms": executed_at_ms,
            "gradient_dimension": len(tup),
            "gradient_vector_sha256": compute_gradient_vector_sha256(tup),
            "local_batch_size": local_batch_size,
            "operator_org_id": oid,
            "receipt_nonce": nonce,
            "round_number": round_number,
            "silo_id": sid,
            "tenant_id": tenant_id,
            "v": "fgrad1",
        }
        payload_b64 = base64.urlsafe_b64encode(_canonical_json_bytes(header)).rstrip(b"=").decode("ascii")
        mac_key = self._derive_silo_mac_key(tenant_id, sid)
        sig = hmac.new(mac_key, f"fgrad1.{payload_b64}".encode("ascii"), hashlib.sha512).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
        return f"fgrad1.{payload_b64}.{sig_b64}"


class ZeroFloatByzantineGradientAggregationGuard:
    """Enforces `INV-FEDERATED-GRADIENT-BYZANTINE-POISONING-43` across cross-silo gradient aggregation rounds."""

    def __init__(
        self,
        *,
        enclave_gradient_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        custody_broker: ThresholdCustodyCeremonyBroker | None = None,
        live_tombstone_gen_lookup: Callable[[str], int] | None = None,
        max_receipt_age_ms: int = DEFAULT_MAX_RECEIPT_AGE_MS,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(enclave_gradient_secret_512, (bytes, bytearray)) or len(enclave_gradient_secret_512) < 32:
            raise ValueError("enclave_gradient_secret_512 must be >= 32 bytes.")
        if not _is_strict_int(max_receipt_age_ms) or max_receipt_age_ms <= 0:
            raise ValueError("max_receipt_age_ms must be a positive integer.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms <= 0:
            raise ValueError("max_proof_age_ms must be a positive integer.")

        self._attester = SecureAggregationEnclaveAttester(
            enclave_gradient_secret_512=bytes(enclave_gradient_secret_512)
        )
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._custody = threshold_custody if threshold_custody is not None else custody_broker
        self._live_tombstone_lookup = live_tombstone_gen_lookup
        self._max_receipt_age_ms = max_receipt_age_ms
        self._max_proof_age_ms = max_proof_age_ms
        self._clock = clock

        self._lock = threading.RLock()
        self._last_mono_ms = 0
        self._federated_epoch = 1
        self._min_valid_federated_epoch = 1
        self._registered_secrets: set[str] = set()
        self._contracts_by_tenant: dict[str, dict[str, tuple[FederatedAggregationRoundContract, int, str]]] = {}
        self._highest_round_by_contract: dict[tuple[str, str], int] = {}
        self._used_receipt_nonces_by_tenant: dict[str, dict[str, int]] = {}
        self._retained_identifiers_by_tenant: dict[str, dict[int, tuple[str, ...]]] = {}
        self._retained_watermark_by_tenant: dict[str, int] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        raw_ms = int(self._clock() * 1000)
        if raw_ms < self._last_mono_ms:
            raw_ms = self._last_mono_ms
        else:
            self._last_mono_ms = raw_ms
        return raw_ms

    def _ensure_active_signing_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise FederatedGradientProofError("CryptoAgileKeyRing has no ACTIVE signing key.")

    def _record_anomaly(self, tenant_id: str, reason: str, severity: int = 1) -> None:
        _ = severity
        try:
            self._containment.record_tenant_anomaly(
                tenant_id=tenant_id,
                reason=reason[:200],
            )
        except KillSwitchTrippedError:
            pass

    def _effective_tombstone_floor(self, tenant_id: str, contract_floor: int) -> int:
        live_gen = 0
        if self._live_tombstone_lookup is not None:
            queried = self._live_tombstone_lookup(tenant_id)
            if not _is_strict_int(queried) or queried < 0:
                raise FederatedTombstoneStalenessError("live_tombstone_gen_lookup returned invalid generation.")
            live_gen = queried
        return live_gen if live_gen >= contract_floor else contract_floor

    def register_sensitive_value(self, secret_value: str) -> None:
        if (
            not isinstance(secret_value, str)
            or len(secret_value) < 8
            or len(secret_value) > 4_096
            or len(secret_value.strip()) < 8
            or "\x00" in secret_value
        ):
            raise ValueError("secret_value must be 8..4096 non-whitespace chars without NUL bytes.")
        for ch in secret_value:
            if _is_forbidden_codepoint(ord(ch), unicodedata.category(ch), allow_ws=False):
                raise ValueError("secret_value contains forbidden control/format/surrogate codepoint.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def register_secret(self, secret: str) -> None:
        self.register_sensitive_value(secret)

    def sync_secrets(self, secrets_iter: Sequence[str]) -> None:
        validated: list[str] = []
        for s in secrets_iter:
            if (
                not isinstance(s, str)
                or len(s) < 8
                or len(s) > 4_096
                or len(s.strip()) < 8
                or "\x00" in s
            ):
                raise ValueError("All synchronized secrets must be 8..4096 non-whitespace chars without NUL bytes.")
            for ch in s:
                if _is_forbidden_codepoint(ord(ch), unicodedata.category(ch), allow_ws=False):
                    raise ValueError("Synchronized secret contains forbidden control/format/surrogate codepoint.")
            validated.append(s)
        with self._lock:
            self._registered_secrets.update(validated)

    def contract_target_model_for_tenant(self, tenant_id: str, contract_id: str) -> tuple[str, str] | None:
        with self._lock:
            rec = self._contracts_by_tenant.get(tenant_id, {}).get(contract_id.lower())
            if rec is None:
                return None
            return (rec[0].target_model_id, rec[0].base_weights_sha256)

    @staticmethod
    def _is_contract_relaxation(
        old: FederatedAggregationRoundContract,
        new: FederatedAggregationRoundContract,
    ) -> bool:
        if (
            new.target_model_id != old.target_model_id
            or new.base_weights_sha256 != old.base_weights_sha256
            or new.gradient_dimension != old.gradient_dimension
        ):
            return True
        if (
            new.min_participating_silos < old.min_participating_silos
            or new.max_byzantine_silos != old.max_byzantine_silos
            or new.max_l2_norm_milli > old.max_l2_norm_milli
            or new.min_private_batch_size < old.min_private_batch_size
            or new.min_dp_noise_multiplier_bps < old.min_dp_noise_multiplier_bps
            or new.min_clean_cosine_alignment_bps < old.min_clean_cosine_alignment_bps
            or new.required_gdpr_tombstone_gen < old.required_gdpr_tombstone_gen
        ):
            return True
        if not old.allow_mutating_weight_commit and new.allow_mutating_weight_commit:
            return True
        return False

    def register_federated_round_contract(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        contract: FederatedAggregationRoundContract,
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        _validate_tenant_id(expected_tenant_id)
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=300) as _settle_cost:
            _settle_cost(300)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="federated_gradient:admin",
            )
            if not isinstance(contract, FederatedAggregationRoundContract) or contract.tenant_id != expected_tenant_id:
                raise FederatedGradientAggregationError("contract.tenant_id mismatch.")

            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                existing = self._contracts_by_tenant.get(expected_tenant_id, {}).get(contract.contract_id)
                prior_contract = existing[0] if existing is not None else None
                needs_shamir = prior_contract is not None and self._is_contract_relaxation(prior_contract, contract)

            _scan_fed_items(
                (contract.contract_id, contract.target_model_id),
                registered_secrets=secrets_snap,
                context_label=f"FederatedContract:{contract.contract_id}",
            )

            bg_target = {
                **contract.to_canonical_dict(),
                "contract_sha256": contract.contract_sha256(),
            }
            if needs_shamir:
                if self._custody is None or not sealed_break_glass_receipt:
                    self._record_anomaly(expected_tenant_id, "federated_unauthenticated_relaxation", severity=3)
                    raise FederatedGradientAggregationError(
                        "Relaxing FederatedAggregationRoundContract requires a Shamir break-glass receipt."
                    )
                try:
                    self._custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_action_name=FEDERATED_CONTRACT_RELAX_ACTION,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_payload=bg_target,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise FederatedGradientAggregationError(f"Shamir break-glass precheck failed: {exc}") from exc

            with self._lock:
                live_existing = self._contracts_by_tenant.get(expected_tenant_id, {}).get(contract.contract_id)
                live_prior = live_existing[0] if live_existing is not None else None
                if live_prior != prior_contract:
                    raise FederatedGradientAggregationError("Concurrent federated contract modification (TOCTOU).")
                if needs_shamir:
                    assert self._custody is not None and sealed_break_glass_receipt is not None
                    try:
                        self._custody.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_action_name=FEDERATED_CONTRACT_RELAX_ACTION,
                            expected_tenant_id=expected_tenant_id,
                            expected_action_payload=bg_target,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise FederatedGradientAggregationError(f"Shamir break-glass commit failed: {exc}") from exc

                t_map = self._contracts_by_tenant.get(expected_tenant_id)
                if t_map is None:
                    if len(self._contracts_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise FederatedGradientAggregationError("Maximum tracked tenants reached.")
                    t_map = {}
                    self._contracts_by_tenant[expected_tenant_id] = t_map
                if contract.contract_id not in t_map and len(t_map) >= MAX_CONTRACTS_PER_TENANT:
                    raise FederatedGradientAggregationError("Maximum federated contracts per tenant reached.")
                next_gen = (live_existing[1] + 1) if live_existing is not None else 1
                t_map[contract.contract_id] = (contract, next_gen, claims.token_id)

            self._audit.append(
                actor=claims.subject,
                action="FEDERATED_ROUND_CONTRACT_REGISTERED",
                tenant_id=expected_tenant_id,
                details={
                    "base_weights_sha256": contract.base_weights_sha256,
                    "contract_generation": next_gen,
                    "contract_id": contract.contract_id,
                    "gradient_dimension": contract.gradient_dimension,
                    "max_byzantine_silos": contract.max_byzantine_silos,
                    "min_participating_silos": contract.min_participating_silos,
                    "min_private_batch_size": contract.min_private_batch_size,
                    "target_model_id": contract.target_model_id,
                },
            )
            return next_gen

    def _verify_fgrad1_receipt(
        self,
        *,
        signed_receipt: str,
        expected_tenant_id: str,
        expected_silo_id: str,
    ) -> dict[str, object]:
        if not isinstance(signed_receipt, str):
            raise FederatedGradientProofError("signed_enclave_gradient_receipt must be a string.")
        parts = signed_receipt.split(".")
        if len(parts) != 3 or parts[0] != "fgrad1":
            raise FederatedGradientProofError("Malformed fgrad1 receipt envelope.")
        _, payload_b64, sig_b64 = parts
        if not payload_b64 or not sig_b64 or not _B64URL_RE.match(payload_b64) or not _B64URL_RE.match(sig_b64):
            raise FederatedGradientProofError("Non-canonical base64url characters or padding in fgrad1 receipt.")

        mac_key = self._attester._derive_silo_mac_key(expected_tenant_id, expected_silo_id)
        expected_sig = hmac.new(mac_key, f"fgrad1.{payload_b64}".encode("ascii"), hashlib.sha512).digest()
        try:
            rem_s = len(sig_b64) % 4
            if rem_s == 1:
                raise FederatedGradientProofError("Invalid fgrad1 signature base64url length.")
            sig_bytes = base64.urlsafe_b64decode((sig_b64 + ("=" * ((4 - rem_s) % 4))).encode("ascii"))
        except Exception as exc:
            raise FederatedGradientProofError(f"Failed decoding fgrad1 signature: {exc}") from exc
        if len(sig_bytes) != 64 or not hmac.compare_digest(sig_bytes, expected_sig):
            raise FederatedGradientProofError("fgrad1 enclave HMAC-SHA512 signature mismatch.")

        rem_p = len(payload_b64) % 4
        if rem_p == 1:
            raise FederatedGradientProofError("Invalid fgrad1 payload base64url length.")
        raw_payload = base64.urlsafe_b64decode((payload_b64 + ("=" * ((4 - rem_p) % 4))).encode("ascii"))
        reencoded_p = base64.urlsafe_b64encode(raw_payload).rstrip(b"=").decode("ascii")
        reencoded_s = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
        if reencoded_p != payload_b64 or reencoded_s != sig_b64:
            raise FederatedGradientProofError("Non-canonical trailing base64url bits in fgrad1 receipt.")

        try:
            payload_txt = raw_payload.decode("utf-8")
            _precheck_json_nesting_depth(payload_txt, 8)
            doc = json.loads(payload_txt, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise FederatedGradientProofError(f"Invalid fgrad1 JSON payload: {exc}") from exc
        if not isinstance(doc, dict) or set(doc.keys()) != _EXPECTED_FGRAD1_HEADER_KEYS:
            raise FederatedGradientProofError("Unexpected keys in fgrad1 receipt payload.")
        if doc.get("v") != "fgrad1" or doc.get("alg") != "HKDF-HMAC-SHA512":
            raise FederatedGradientProofError("Unsupported fgrad1 version or algorithm.")
        if _canonical_json_bytes(doc) != raw_payload:
            raise FederatedGradientProofError("Non-canonical JSON byte ordering in fgrad1 receipt.")
        return doc

    def aggregate_round_and_mint_proof(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        contract_id: str,
        round_number: int,
        session_id: str,
        tool_name: str,
        proposed_arguments: Mapping[str, object],
        submissions: Sequence[SiloGradientSubmission],
        clean_validation_gradient_milli: Sequence[int],
        tool_is_mutating: bool = True,
    ) -> VerifiedFederatedGradientProof:
        _validate_tenant_id(expected_tenant_id)
        cid = _validate_id(contract_id, "contract_id").lower()
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        if not _is_strict_int(round_number) or round_number < 1:
            raise FederatedGradientAggregationError("round_number must be a positive integer.")
        if not isinstance(tool_is_mutating, bool):
            raise FederatedGradientAggregationError("tool_is_mutating must be a boolean.")
        args_sha = _canonical_json_sha256(proposed_arguments)
        ref_vec = _validate_quantized_vector_milli(clean_validation_gradient_milli, "clean_validation_gradient_milli")

        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=450) as _settle_cost:
            _settle_cost(450)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="federated_gradient:aggregate",
            )
            self._ensure_active_signing_key()

            with self._lock:
                now_ms = self._now_ms_locked()
                cur_epoch = self._federated_epoch
                secrets_snap = tuple(self._registered_secrets)
                rec = self._contracts_by_tenant.get(expected_tenant_id, {}).get(cid)
                if rec is None:
                    raise FederatedGradientAggregationError(f"Unknown FederatedAggregationRoundContract '{cid}'.")
                contract, contract_gen, admin_tok = rec
                prev_round = self._highest_round_by_contract.get((expected_tenant_id, cid), 0)

            if self._policy.is_token_revoked(admin_tok):
                raise FederatedGradientAggregationError(
                    "Admin token backing FederatedAggregationRoundContract has been revoked."
                )
            if tool_is_mutating and not contract.allow_mutating_weight_commit:
                raise FederatedGradientAggregationError(f"Contract '{cid}' disallows mutating weight commits.")
            if round_number <= prev_round:
                self._record_anomaly(expected_tenant_id, "federated_stale_round_replay", severity=3)
                raise ByzantineGradientPoisoningError(
                    f"Stale or replayed federated round_number={round_number} <= highest committed round {prev_round}!"
                )
            if len(ref_vec) != contract.gradient_dimension:
                raise FederatedGradientAggregationError(
                    f"clean_validation_gradient_milli dimension {len(ref_vec)} != {contract.gradient_dimension}."
                )
            norm_ref_sq = sum(x * x for x in ref_vec)
            if norm_ref_sq <= 0:
                raise FederatedGradientAggregationError("clean_validation_gradient_milli cannot be the zero vector.")

            effective_tombstone_floor = self._effective_tombstone_floor(
                expected_tenant_id, contract.required_gdpr_tombstone_gen
            )
            upper_tombstone_ceiling: int | None = None
            if self._live_tombstone_lookup is not None:
                live_tomb_now = self._live_tombstone_lookup(expected_tenant_id)
                if not _is_strict_int(live_tomb_now) or live_tomb_now < 0:
                    raise FederatedTombstoneStalenessError("live_tombstone_lookup returned invalid generation.")
                upper_tombstone_ceiling = (
                    live_tomb_now
                    if live_tomb_now >= contract.required_gdpr_tombstone_gen
                    else contract.required_gdpr_tombstone_gen
                )

            subs_tup = tuple(submissions)
            if len(subs_tup) < contract.min_participating_silos or len(subs_tup) > MAX_SILOS_PER_ROUND:
                self._record_anomaly(expected_tenant_id, "federated_insufficient_silo_quorum", severity=2)
                raise FederatedSybilSiloBlockedError(
                    f"Participating silo count {len(subs_tup)} < min_participating_silos={contract.min_participating_silos}."
                )

            seen_silos: set[str] = set()
            seen_orgs: set[str] = set()
            pending_nonces: list[str] = []
            max_l2_sq = contract.max_l2_norm_milli * contract.max_l2_norm_milli
            silo_vectors: list[tuple[str, tuple[int, ...]]] = []
            min_silo_tombstone: int | None = None
            min_silo_batch: int | None = None
            min_silo_dp_bps: int | None = None
            max_observed_l2_sq = 0
            ident_strings: list[str] = [cid, contract.target_model_id, session_id, tool_name]

            for sub in subs_tup:
                if not isinstance(sub, SiloGradientSubmission):
                    raise FederatedGradientAggregationError("All submissions must be SiloGradientSubmission.")
                canon_silo = re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", sub.silo_id).casefold())
                canon_org = re.sub(r"[^a-z0-9]", "", unicodedata.normalize("NFKC", sub.operator_org_id).casefold())
                if not canon_silo or not canon_org:
                    raise FederatedSybilSiloBlockedError("silo_id and operator_org_id must contain alphanumeric characters.")
                if sub.silo_id in seen_silos or canon_silo in seen_silos:
                    raise FederatedSybilSiloBlockedError(f"Duplicate or punctuation-colliding silo_id '{sub.silo_id}'.")
                if sub.operator_org_id in seen_orgs or canon_org in seen_orgs:
                    self._record_anomaly(expected_tenant_id, "federated_sybil_operator_coalition", severity=3)
                    raise FederatedSybilSiloBlockedError(
                        f"Sybil operator_org_id coalition blocked: multiple silos submitted by '{sub.operator_org_id}'!"
                    )
                seen_silos.add(sub.silo_id)
                seen_silos.add(canon_silo)
                seen_orgs.add(sub.operator_org_id)
                seen_orgs.add(canon_org)
                ident_strings.extend((sub.silo_id, sub.operator_org_id))

                if len(sub.quantized_gradient_milli) != contract.gradient_dimension:
                    raise FederatedGradientAggregationError(
                        f"Silo '{sub.silo_id}' gradient dimension {len(sub.quantized_gradient_milli)} != {contract.gradient_dimension}."
                    )
                if sub.round_number != round_number:
                    raise ByzantineGradientPoisoningError(
                        f"Silo '{sub.silo_id}' round_number={sub.round_number} != expected {round_number}."
                    )

                # Authenticate enclave `fgrad1` receipt
                rcpt = self._verify_fgrad1_receipt(
                    signed_receipt=sub.signed_enclave_gradient_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_silo_id=sub.silo_id,
                )
                exec_ms = rcpt.get("executed_at_ms")
                r_nonce = str(rcpt.get("receipt_nonce", ""))
                if not _is_strict_int(exec_ms) or exec_ms < 0:
                    raise FederatedGradientProofError("Invalid executed_at_ms in fgrad1 receipt.")
                assert isinstance(exec_ms, int)
                if exec_ms > now_ms or (now_ms - exec_ms) > self._max_receipt_age_ms:
                    raise FederatedGradientProofError(f"Stale or future-dated fgrad1 receipt for silo '{sub.silo_id}'.")

                vec_sha = compute_gradient_vector_sha256(sub.quantized_gradient_milli)
                if (
                    rcpt.get("tenant_id") != expected_tenant_id
                    or rcpt.get("contract_id") != cid
                    or rcpt.get("silo_id") != sub.silo_id
                    or rcpt.get("operator_org_id") != sub.operator_org_id
                    or rcpt.get("round_number") != round_number
                    or rcpt.get("base_weights_sha256") != contract.base_weights_sha256
                    or rcpt.get("gradient_dimension") != contract.gradient_dimension
                    or rcpt.get("gradient_vector_sha256") != vec_sha
                    or rcpt.get("local_batch_size") != sub.local_batch_size
                    or rcpt.get("dp_noise_multiplier_bps") != sub.dp_noise_multiplier_bps
                    or rcpt.get("client_gdpr_tombstone_gen") != sub.client_gdpr_tombstone_gen
                ):
                    raise FederatedGradientProofError(
                        f"fgrad1 enclave receipt fields mismatch SiloGradientSubmission for '{sub.silo_id}'."
                    )
                if r_nonce in pending_nonces:
                    raise FederatedGradientProofError("Duplicate fgrad1 receipt_nonce within round.")
                pending_nonces.append(r_nonce)

                # Anti-DLG private batch-size & DP noise floors
                if sub.local_batch_size < contract.min_private_batch_size:
                    self._record_anomaly(expected_tenant_id, "federated_dlg_small_batch_blocked", severity=3)
                    raise GradientInversionPrivacyBreachError(
                        f"Silo '{sub.silo_id}' local_batch_size={sub.local_batch_size} < min_private_batch_size={contract.min_private_batch_size} (DLG risk)!"
                    )
                if sub.dp_noise_multiplier_bps < contract.min_dp_noise_multiplier_bps:
                    self._record_anomaly(expected_tenant_id, "federated_insufficient_dp_noise", severity=3)
                    raise GradientInversionPrivacyBreachError(
                        f"Silo '{sub.silo_id}' dp_noise_multiplier_bps={sub.dp_noise_multiplier_bps} < {contract.min_dp_noise_multiplier_bps}!"
                    )

                # Live GDPR tombstone generation lower AND upper barrier (blocks future-gen inflation!)
                if sub.client_gdpr_tombstone_gen < effective_tombstone_floor:
                    self._record_anomaly(expected_tenant_id, "federated_stale_gdpr_tombstone_silo", severity=3)
                    raise FederatedTombstoneStalenessError(
                        f"Silo '{sub.silo_id}' trained on stale GDPR tombstone gen {sub.client_gdpr_tombstone_gen} < required {effective_tombstone_floor}!"
                    )
                if upper_tombstone_ceiling is not None and sub.client_gdpr_tombstone_gen > upper_tombstone_ceiling:
                    self._record_anomaly(expected_tenant_id, "federated_inflated_future_gdpr_tombstone", severity=3)
                    raise FederatedTombstoneStalenessError(
                        f"Silo '{sub.silo_id}' claimed unissued future GDPR tombstone gen {sub.client_gdpr_tombstone_gen} > live {upper_tombstone_ceiling}!"
                    )

                # Bagdasaryan Scale-and-Replace exact integer squared L2 norm bound + non-zero DP check
                l2_sq = sum(x * x for x in sub.quantized_gradient_milli)
                if l2_sq <= 0:
                    self._record_anomaly(expected_tenant_id, "federated_zero_gradient_vector_blocked", severity=2)
                    raise ByzantineGradientPoisoningError(
                        f"Silo '{sub.silo_id}' submitted degenerate all-zero gradient vector (l2_sq=0)!"
                    )
                if l2_sq > max_l2_sq:
                    self._record_anomaly(expected_tenant_id, "federated_l2_scale_replace_blocked", severity=3)
                    raise ByzantineGradientPoisoningError(
                        f"Silo '{sub.silo_id}' gradient L2^2={l2_sq} > max_l2_norm_milli^2={max_l2_sq} (Scale-and-Replace blocked)!"
                    )

                if min_silo_tombstone is None or sub.client_gdpr_tombstone_gen < min_silo_tombstone:
                    min_silo_tombstone = sub.client_gdpr_tombstone_gen
                if min_silo_batch is None or sub.local_batch_size < min_silo_batch:
                    min_silo_batch = sub.local_batch_size
                if min_silo_dp_bps is None or sub.dp_noise_multiplier_bps < min_silo_dp_bps:
                    min_silo_dp_bps = sub.dp_noise_multiplier_bps
                if l2_sq > max_observed_l2_sq:
                    max_observed_l2_sq = l2_sq
                silo_vectors.append((sub.silo_id, sub.quantized_gradient_milli))

            # 56-engine secret & prompt-worm scan across identifiers & arguments
            _scan_fed_items(
                (*ident_strings, *_collect_arg_strings(proposed_arguments)),
                registered_secrets=secrets_snap,
                context_label=f"FederatedRound:{cid}:r{round_number}",
            )

            # Run 100% zero-float squared-Euclidean Multi-Krum + Coordinate Trimmed-Mean
            agg_vec, selected_ids, rejected_ids = compute_zero_float_multikrum_trimmed_mean(
                silo_vectors=silo_vectors,
                max_byzantine_f=contract.max_byzantine_silos,
            )

            # Clean-validation inner-product descent alignment check defeating IPM / ALIE!
            norm_agg_sq = sum(x * x for x in agg_vec)
            dot_prod = sum(a * b for a, b in zip(agg_vec, ref_vec))
            if norm_agg_sq <= 0 or dot_prod <= 0:
                self._record_anomaly(expected_tenant_id, "federated_ipm_negative_inner_product", severity=3)
                raise ByzantineGradientPoisoningError(
                    f"Aggregated gradient failed descent positivity check (dot={dot_prod} <= 0; IPM/ALIE blocked)!"
                )
            lhs_align = dot_prod * dot_prod * (BPS_DENOMINATOR * BPS_DENOMINATOR)
            rhs_align = (
                contract.min_clean_cosine_alignment_bps
                * contract.min_clean_cosine_alignment_bps
                * norm_agg_sq
                * norm_ref_sq
            )
            if lhs_align < rhs_align:
                self._record_anomaly(expected_tenant_id, "federated_alie_cosine_alignment_breach", severity=3)
                raise ByzantineGradientPoisoningError(
                    "Aggregated gradient breached min_clean_cosine_alignment_bps against clean validation reference!"
                )

            selected_set = set(selected_ids)
            sorted_subs = sorted(subs_tup, key=lambda s: s.silo_id)
            merkle_root = compute_rfc6962_merkle_root(
                tuple(
                    compute_silo_submission_leaf_hash(s, accepted_by_multikrum=(s.silo_id in selected_set))
                    for s in sorted_subs
                )
            )
            agg_sha = compute_gradient_vector_sha256(agg_vec)
            assert min_silo_tombstone is not None and min_silo_batch is not None and min_silo_dp_bps is not None

            # Strictly verify that proposed_arguments cannot smuggle a poisoned gradient vector or mismatched metadata!
            for vec_key in (
                "aggregated_gradient_milli",
                "gradient_milli",
                "quantized_gradient_milli",
                "weight_delta_milli",
                "weight_update_milli",
            ):
                if vec_key in proposed_arguments:
                    raw_v = proposed_arguments[vec_key]
                    if not isinstance(raw_v, (list, tuple)):
                        raise ByzantineGradientPoisoningError(
                            f"proposed_arguments['{vec_key}'] must be an integer sequence matching Multi-Krum aggregate."
                        )
                    cand_vec = _validate_quantized_vector_milli(raw_v, f"proposed_arguments.{vec_key}")
                    if compute_gradient_vector_sha256(cand_vec) != agg_sha:
                        self._record_anomaly(expected_tenant_id, "federated_argument_gradient_substitution", severity=3)
                        raise ByzantineGradientPoisoningError(
                            f"proposed_arguments['{vec_key}'] does not match Multi-Krum aggregated gradient!"
                        )
            for str_k, exp_str in (
                ("contract_id", cid),
                ("federated_contract_id", cid),
                ("target_model_id", contract.target_model_id),
                ("model_id", contract.target_model_id),
                ("routed_model_id", contract.target_model_id),
                ("base_model_id", contract.target_model_id),
            ):
                if str_k in proposed_arguments:
                    sv = proposed_arguments[str_k]
                    if not isinstance(sv, str) or sv.strip().lower() != exp_str.lower():
                        raise FederatedGradientProofError(
                            f"proposed_arguments['{str_k}'] mismatch against verified federated round."
                        )
            for sha_k, exp_sha in (
                ("aggregated_gradient_sha256", agg_sha),
                ("silo_gradients_merkle_root", merkle_root),
                ("base_weights_sha256", contract.base_weights_sha256),
            ):
                if sha_k in proposed_arguments and proposed_arguments[sha_k] != exp_sha:
                    raise FederatedGradientProofError(
                        f"proposed_arguments['{sha_k}'] mismatch against verified federated round."
                    )
            for int_k, exp_int in (
                ("round_number", round_number),
                ("participating_silo_count", len(subs_tup)),
                ("verified_gdpr_tombstone_gen", min_silo_tombstone),
            ):
                if int_k in proposed_arguments:
                    iv = proposed_arguments[int_k]
                    if not _is_strict_int(iv) or iv != exp_int:
                        raise FederatedGradientProofError(
                            f"proposed_arguments['{int_k}'] mismatch against verified federated round."
                        )

            arg_field_map = _compute_argument_field_sha256_map(proposed_arguments)

            # Atomically burn receipt nonces (with TTL pruning & fail-closed saturation) & advance monotonic `round_number`
            with self._lock:
                issued_ms = self._now_ms_locked()
                cur_prev_round = self._highest_round_by_contract.get((expected_tenant_id, cid), 0)
                if round_number <= cur_prev_round:
                    raise ByzantineGradientPoisoningError("Concurrent round replay detected (TOCTOU).")
                nonce_cache = self._used_receipt_nonces_by_tenant.get(expected_tenant_id)
                if nonce_cache is None:
                    if len(self._used_receipt_nonces_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise FederatedGradientProofError("Maximum tracked tenants reached in receipt nonce cache.")
                    nonce_cache = {}
                    self._used_receipt_nonces_by_tenant[expected_tenant_id] = nonce_cache
                expired_nonces = [n_k for n_k, n_exp in nonce_cache.items() if n_exp < issued_ms]
                for n_k in expired_nonces:
                    del nonce_cache[n_k]
                for rn in pending_nonces:
                    if rn in nonce_cache:
                        raise FederatedGradientProofError(f"Replayed fgrad1 receipt_nonce '{rn}' rejected.")
                if len(nonce_cache) + len(pending_nonces) > MAX_USED_RECEIPT_NONCES_PER_TENANT:
                    raise FederatedGradientProofError(
                        "Maximum unexpired fgrad1 receipt nonces reached for tenant; failing closed against replay."
                    )
                for rn in pending_nonces:
                    nonce_cache[rn] = issued_ms + self._max_receipt_age_ms
                self._highest_round_by_contract[(expected_tenant_id, cid)] = round_number

            ledger_details = {
                "agg_norm_sq": norm_agg_sq,
                "aggregated_gradient_sha256": agg_sha,
                "argument_field_sha256_map": arg_field_map,
                "arguments_sha256": args_sha,
                "base_weights_sha256": contract.base_weights_sha256,
                "clean_dot_product": dot_prod,
                "contract_generation": contract_gen,
                "contract_id": cid,
                "max_byzantine_silos": contract.max_byzantine_silos,
                "max_observed_l2_sq": max_observed_l2_sq,
                "min_silo_batch_size": min_silo_batch,
                "min_silo_dp_noise_bps": min_silo_dp_bps,
                "participating_silo_count": len(subs_tup),
                "ref_norm_sq": norm_ref_sq,
                "rejected_outlier_silo_ids": list(rejected_ids),
                "round_number": round_number,
                "selected_silo_ids": list(selected_ids),
                "session_id": session_id,
                "silo_gradients_merkle_root": merkle_root,
                "target_model_id": contract.target_model_id,
                "tool_is_mutating": tool_is_mutating,
                "tool_name": tool_name,
                "verified_gdpr_tombstone_gen": min_silo_tombstone,
            }
            audit_entry = self._audit.append(
                actor=claims.subject,
                action="FEDERATED_GRADIENT_ROUND_AGGREGATED",
                tenant_id=expected_tenant_id,
                details=ledger_details,
            )

            with self._lock:
                ret_map = self._retained_identifiers_by_tenant.get(expected_tenant_id)
                if ret_map is None:
                    if len(self._retained_identifiers_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise FederatedGradientProofError("Maximum tracked tenants reached in retained identifier store.")
                    ret_map = {}
                    self._retained_identifiers_by_tenant[expected_tenant_id] = ret_map
                if len(ret_map) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_ret_seq = min(ret_map)
                    del ret_map[min_ret_seq]
                    prev_rw = self._retained_watermark_by_tenant.get(expected_tenant_id, 0)
                    if min_ret_seq > prev_rw:
                        self._retained_watermark_by_tenant[expected_tenant_id] = min_ret_seq
                ret_map[audit_entry.seq] = tuple(ident_strings)

            proof_doc = {
                **ledger_details,
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "audit_entry_hash": audit_entry.entry_hash,
                "audit_seq": audit_entry.seq,
                "federated_epoch": cur_epoch,
                "issued_at_ms": issued_ms,
                "tenant_id": expected_tenant_id,
            }
            try:
                sealed = self._keyring.seal(
                    purpose=FEDERATED_GRADIENT_PROOF_PURPOSE,
                    payload=_canonical_json_bytes(proof_doc),
                )
            except (CryptoAgilityError, KeyLifecycleError) as exc:
                raise FederatedGradientProofError(f"Failed sealing federated gradient proof: {exc}") from exc

            return VerifiedFederatedGradientProof(
                tenant_id=expected_tenant_id,
                contract_id=cid,
                target_model_id=contract.target_model_id,
                round_number=round_number,
                aggregated_gradient_milli=agg_vec,
                aggregated_gradient_sha256=agg_sha,
                silo_gradients_merkle_root=merkle_root,
                selected_silo_ids=selected_ids,
                rejected_outlier_silo_ids=rejected_ids,
                verified_gdpr_tombstone_gen=min_silo_tombstone,
                audit_seq=audit_entry.seq,
                sealed_federated_gradient_proof=sealed,
            )

    def verify_federated_gradient_proof(
        self,
        *,
        sealed_federated_gradient_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_arguments: Mapping[str, object] | None = None,
        expected_contract_id: str | None = None,
        expected_target_model_id: str | None = None,
        expected_base_weights_sha256: str | None = None,
        expected_aggregated_gradient_sha256: str | None = None,
        tool_is_mutating: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(tool_is_mutating, bool) or not isinstance(consume_once, bool):
            raise FederatedGradientProofError("tool_is_mutating and consume_once must be booleans.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")
        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_federated_gradient_proof,
                expected_purpose=FEDERATED_GRADIENT_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (
            CryptoAgilityError,
            FirewallBlockedError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            FederatedGradientAggregationError,
        ) as exc:
            raise FederatedGradientProofError(f"Failed to authenticate federated gradient proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise FederatedGradientProofError("Decoded federated gradient proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise FederatedGradientProofError("Federated gradient proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise FederatedGradientProofError("Federated gradient proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise FederatedGradientProofError("Federated gradient proof tool_name mismatch.")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise FederatedGradientProofError("Federated gradient proof actor_subject mismatch.")

        cid_low = str(doc.get("contract_id", "")).lower()
        tmid_low = str(doc.get("target_model_id", "")).lower()
        if expected_contract_id is not None and cid_low != expected_contract_id.lower():
            raise FederatedGradientProofError("Federated gradient proof contract_id mismatch.")
        if expected_target_model_id is not None and tmid_low != expected_target_model_id.lower():
            raise FederatedGradientProofError("Federated gradient proof target_model_id mismatch.")
        if expected_base_weights_sha256 is not None and doc.get("base_weights_sha256") != expected_base_weights_sha256:
            raise FederatedGradientProofError("Federated gradient proof base_weights_sha256 mismatch.")
        if (
            expected_aggregated_gradient_sha256 is not None
            and doc.get("aggregated_gradient_sha256") != expected_aggregated_gradient_sha256
        ):
            raise FederatedGradientProofError("Federated gradient proof aggregated_gradient_sha256 mismatch.")
        if expected_arguments is not None:
            try:
                exp_args_sha = _canonical_json_sha256(expected_arguments)
            except FederatedGradientAggregationError as exc:
                raise FederatedGradientProofError(str(exc)) from exc
            if doc.get("arguments_sha256") != exp_args_sha:
                raise FederatedGradientProofError("Federated gradient proof arguments_sha256 mismatch.")

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise FederatedGradientProofError("Actor token backing federated gradient proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("federated_epoch")
        c_gen = doc.get("contract_generation")
        r_num = doc.get("round_number")
        p_silos = doc.get("participating_silo_count")
        min_batch = doc.get("min_silo_batch_size")
        min_dp = doc.get("min_silo_dp_noise_bps")
        max_l2_sq = doc.get("max_observed_l2_sq")
        v_tomb = doc.get("verified_gdpr_tombstone_gen")
        p_max_byz = doc.get("max_byzantine_silos")
        c_dot = doc.get("clean_dot_product")
        a_nsq = doc.get("agg_norm_sq")
        r_nsq = doc.get("ref_norm_sq")
        if not all(
            _is_strict_int(x)
            for x in (
                audit_seq,
                issued_ms,
                proof_epoch,
                c_gen,
                r_num,
                p_silos,
                min_batch,
                min_dp,
                max_l2_sq,
                v_tomb,
                p_max_byz,
                c_dot,
                a_nsq,
                r_nsq,
            )
        ):
            raise FederatedGradientProofError("Corrupt integer fields in federated gradient proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(c_gen, int) and isinstance(r_num, int) and isinstance(p_silos, int)
        assert isinstance(min_batch, int) and isinstance(min_dp, int) and isinstance(max_l2_sq, int)
        assert isinstance(v_tomb, int) and isinstance(p_max_byz, int) and isinstance(c_dot, int)
        assert isinstance(a_nsq, int) and isinstance(r_nsq, int)
        if audit_seq <= 0 or issued_ms < 0 or proof_epoch <= 0 or c_gen <= 0 or r_num <= 0 or p_silos <= 0 or v_tomb < 0:
            raise FederatedGradientProofError("Invalid sequence/timestamp/epoch in federated gradient proof.")
        if tool_is_mutating and doc.get("tool_is_mutating") is not True:
            raise FederatedGradientProofError("Read-only federated gradient proof cannot authorize a mutating tool!")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise FederatedGradientProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise FederatedGradientProofError("Federated gradient proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "FEDERATED_GRADIENT_ROUND_AGGREGATED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise FederatedGradientProofError("Federated gradient proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise FederatedGradientProofError(f"Corrupt ledger details for federated gradient proof: {exc}") from exc
        for chk_fld in (
            "agg_norm_sq",
            "aggregated_gradient_sha256",
            "argument_field_sha256_map",
            "arguments_sha256",
            "base_weights_sha256",
            "clean_dot_product",
            "contract_generation",
            "contract_id",
            "max_byzantine_silos",
            "max_observed_l2_sq",
            "min_silo_batch_size",
            "min_silo_dp_noise_bps",
            "participating_silo_count",
            "ref_norm_sq",
            "rejected_outlier_silo_ids",
            "round_number",
            "selected_silo_ids",
            "session_id",
            "silo_gradients_merkle_root",
            "target_model_id",
            "tool_is_mutating",
            "tool_name",
            "verified_gdpr_tombstone_gen",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise FederatedGradientProofError(f"Federated gradient proof '{chk_fld}' mismatch against ledger.")

        with self._lock:
            now_ms = self._now_ms_locked()
            secrets_snap = tuple(self._registered_secrets)
            if not (self._min_valid_federated_epoch <= proof_epoch <= self._federated_epoch):
                raise FederatedGradientProofError("Federated gradient proof invalidated by epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise FederatedGradientProofError("Federated gradient proof expired or future-dated.")
            live_tup = self._contracts_by_tenant.get(expected_tenant_id, {}).get(cid_low)
            if live_tup is None:
                raise FederatedGradientProofError("Live FederatedAggregationRoundContract missing for proof.")
            live_contract, _, admin_tok = live_tup
            ret_wm = self._retained_watermark_by_tenant.get(expected_tenant_id, 0)
            ret_entry = self._retained_identifiers_by_tenant.get(expected_tenant_id, {}).get(audit_seq)
        if ret_entry is None and audit_seq <= ret_wm:
            raise FederatedGradientProofError("Unconsumed federated gradient proof evicted below retention watermark.")
        retained_idents = ret_entry if ret_entry is not None else ()

        if self._policy.is_token_revoked(admin_tok):
            raise FederatedGradientProofError("Admin token backing FederatedAggregationRoundContract has been revoked.")
        if (
            live_contract.target_model_id != str(doc.get("target_model_id", "")).lower()
            or live_contract.base_weights_sha256 != doc.get("base_weights_sha256")
        ):
            raise FederatedGradientProofError("Live federated target model or base_weights_sha256 updated since proof.")
        if tool_is_mutating and not live_contract.allow_mutating_weight_commit:
            raise FederatedGradientProofError("Live federated contract disallows mutating weight commits.")

        # 0 ms live GDPR tombstone generation check at proof consumption!
        try:
            live_tomb_floor = self._effective_tombstone_floor(
                expected_tenant_id, live_contract.required_gdpr_tombstone_gen
            )
        except FederatedTombstoneStalenessError as exc:
            raise FederatedGradientProofError(str(exc)) from exc
        if v_tomb < live_tomb_floor:
            raise FederatedGradientProofError(
                f"Federated gradient proof invalidated by live GDPR tombstone advance ({v_tomb} < {live_tomb_floor})!"
            )

        live_max_l2_sq = live_contract.max_l2_norm_milli * live_contract.max_l2_norm_milli
        live_lhs_align = c_dot * c_dot * (BPS_DENOMINATOR * BPS_DENOMINATOR)
        live_rhs_align = (
            live_contract.min_clean_cosine_alignment_bps
            * live_contract.min_clean_cosine_alignment_bps
            * a_nsq
            * r_nsq
        )
        if (
            p_silos < live_contract.min_participating_silos
            or p_max_byz != live_contract.max_byzantine_silos
            or min_batch < live_contract.min_private_batch_size
            or min_dp < live_contract.min_dp_noise_multiplier_bps
            or max_l2_sq <= 0
            or max_l2_sq > live_max_l2_sq
            or c_dot <= 0
            or a_nsq <= 0
            or r_nsq <= 0
            or live_lhs_align < live_rhs_align
        ):
            raise FederatedGradientProofError(
                "Proof metrics breach live tightened FederatedAggregationRoundContract."
            )

        try:
            extra_arg_strs = _collect_arg_strings(expected_arguments) if expected_arguments is not None else ()
            _scan_fed_items(
                (
                    *retained_idents,
                    expected_actor_subject,
                    cid_low,
                    expected_session_id,
                    expected_tool_name,
                    *extra_arg_strs,
                ),
                registered_secrets=secrets_snap,
                context_label=f"FederatedProofLive:{cid_low}",
            )
        except FederatedGradientAggregationError as exc:
            if isinstance(exc, FederatedGradientProofError):
                raise
            raise FederatedGradientProofError(str(exc)) from exc

        with self._lock:
            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise FederatedGradientProofError(f"Single-use federated gradient proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise FederatedGradientProofError(f"Single-use federated gradient proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise FederatedGradientProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise FederatedGradientProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))

    def rotate_federated_epoch(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        invalidate_prior_proofs: bool = True,
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(invalidate_prior_proofs, bool):
            raise FederatedGradientAggregationError("invalidate_prior_proofs must be a boolean.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=250) as _settle_cost:
            _settle_cost(250)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="federated_gradient:admin",
            )
            with self._lock:
                target_next = self._federated_epoch + 1
            bg_target = {
                "invalidate_prior_proofs": invalidate_prior_proofs,
                "next_epoch": target_next,
                "tenant_id": expected_tenant_id,
            }
            if invalidate_prior_proofs:
                if self._custody is None or not sealed_break_glass_receipt:
                    raise FederatedGradientAggregationError(
                        "Invalidating prior federated gradient proofs requires a Shamir break-glass receipt."
                    )
                try:
                    self._custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_action_name=FEDERATED_EPOCH_ROTATE_ACTION,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_payload=bg_target,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise FederatedGradientAggregationError(f"Shamir break-glass precheck failed: {exc}") from exc

            with self._lock:
                if self._federated_epoch + 1 != target_next:
                    raise FederatedGradientAggregationError("Concurrent federated epoch rotation detected (TOCTOU).")
                if invalidate_prior_proofs:
                    assert self._custody is not None and sealed_break_glass_receipt is not None
                    try:
                        self._custody.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_action_name=FEDERATED_EPOCH_ROTATE_ACTION,
                            expected_tenant_id=expected_tenant_id,
                            expected_action_payload=bg_target,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise FederatedGradientAggregationError(f"Shamir break-glass commit failed: {exc}") from exc
                self._federated_epoch = target_next
                if invalidate_prior_proofs:
                    self._min_valid_federated_epoch = target_next
                new_ep = self._federated_epoch

            self._audit.append(
                actor=claims.subject,
                action="FEDERATED_GRADIENT_EPOCH_ROTATED",
                tenant_id=expected_tenant_id,
                details={
                    "federated_epoch": new_ep,
                    "invalidate_prior_proofs": invalidate_prior_proofs,
                },
            )
            return new_ep
