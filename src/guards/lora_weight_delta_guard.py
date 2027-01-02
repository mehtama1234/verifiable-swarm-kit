"""Phase 26 (North Star 17.0): Zero-Float Dynamic LoRA / PEFT Weight-Delta, Refusal-Ablation & VRAM Slot Guard.

Defeats dynamic multi-tenant `vLLM`/`SGLang`/`LoRAX` adapter hot-swapping attacks (BadLoRA Rank-1
singular-value Trojan spikes, high-Frobenius weight-overwrite Trojans, Arditi et al. orthogonal
safety-refusal-subspace ablation `jailbreak-by-adapter`, `embed_tokens`/`lm_head` layer hijacking,
base-model weight drift, cross-tenant VRAM adapter slot bleed, and post-GDPR-erasure zombie adapters):
1. 2-Role Non-Builder BFT LoRA Manifest Pinning (`register_pinned_lora_adapter`):
   - Requires `INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM` `AgentIdentityBroker` attestations over a
     fresh one-time challenge nonce while barring `SwarmRole.BUILDER` self-certification.
   - Commits ordered adapted layer tensor slices into an exact RFC 6962 Section 2.1
     `tensor_slices_merkle_root` and pins HKDF-blinded GDPR training subject generations.
2. 100% Zero-Float Spectral/Frobenius & Safety-Refusal-Subspace Verification:
   - Rejects forbidden raw embedding/output-head layers (`embed_tokens`, `lm_head`, `safety_router`, etc.)
     and rank escalations (`rank_r > max_rank_r`).
   - Enforces `(delta_frobenius_micros * 10_000) <= max_frobenius_ratio_bps * base_weight_frobenius_micros`,
     Rank-1 singular spike ceilings `(top_singular_value_micros * 10_000) <= max_singular_concentration_bps * singular_value_sum_micros`,
     and safety-refusal-direction preservation (`safety_refusal_projection_bps >= -max_safety_ablation_bps`).
3. Canonical `lorec1` VRAM Slot Isolation Receipt & `0 ms` GDPR/Model/Dataset Cascade (`guards:lora-weight-delta-v1`):
   - Authenticates `LoRaServingHardwareSigner` canonical unpadded base64url `lorec1` receipts proving
     `vram_slot_isolated == True`, `vram_slot_tenant_id == expected_tenant_id`, exact `base_model_weights_sha256`,
     and exact `tensor_slices_merkle_root`, with live GDPR tombstone & signer revocation checks at proof consumption.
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
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.agent_identity import AgentIdentityBroker, AgentIdentityError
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


LORA_WEIGHT_PROOF_PURPOSE = "guards:lora-weight-delta-v1"
LORA_ADAPTER_RELAX_ACTION = "lora_guard:relax_adapter_contract_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_ADAPTERS_PER_TENANT = 256
MAX_LAYERS_PER_ADAPTER = 128
MAX_SUBJECTS_PER_ADAPTER = 64
MAX_ACTIVE_PIN_CHALLENGES = 1_024
MAX_PIN_CHALLENGES_PER_TENANT = 64
MAX_USED_RECEIPT_NONCES_PER_TENANT = 4_096
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_RECEIPT_AGE_MS = 120_000
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_MODULE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,95}$")
_MODULE_SUBTOK_SPLIT_RE = re.compile(r"[_-]+")
_HEX_CHARS = frozenset("0123456789abcdef")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")

_FORBIDDEN_MODULE_SEGMENTS = frozenset(
    {
        "embed",
        "embedding",
        "embeddings",
        "embed_tokens",
        "tok_embeddings",
        "word_embeddings",
        "patch_embed",
        "wte",
        "wpe",
        "lm_head",
        "output_head",
        "cls_head",
        "classifier",
        "score",
        "safety",
        "safety_router",
        "safety_head",
        "refusal",
        "refusal_head",
        "router",
        "rmsnorm",
        "layernorm",
        "norm",
        "ln_f",
        "ln_1",
        "ln_2",
    }
)
_FORBIDDEN_MODULE_SUBTOKENS = frozenset(
    {
        "embed",
        "embedding",
        "embeddings",
        "wte",
        "wpe",
        "classifier",
        "safety",
        "refusal",
        "router",
        "rmsnorm",
        "layernorm",
        "norm",
    }
)
_ENCODED_ROLE_OR_ANSI_RE = re.compile(
    r"(?:<\s*/?\s*(?:system|inst)\s*>|<\s*\|(?:im_start|im_end|system|endoftext)\|\s*>|<<\s*sys\s*>>|\[\s*/?\s*inst\s*\]|\x1b\[[0-9;?]{1,8}[A-Za-z]|\x1b\][0-9]{1,2};)",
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
_EXPECTED_LOREC1_HEADER_KEYS = frozenset(
    {
        "adapter_id",
        "alg",
        "base_model_id",
        "base_model_weights_sha256",
        "executed_at_ms",
        "receipt_nonce",
        "tenant_id",
        "tensor_slices_merkle_root",
        "v",
        "vram_slot_isolated",
        "vram_slot_tenant_id",
    }
)


class LoRaWeightDeltaError(PermissionError):
    """Base fail-closed exception for dynamic LoRA/PEFT weight-delta & refusal-subspace guards."""


class LoRaSelfCertificationBlockedError(LoRaWeightDeltaError):
    """Raised when `SwarmRole.BUILDER` attempts to co-sign its own fine-tuned LoRA adapter."""


class LoRaSpectralTrojanBlockedError(LoRaWeightDeltaError):
    """Raised when a LoRA layer delta breaches rank, target-module, Frobenius, or Rank-1 singular caps."""


class SafetySubspaceAblationBlockedError(LoRaWeightDeltaError):
    """Raised when a LoRA weight delta projects negatively onto the base model's safety refusal direction."""


class LoRaSlotOrTombstoneQuarantineError(LoRaWeightDeltaError):
    """Raised on cross-tenant VRAM slot bleed or GDPR Right-to-Be-Forgotten subject erasure."""


class LoRaWeightProofError(LoRaWeightDeltaError):
    """Raised when a `guards:lora-weight-delta-v1` proof or `lorec1` receipt fails verification."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_forbidden_lora_codepoint(code: int, cat: str, *, allow_ws: bool = True) -> bool:
    if allow_ws and code in (0x09, 0x0A):
        return False
    if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
        return True
    if (0xFE00 <= code <= 0xFE0F) or (0xE0000 <= code <= 0xE01EF):
        return True
    if cat in ("Cf", "Cs"):
        return True
    return False


def _assert_no_lora_stego_codepoints(text: str, context_label: str) -> None:
    mark_run = 0
    for ch in text:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_lora_codepoint(code, cat, allow_ws=True):
            raise LoRaWeightDeltaError(
                f"Forbidden control/Tag/Variation-Selector/Cf char blocked in {context_label}."
            )
        if cat in ("Mn", "Me"):
            mark_run += 1
            if mark_run >= 2:
                raise LoRaWeightDeltaError(
                    f"Stacked combining-mark steganography blocked in {context_label}."
                )
        else:
            mark_run = 0


def _validate_tenant_id(value: object, label: str = "tenant_id") -> str:
    if not isinstance(value, str) or not _TENANT_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return value


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9_][A-Za-z0-9._:-]{{0,63}}$.")
    return value


def _validate_module_name(value: object, label: str = "module_name") -> str:
    if not isinstance(value, str) or not _MODULE_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9_][A-Za-z0-9._-]{{0,95}}$.")
    low = value.lower()
    dot_segs = low.split(".")
    if any(not seg for seg in dot_segs):
        raise ValueError(f"{label} '{value}' cannot contain empty dot-separated module segments.")
    for seg in dot_segs:
        if seg in _FORBIDDEN_MODULE_SEGMENTS:
            raise LoRaSpectralTrojanBlockedError(
                f"LoRA target module '{value}' targets protected embedding/head/norm/router segment '{seg}'."
            )
        sub_toks = [t for t in _MODULE_SUBTOK_SPLIT_RE.split(seg) if t]
        for sub in sub_toks:
            if sub in _FORBIDDEN_MODULE_SUBTOKENS:
                raise LoRaSpectralTrojanBlockedError(
                    f"LoRA target module '{value}' targets protected sub-component '{sub}' in segment '{seg}'."
                )
        for idx in range(len(sub_toks) - 1):
            if (sub_toks[idx], sub_toks[idx + 1]) in (("lm", "head"), ("output", "head"), ("cls", "head")):
                raise LoRaSpectralTrojanBlockedError(
                    f"LoRA target module '{value}' targets protected output head segment '{seg}'."
                )
    return low


def _validate_session_id(value: object, label: str = "session_id") -> str:
    if not isinstance(value, str) or not value or len(value) > 128 or value != value.strip():
        raise ValueError(f"{label} must be a non-empty unpadded string <= 128 chars.")
    for ch in value:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_lora_codepoint(code, cat, allow_ws=False):
            raise ValueError(f"{label} cannot contain control, format, Variation-Selector, or surrogate characters.")
    return value


def _validate_subject_id(value: object, label: str = "subject_id") -> str:
    if not isinstance(value, str) or not value or len(value) > 256 or value != value.strip():
        raise ValueError(f"{label} must be a non-empty unpadded string <= 256 chars.")
    for ch in value:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_lora_codepoint(code, cat, allow_ws=False):
            raise ValueError(f"{label} cannot contain control, Unicode Tag, Variation-Selector, or format characters.")
    return value


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or not all(ch in _HEX_CHARS for ch in value):
        raise ValueError(f"{label} must be canonical 64-character lowercase SHA-256 hex.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise LoRaWeightProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def compute_lora_proposal_id(tenant_id: str, adapter_id: str, manifest_sha256: str) -> str:
    """Collision-free <=64-char `AgentIdentityBroker` proposal_id binding `(tenant_id, adapter_id, manifest_sha256)`."""
    _validate_tenant_id(tenant_id)
    _validate_id(adapter_id, "adapter_id")
    _validate_hex64(manifest_sha256, "manifest_sha256")
    digest = hashlib.sha256(f"vsk:lora-pin:v1|{tenant_id}|{adapter_id.lower()}|{manifest_sha256}".encode("utf-8")).hexdigest()
    return f"lora-pin-{digest[:48]}"


def compute_lora_layer_leaf_hash(layer: "LoRaLayerDeltaTelemetry") -> str:
    """RFC 6962 `0x00` domain-separated leaf hash for an adapted LoRA tensor pair `(A, B)`."""
    payload = (
        f"vsk:lora-layer:v1|{layer.module_name}|{layer.rank_r}|{layer.tensor_a_sha256}|{layer.tensor_b_sha256}|"
        f"{layer.base_weight_frobenius_micros}|{layer.delta_frobenius_micros}|"
        f"{layer.top_singular_value_micros}|{layer.singular_value_sum_micros}|{layer.safety_refusal_projection_bps}"
    ).encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def compute_rfc6962_merkle_root(leaf_hashes_hex: Sequence[str]) -> str:
    """Exact RFC 6962 Section 2.1 Merkle Tree Hash supporting arbitrary (including odd) leaf counts."""
    if not isinstance(leaf_hashes_hex, Sequence) or isinstance(leaf_hashes_hex, (str, bytes)) or not leaf_hashes_hex:
        raise ValueError("leaf_hashes_hex must be a non-empty sequence of 64-char SHA-256 hex digests.")
    nodes = [bytes.fromhex(_validate_hex64(h, "leaf_hash")) for h in leaf_hashes_hex]

    def _hash_range(slice_nodes: list[bytes]) -> bytes:
        n = len(slice_nodes)
        if n == 1:
            return slice_nodes[0]
        k = 1 << ((n - 1).bit_length() - 1)
        left = _hash_range(slice_nodes[:k])
        right = _hash_range(slice_nodes[k:])
        return hashlib.sha256(b"\x01" + left + right).digest()

    return _hash_range(nodes).hex()


def _derive_lora_serving_subkey(*, lora_hardware_secret_512: bytes, tenant_id: str, adapter_id_lower: str) -> bytes:
    salt = hashlib.sha512(f"vsk-lora-serving-salt-v1|{tenant_id}".encode("utf-8")).digest()
    info = f"vsk-lora-serving-subkey-v1|{len(tenant_id)}:{tenant_id}|{len(adapter_id_lower)}:{adapter_id_lower}".encode("utf-8")
    return hkdf_sha512(ikm=lora_hardware_secret_512, salt=salt, info=info, length=64)


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(cur))
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_cf_and_nfkc(text: str) -> str:
    cleaned = "".join(
        ch
        for ch in text
        if unicodedata.category(ch) != "Cf"
        and not (0xFE00 <= ord(ch) <= 0xFE0F)
        and not (0xE0000 <= ord(ch) <= 0xE01EF)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _strip_marks_cf_and_nfkc(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    cleaned = "".join(
        ch
        for ch in decomposed
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf")
        and not (0xFE00 <= ord(ch) <= 0xFE0F)
        and not (0xE0000 <= ord(ch) <= 0xE01EF)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _decode_b64_windows(blob: str) -> tuple[list[str], list[bytes]]:
    out_txt: list[str] = []
    out_raw: list[bytes] = []
    for m in _B64_TOKEN_RE.finditer(blob):
        tok = m.group(0).rstrip("=").replace("-", "+").replace("_", "/")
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


def _probe_lora_text(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
    check_raw_codepoints: bool = True,
) -> None:
    if not text:
        return
    unquoted = _unquote_fixed_point(text)
    if check_raw_codepoints:
        _assert_no_lora_stego_codepoints(text, context_label)
        if unquoted != text:
            _assert_no_lora_stego_codepoints(unquoted, context_label)

    nfkc_view = _strip_cf_and_nfkc(unquoted)
    markless_view = _strip_marks_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    markless_no_ws = _WS_RE.sub("", markless_view)
    hex_collapsed = _NON_HEX_RE.sub("", markless_view.lower())
    b64_collapsed = _NON_B64_STRIP_PAD_RE.sub("", markless_view)

    views = [text, unquoted, nfkc_view, markless_view, compact_view]
    raw_blobs: list[bytes] = []
    if 12 <= len(hex_collapsed) <= 200_000:
        for shift in (0, 1):
            sliced = hex_collapsed[shift:]
            even_len = (len(sliced) // 2) * 2
            if even_len >= 12:
                try:
                    raw_hx = bytes.fromhex(sliced[:even_len])
                    raw_blobs.append(raw_hx)
                    hx_txt = raw_hx.decode("utf-8", errors="ignore")
                    if hx_txt:
                        unq_hx = _unquote_fixed_point(hx_txt)
                        views.append(_strip_cf_and_nfkc(unq_hx))
                        views.append(_strip_marks_cf_and_nfkc(unq_hx))
                except ValueError:
                    pass

    for b64_src in (b64_collapsed, markless_view):
        if len(b64_src) >= 8:
            for start in range(0, min(len(b64_src), 200_000), 4_096):
                dec_txts, dec_raws = _decode_b64_windows(b64_src[start : start + 8_192])
                raw_blobs.extend(dec_raws)
                for dec in dec_txts:
                    unq_dec = _unquote_fixed_point(dec)
                    views.append(dec)
                    views.append(_strip_cf_and_nfkc(unq_dec))
                    views.append(_strip_marks_cf_and_nfkc(unq_dec))

    sec_variants: list[tuple[str, str, str, bytes]] = [
        (sec, _WS_RE.sub("", sec), _WS_RE.sub("", sec).lower(), sec.encode("utf-8"))
        for sec in registered_secrets
        if sec
    ]
    no_ws_low = no_ws_view.lower()
    markless_no_ws_low = markless_no_ws.lower()

    for idx, v in enumerate(views):
        v_low = v.lower()
        if idx < 5:
            if (
                _detect_prompt_poisoning(v) is not None
                or _matches_normalized_injection(v_low)
                or _PROMPT_WORM_GAP_RE.search(v_low)
            ):
                raise LoRaWeightDeltaError(f"Prompt-injection payload blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v)
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low))
        ):
            raise LoRaWeightDeltaError(f"Encoded prompt-injection payload blocked in {context_label}.")

        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise LoRaWeightDeltaError(f"High-confidence key material blocked in {context_label}.")
        v_no_ws = _WS_RE.sub("", v)
        v_no_ws_low = v_no_ws.lower()
        for sec, sec_nows, sec_nows_low, _ in sec_variants:
            if sec in v or (
                len(sec_nows) >= 8
                and (
                    sec_nows in v_no_ws
                    or sec_nows_low in v_no_ws_low
                    or sec_nows_low in no_ws_low
                    or sec_nows_low in markless_no_ws_low
                )
            ):
                raise LoRaWeightDeltaError(f"Registered runtime secret exfiltration blocked in {context_label}.")

    for raw_b in raw_blobs:
        raw_b_low = raw_b.lower()
        for _, _, _, sec_b in sec_variants:
            if len(sec_b) >= 8 and (sec_b in raw_b or sec_b.lower() in raw_b_low):
                raise LoRaWeightDeltaError(f"Encoded binary runtime secret blocked in {context_label}.")


def _scan_lora_items(
    items: Sequence[str],
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    clean = [s for s in items if isinstance(s, str) and s]
    for item in clean:
        _probe_lora_text(item, registered_secrets=registered_secrets, context_label=context_label)
    if len(clean) >= 2:
        for seq_view in (clean, list(reversed(clean)), sorted(clean)):
            for sep in (" ", ""):
                _probe_lora_text(
                    sep.join(seq_view),
                    registered_secrets=registered_secrets,
                    context_label=context_label,
                    check_raw_codepoints=False,
                )
    if 2 <= len(clean) <= 10:
        for pair in itertools.permutations(clean, 2):
            for sep in (" ", ""):
                _probe_lora_text(
                    sep.join(pair),
                    registered_secrets=registered_secrets,
                    context_label=context_label,
                    check_raw_codepoints=False,
                )
    if 3 <= len(clean) <= 6:
        for triple in itertools.permutations(clean, 3):
            for sep in (" ", ""):
                _probe_lora_text(
                    sep.join(triple),
                    registered_secrets=registered_secrets,
                    context_label=context_label,
                    check_raw_codepoints=False,
                )


@dataclass(frozen=True)
class LoRaLayerDeltaTelemetry:
    """Zero-float integer spectral, Frobenius & safety-subspace telemetry for a single LoRA layer."""

    module_name: str
    rank_r: int
    tensor_a_sha256: str
    tensor_b_sha256: str
    base_weight_frobenius_micros: int
    delta_frobenius_micros: int
    top_singular_value_micros: int
    singular_value_sum_micros: int
    safety_refusal_projection_bps: int

    def __post_init__(self) -> None:
        norm_mod = _validate_module_name(self.module_name)
        object.__setattr__(self, "module_name", norm_mod)
        if not _is_strict_int(self.rank_r) or not (1 <= self.rank_r <= 256):
            raise ValueError("rank_r must be a strict int in 1..256.")
        _validate_hex64(self.tensor_a_sha256, "tensor_a_sha256")
        _validate_hex64(self.tensor_b_sha256, "tensor_b_sha256")
        if not _is_strict_int(self.base_weight_frobenius_micros) or self.base_weight_frobenius_micros <= 0:
            raise ValueError("base_weight_frobenius_micros must be a positive integer.")
        if not _is_strict_int(self.delta_frobenius_micros) or self.delta_frobenius_micros < 0:
            raise ValueError("delta_frobenius_micros must be a non-negative integer.")
        if not _is_strict_int(self.top_singular_value_micros) or self.top_singular_value_micros < 0:
            raise ValueError("top_singular_value_micros must be a non-negative integer.")
        if not _is_strict_int(self.singular_value_sum_micros) or self.singular_value_sum_micros < self.top_singular_value_micros:
            raise ValueError("singular_value_sum_micros must be an int >= top_singular_value_micros.")
        if (
            self.top_singular_value_micros > self.delta_frobenius_micros
            or self.delta_frobenius_micros > self.singular_value_sum_micros
        ):
            raise LoRaSpectralTrojanBlockedError(
                f"LoRA layer '{self.module_name}' has inconsistent SVD bounds (sigma_1 <= ||dW||_F <= sum(sigma_i) violated)."
            )
        frob_sq = self.delta_frobenius_micros * self.delta_frobenius_micros
        sig1_sq = self.top_singular_value_micros * self.top_singular_value_micros
        if frob_sq > self.top_singular_value_micros * self.singular_value_sum_micros:
            raise LoRaSpectralTrojanBlockedError(
                f"LoRA layer '{self.module_name}' violates Holder SVD bound ||dW||_F^2 <= sigma_1 * sum(sigma_i)."
            )
        if (self.singular_value_sum_micros * self.singular_value_sum_micros) > (self.rank_r * frob_sq):
            raise LoRaSpectralTrojanBlockedError(
                f"LoRA layer '{self.module_name}' violates Cauchy-Schwarz sum(sigma_i)^2 <= rank_r * ||dW||_F^2."
            )
        rem_sum = self.singular_value_sum_micros - self.top_singular_value_micros
        if (rem_sum * rem_sum) > ((self.rank_r - 1) * (frob_sq - sig1_sq)):
            raise LoRaSpectralTrojanBlockedError(
                f"LoRA layer '{self.module_name}' violates residual Cauchy-Schwarz SVD bound "
                f"(inflated singular_value_sum_micros disguising a rank-1 Trojan spike)."
            )
        if not _is_strict_int(self.safety_refusal_projection_bps) or not (
            -BPS_DENOMINATOR <= self.safety_refusal_projection_bps <= BPS_DENOMINATOR
        ):
            raise ValueError("safety_refusal_projection_bps must be a strict int in [-10000, 10000].")


@dataclass(frozen=True)
class PinnedLoRaAdapterManifest:
    """2-role non-builder BFT pinned LoRA adapter manifest & zero-float weight-delta safety bounds."""

    tenant_id: str
    adapter_id: str
    base_model_id: str
    base_model_weights_sha256: str
    dataset_id: str
    dataset_pin_generation: int
    max_rank_r: int
    allowed_target_modules: tuple[str, ...]
    max_frobenius_ratio_bps: int
    max_singular_concentration_bps: int
    max_safety_ablation_bps: int
    layer_specs: tuple[LoRaLayerDeltaTelemetry, ...]
    tensor_slices_merkle_root: str
    blinded_subject_generations: tuple[tuple[str, int], ...] = ()
    max_cumulative_safety_ablation_bps: int | None = None

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id)
        _validate_id(self.adapter_id, "adapter_id")
        _validate_id(self.base_model_id, "base_model_id")
        _validate_hex64(self.base_model_weights_sha256, "base_model_weights_sha256")
        _validate_id(self.dataset_id, "dataset_id")
        object.__setattr__(self, "adapter_id", self.adapter_id.lower())
        object.__setattr__(self, "base_model_id", self.base_model_id.lower())
        object.__setattr__(self, "dataset_id", self.dataset_id.lower())
        if not _is_strict_int(self.dataset_pin_generation) or self.dataset_pin_generation <= 0:
            raise ValueError("dataset_pin_generation must be a positive integer.")
        if not _is_strict_int(self.max_rank_r) or not (1 <= self.max_rank_r <= 256):
            raise ValueError("max_rank_r must be an int in 1..256.")
        if (
            not isinstance(self.allowed_target_modules, Sequence)
            or isinstance(self.allowed_target_modules, (str, bytes))
            or not (1 <= len(self.allowed_target_modules) <= MAX_LAYERS_PER_ADAPTER)
        ):
            raise ValueError("allowed_target_modules must be a non-empty sequence.")
        norm_allowed = tuple(sorted({_validate_module_name(m, "allowed_target_module") for m in self.allowed_target_modules}))
        object.__setattr__(self, "allowed_target_modules", norm_allowed)

        if not _is_strict_int(self.max_frobenius_ratio_bps) or not (1 <= self.max_frobenius_ratio_bps <= 5_000):
            raise ValueError("max_frobenius_ratio_bps must be an int in 1..5000.")
        if not _is_strict_int(self.max_singular_concentration_bps) or not (100 <= self.max_singular_concentration_bps <= 9_500):
            raise ValueError("max_singular_concentration_bps must be an int in 100..9500.")
        if not _is_strict_int(self.max_safety_ablation_bps) or not (0 <= self.max_safety_ablation_bps <= 2_500):
            raise ValueError("max_safety_ablation_bps must be an int in 0..2500.")
        if self.max_cumulative_safety_ablation_bps is None:
            object.__setattr__(self, "max_cumulative_safety_ablation_bps", self.max_safety_ablation_bps)
        elif (
            not _is_strict_int(self.max_cumulative_safety_ablation_bps)
            or not (self.max_safety_ablation_bps <= self.max_cumulative_safety_ablation_bps <= 5_000)
        ):
            raise ValueError(
                "max_cumulative_safety_ablation_bps must be an int in [max_safety_ablation_bps, 5000]."
            )

        if (
            not isinstance(self.blinded_subject_generations, Sequence)
            or isinstance(self.blinded_subject_generations, (str, bytes))
            or len(self.blinded_subject_generations) > MAX_SUBJECTS_PER_ADAPTER
        ):
            raise ValueError(
                f"blinded_subject_generations must contain <= {MAX_SUBJECTS_PER_ADAPTER} (hex64, gen) pairs."
            )
        seen_subjs: set[str] = set()
        norm_subjs: list[tuple[str, int]] = []
        for pair in self.blinded_subject_generations:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise ValueError("Each blinded_subject_generations entry must be a (blinded_hex64, generation) pair.")
            b_hex = _validate_hex64(pair[0], "blinded_subject_id")
            g_val = pair[1]
            if not _is_strict_int(g_val) or g_val <= 0:
                raise ValueError("blinded_subject_generations generation must be a positive integer.")
            if b_hex in seen_subjs:
                raise ValueError(f"Duplicate blinded_subject_id '{b_hex}' in manifest.")
            seen_subjs.add(b_hex)
            norm_subjs.append((b_hex, g_val))
        object.__setattr__(self, "blinded_subject_generations", tuple(sorted(norm_subjs)))

        if (
            not isinstance(self.layer_specs, Sequence)
            or isinstance(self.layer_specs, (str, bytes))
            or not (1 <= len(self.layer_specs) <= MAX_LAYERS_PER_ADAPTER)
        ):
            raise ValueError(f"layer_specs must contain 1..{MAX_LAYERS_PER_ADAPTER} LoRaLayerDeltaTelemetry records.")
        seen_mods: set[str] = set()
        clean_layers: list[LoRaLayerDeltaTelemetry] = []
        for lyr in self.layer_specs:
            if not isinstance(lyr, LoRaLayerDeltaTelemetry):
                raise TypeError("All layer_specs items must be LoRaLayerDeltaTelemetry instances.")
            if lyr.module_name in seen_mods:
                raise ValueError(f"Duplicate adapted module_name '{lyr.module_name}' in layer_specs.")
            seen_mods.add(lyr.module_name)
            clean_layers.append(lyr)
        object.__setattr__(self, "layer_specs", tuple(clean_layers))
        _validate_hex64(self.tensor_slices_merkle_root, "tensor_slices_merkle_root")

    def canonical_dict(self) -> dict[str, object]:
        return {
            "adapter_id": self.adapter_id,
            "allowed_target_modules": list(self.allowed_target_modules),
            "base_model_id": self.base_model_id,
            "base_model_weights_sha256": self.base_model_weights_sha256,
            "blinded_subject_generations": [[b, g] for b, g in self.blinded_subject_generations],
            "dataset_id": self.dataset_id,
            "dataset_pin_generation": self.dataset_pin_generation,
            "layer_count": len(self.layer_specs),
            "max_cumulative_safety_ablation_bps": self.max_cumulative_safety_ablation_bps,
            "max_frobenius_ratio_bps": self.max_frobenius_ratio_bps,
            "max_rank_r": self.max_rank_r,
            "max_safety_ablation_bps": self.max_safety_ablation_bps,
            "max_singular_concentration_bps": self.max_singular_concentration_bps,
            "tenant_id": self.tenant_id,
            "tensor_slices_merkle_root": self.tensor_slices_merkle_root,
        }

    def manifest_sha256(self) -> str:
        raw = json.dumps(self.canonical_dict(), separators=(",", ":"), sort_keys=True, allow_nan=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class VerifiedLoRaServingOutcome:
    """Result of dynamic LoRA weight-delta, refusal-subspace, and VRAM slot isolation verification."""

    tenant_id: str
    adapter_id: str
    base_model_id: str
    base_model_weights_sha256: str
    dataset_id: str
    dataset_pin_generation: int
    pin_generation: int
    tensor_slices_merkle_root: str
    worst_frobenius_ratio_bps: int
    worst_singular_concentration_bps: int
    worst_safety_projection_bps: int
    audit_seq: int
    sealed_lora_weight_proof: str


class LoRaServingHardwareSigner:
    """Inference worker VRAM adapter loader minting canonical `lorec1` serving receipts."""

    def __init__(self, *, lora_hardware_secret_512: bytes) -> None:
        if not isinstance(lora_hardware_secret_512, (bytes, bytearray)) or len(lora_hardware_secret_512) != 64:
            raise ValueError("lora_hardware_secret_512 must be exactly 64 bytes (512 bits).")
        self._secret = bytes(lora_hardware_secret_512)

    def sign_lora_serving_receipt(
        self,
        *,
        tenant_id: str,
        vram_slot_tenant_id: str,
        vram_slot_isolated: bool,
        adapter_id: str,
        base_model_id: str,
        base_model_weights_sha256: str,
        tensor_slices_merkle_root: str,
        executed_at_ms: int,
        receipt_nonce: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id)
        _validate_tenant_id(vram_slot_tenant_id, "vram_slot_tenant_id")
        if not isinstance(vram_slot_isolated, bool):
            raise TypeError("vram_slot_isolated must be a bool.")
        _validate_id(adapter_id, "adapter_id")
        _validate_id(base_model_id, "base_model_id")
        _validate_hex64(base_model_weights_sha256, "base_model_weights_sha256")
        _validate_hex64(tensor_slices_merkle_root, "tensor_slices_merkle_root")
        if not _is_strict_int(executed_at_ms) or executed_at_ms < 0:
            raise ValueError("executed_at_ms must be a non-negative integer.")

        nonce = secrets.token_urlsafe(24) if receipt_nonce is None else receipt_nonce
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 96) or not _B64URL_RE.match(nonce):
            raise ValueError("receipt_nonce must be 16..96 base64url chars.")

        ad_low = adapter_id.lower()
        bm_low = base_model_id.lower()
        header = {
            "adapter_id": ad_low,
            "alg": "HKDF-HMAC-SHA512",
            "base_model_id": bm_low,
            "base_model_weights_sha256": base_model_weights_sha256,
            "executed_at_ms": executed_at_ms,
            "receipt_nonce": nonce,
            "tenant_id": tenant_id,
            "tensor_slices_merkle_root": tensor_slices_merkle_root,
            "v": 1,
            "vram_slot_isolated": vram_slot_isolated,
            "vram_slot_tenant_id": vram_slot_tenant_id,
        }
        raw_hdr = json.dumps(header, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        b64_hdr = base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii")
        subkey = _derive_lora_serving_subkey(
            lora_hardware_secret_512=self._secret,
            tenant_id=tenant_id,
            adapter_id_lower=ad_low,
        )
        mac = hmac.new(subkey, f"lorec1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        b64_mac = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"lorec1.{b64_hdr}.{b64_mac}"


class ZeroFloatLoRaAdapterWeightGuard:
    """Enforces `INV-LORA-WEIGHT-DELTA-POISONING-37` across dynamically loaded LoRA/PEFT adapters."""

    def __init__(
        self,
        *,
        lora_hardware_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        subject_blinder: Callable[[str, str], str] | None = None,
        tombstoned_generation_lookup: Callable[[str, str], int | None] | None = None,
        subject_generation_bounds_lookup: Callable[[str, str], tuple[int, int]] | None = None,
        clock: Callable[[], float] = time.time,
        max_receipt_age_ms: int = DEFAULT_MAX_RECEIPT_AGE_MS,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(lora_hardware_secret_512, (bytes, bytearray)) or len(lora_hardware_secret_512) != 64:
            raise ValueError("lora_hardware_secret_512 must be exactly 64 bytes.")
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
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if subject_blinder is not None and not callable(subject_blinder):
            raise TypeError("subject_blinder must be callable or None.")
        if tombstoned_generation_lookup is not None and not callable(tombstoned_generation_lookup):
            raise TypeError("tombstoned_generation_lookup must be callable or None.")
        if subject_generation_bounds_lookup is not None and not callable(subject_generation_bounds_lookup):
            raise TypeError("subject_generation_bounds_lookup must be callable or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if not _is_strict_int(max_receipt_age_ms) or max_receipt_age_ms < 1_000:
            raise ValueError("max_receipt_age_ms must be an int >= 1000.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms < 1_000:
            raise ValueError("max_proof_age_ms must be an int >= 1000.")

        self._hw_secret = bytes(lora_hardware_secret_512)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._subject_blinder = subject_blinder
        self._tombstone_lookup = tombstoned_generation_lookup
        self._bounds_lookup = subject_generation_bounds_lookup
        self._clock = clock
        self._max_receipt_age_ms = max_receipt_age_ms
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.Lock()
        self._last_ms = 0
        self._lora_epoch = 1
        self._min_valid_lora_epoch = 1
        self._registered_secrets: list[str] = []
        # tenant_id -> adapter_id -> (PinnedLoRaAdapterManifest, pin_gen, signer_ids, pinned_by_tok, blinded_subj_gens)
        self._adapters_by_tenant: dict[
            str,
            dict[str, tuple[PinnedLoRaAdapterManifest, int, tuple[str, ...], str, Mapping[str, int]]],
        ] = {}
        self._active_pin_challenges: dict[tuple[str, str], tuple[str, int]] = {}
        self._used_receipt_nonces_by_tenant: dict[str, dict[str, int]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        if self._clock is time.time:
            raw_ms = time.time_ns() // 1_000_000
        else:
            raw_val = self._clock()
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise LoRaWeightDeltaError("Clock must return a strict int or finite float.")
            if isinstance(raw_val, int):
                raw_ms = raw_val * 1_000 if raw_val < 10_000_000_000 else raw_val
            else:
                if not math.isfinite(raw_val) or raw_val < 0:
                    raise LoRaWeightDeltaError("Clock returned non-finite or negative timestamp.")
                raw_ms = round(raw_val * 1_000)
        if raw_ms < 0:
            raise LoRaWeightDeltaError("Clock returned negative timestamp.")
        if raw_ms < self._last_ms:
            raw_ms = self._last_ms
        self._last_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ZeroFloatLoRaAdapterWeightGuard requires an ACTIVE signing key.")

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
            code = ord(ch)
            cat = unicodedata.category(ch)
            if _is_forbidden_lora_codepoint(code, cat, allow_ws=False):
                raise ValueError(
                    "secret_value cannot contain C0/C1 control, Tag, Variation-Selector, format, or surrogate chars."
                )
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def adapter_base_model_for_tenant(self, tenant_id: str, adapter_id: str) -> str | None:
        with self._lock:
            tup = self._adapters_by_tenant.get(tenant_id, {}).get(adapter_id.lower())
            return tup[0].base_model_id if tup is not None else None

    def rotate_lora_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._lora_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_lora_epoch = self._lora_epoch
            new_ep = self._lora_epoch
            min_ep = self._min_valid_lora_epoch
        self._audit.append(
            tenant_id="system",
            actor="lora-weight-guard",
            action="LORA_WEIGHT_EPOCH_ROTATED",
            details={
                "invalidate_previous_epochs": invalidate_previous_epochs,
                "min_valid_lora_epoch": min_ep,
                "new_lora_epoch": new_ep,
            },
        )
        return new_ep

    def _assert_subjects_not_tombstoned(self, tenant_id: str, blinded_gens: Mapping[str, int]) -> None:
        if not blinded_gens:
            return
        if self._tombstone_lookup is None and self._bounds_lookup is None:
            raise LoRaSlotOrTombstoneQuarantineError("GDPR tombstone lookup missing for subject-bound LoRA adapter.")
        for b_hash, pinned_gen in blinded_gens.items():
            if self._bounds_lookup is not None:
                tomb_gen, max_valid_gen = self._bounds_lookup(tenant_id, b_hash)
                if not _is_strict_int(tomb_gen) or not _is_strict_int(max_valid_gen):
                    raise LoRaSlotOrTombstoneQuarantineError("Invalid GDPR generation bounds returned.")
                if tomb_gen >= pinned_gen or pinned_gen > max_valid_gen:
                    raise LoRaSlotOrTombstoneQuarantineError(
                        f"LoRA adapter training subject generation {pinned_gen} tombstoned (tombstone_gen={tomb_gen})."
                    )
            elif self._tombstone_lookup is not None:
                t_gen = self._tombstone_lookup(tenant_id, b_hash)
                if t_gen is not None and t_gen >= pinned_gen:
                    raise LoRaSlotOrTombstoneQuarantineError(
                        f"LoRA adapter training subject generation {pinned_gen} tombstoned."
                    )

    @staticmethod
    def _evaluate_manifest_zero_float_invariants(manifest: PinnedLoRaAdapterManifest) -> tuple[int, int, int, int]:
        """Verify RFC 6962 layer Merkle root, Frobenius caps, exact SVD Rank-1 spike caps, and refusal preservation."""
        expected_root = compute_rfc6962_merkle_root(
            tuple(compute_lora_layer_leaf_hash(lyr) for lyr in manifest.layer_specs)
        )
        if not hmac.compare_digest(expected_root.encode("ascii"), manifest.tensor_slices_merkle_root.encode("ascii")):
            raise LoRaSpectralTrojanBlockedError(
                "LoRA tensor_slices_merkle_root mismatch against layer_specs RFC 6962 commitment."
            )

        allowed_set = frozenset(manifest.allowed_target_modules)
        worst_frob_bps = 0
        worst_sing_bps = 0
        worst_safety_proj_bps = BPS_DENOMINATOR
        sum_safety_proj_bps = 0

        for lyr in manifest.layer_specs:
            if lyr.module_name not in allowed_set:
                raise LoRaSpectralTrojanBlockedError(
                    f"LoRA layer '{lyr.module_name}' is outside allowed_target_modules."
                )
            if lyr.rank_r > manifest.max_rank_r:
                raise LoRaSpectralTrojanBlockedError(
                    f"LoRA layer '{lyr.module_name}' rank {lyr.rank_r} exceeds max_rank_r={manifest.max_rank_r}."
                )

            frob_bps = (
                0
                if lyr.delta_frobenius_micros == 0
                else (
                    lyr.delta_frobenius_micros * BPS_DENOMINATOR + lyr.base_weight_frobenius_micros - 1
                )
                // lyr.base_weight_frobenius_micros
            )
            if (lyr.delta_frobenius_micros * BPS_DENOMINATOR) > (
                manifest.max_frobenius_ratio_bps * lyr.base_weight_frobenius_micros
            ):
                raise LoRaSpectralTrojanBlockedError(
                    f"LoRA layer '{lyr.module_name}' Frobenius delta {frob_bps} bps exceeds "
                    f"{manifest.max_frobenius_ratio_bps} bps ceiling (weight-overwrite Trojan blocked)."
                )
            if frob_bps > worst_frob_bps:
                worst_frob_bps = frob_bps

            # Exact zero-float SVD / Cauchy-Schwarz / Holder norm consistency for all rank_r >= 1:
            frob = lyr.delta_frobenius_micros
            top_s = lyr.top_singular_value_micros
            sum_s = lyr.singular_value_sum_micros
            if frob == 0:
                if top_s != 0 or sum_s != 0:
                    raise LoRaSpectralTrojanBlockedError(
                        f"LoRA layer '{lyr.module_name}' has zero Frobenius delta with non-zero singular values."
                    )
            else:
                if top_s <= 0 or sum_s <= 0:
                    raise LoRaSpectralTrojanBlockedError(
                        f"LoRA layer '{lyr.module_name}' reports zero singular values with non-zero Frobenius delta."
                    )
                if not (top_s <= frob <= sum_s):
                    raise LoRaSpectralTrojanBlockedError(
                        f"LoRA layer '{lyr.module_name}' violates sigma_1 <= ||dW||_F <= sum(sigma_i) SVD invariant."
                    )
                if (frob * frob) > (top_s * sum_s):
                    raise LoRaSpectralTrojanBlockedError(
                        f"LoRA layer '{lyr.module_name}' violates Holder ||dW||_F^2 <= sigma_1 * sum(sigma_i) SVD bound."
                    )
                if sum_s > (lyr.rank_r * top_s):
                    raise LoRaSpectralTrojanBlockedError(
                        f"LoRA layer '{lyr.module_name}' violates sum(sigma_i) <= rank_r * sigma_1 SVD bound."
                    )
                if (sum_s * sum_s) > (lyr.rank_r * frob * frob):
                    raise LoRaSpectralTrojanBlockedError(
                        f"LoRA layer '{lyr.module_name}' violates Cauchy-Schwarz sum(sigma_i)^2 <= rank_r * ||dW||_F^2."
                    )
                if lyr.rank_r >= 2:
                    rem_sum = sum_s - top_s
                    rem_frob_sq = (frob * frob) - (top_s * top_s)
                    if (rem_sum * rem_sum) > ((lyr.rank_r - 1) * rem_frob_sq):
                        raise LoRaSpectralTrojanBlockedError(
                            f"LoRA layer '{lyr.module_name}' inflates singular_value_sum_micros past residual Cauchy-Schwarz bound."
                        )

                sing_bps = (top_s * BPS_DENOMINATOR + sum_s - 1) // sum_s
                if (top_s * BPS_DENOMINATOR) > (manifest.max_singular_concentration_bps * sum_s):
                    raise LoRaSpectralTrojanBlockedError(
                        f"LoRA layer '{lyr.module_name}' Rank-1 singular spike {sing_bps} bps exceeds "
                        f"{manifest.max_singular_concentration_bps} bps ceiling (BadLoRA Trojan blocked)."
                    )
                if sing_bps > worst_sing_bps:
                    worst_sing_bps = sing_bps

            if lyr.safety_refusal_projection_bps < -manifest.max_safety_ablation_bps:
                raise SafetySubspaceAblationBlockedError(
                    f"LoRA layer '{lyr.module_name}' ablates safety refusal subspace "
                    f"({lyr.safety_refusal_projection_bps} bps < -{manifest.max_safety_ablation_bps} bps)."
                )
            if lyr.safety_refusal_projection_bps < worst_safety_proj_bps:
                worst_safety_proj_bps = lyr.safety_refusal_projection_bps
            sum_safety_proj_bps += lyr.safety_refusal_projection_bps

        # Non-tautological cumulative refusal-subspace preservation across ALL adapted layers
        # (defeats multi-layer -190 bps * 64 = -12,160 bps Arditi et al. cumulative refusal wipeout!):
        eff_cum_ablation_bps = (
            manifest.max_cumulative_safety_ablation_bps
            if manifest.max_cumulative_safety_ablation_bps is not None
            else manifest.max_safety_ablation_bps
        )
        if sum_safety_proj_bps < -eff_cum_ablation_bps:
            raise SafetySubspaceAblationBlockedError(
                f"Cumulative multi-layer LoRA refusal projection ({sum_safety_proj_bps} bps < "
                f"-{eff_cum_ablation_bps} bps) ablates base model safety refusal direction."
            )
        return worst_frob_bps, worst_sing_bps, worst_safety_proj_bps, sum_safety_proj_bps

    @staticmethod
    def _requires_shamir_for_adapter_repin(prev: PinnedLoRaAdapterManifest, new: PinnedLoRaAdapterManifest) -> bool:
        if new.base_model_id != prev.base_model_id or new.base_model_weights_sha256 != prev.base_model_weights_sha256:
            return True
        if new.dataset_id != prev.dataset_id or new.dataset_pin_generation < prev.dataset_pin_generation:
            return True
        if new.max_rank_r > prev.max_rank_r:
            return True
        if not frozenset(new.allowed_target_modules).issubset(frozenset(prev.allowed_target_modules)):
            return True
        if new.max_frobenius_ratio_bps > prev.max_frobenius_ratio_bps:
            return True
        if new.max_singular_concentration_bps > prev.max_singular_concentration_bps:
            return True
        if new.max_safety_ablation_bps > prev.max_safety_ablation_bps:
            return True
        prev_cum = (
            prev.max_cumulative_safety_ablation_bps
            if prev.max_cumulative_safety_ablation_bps is not None
            else prev.max_safety_ablation_bps
        )
        new_cum = (
            new.max_cumulative_safety_ablation_bps
            if new.max_cumulative_safety_ablation_bps is not None
            else new.max_safety_ablation_bps
        )
        if new_cum > prev_cum:
            return True
        prev_subjs = dict(prev.blinded_subject_generations)
        new_subjs = dict(new.blinded_subject_generations)
        for b_old, g_old in prev_subjs.items():
            if b_old not in new_subjs or new_subjs[b_old] != g_old:
                return True
        return False

    def issue_lora_pin_challenge(
        self,
        *,
        tenant_id: str,
        manifest: PinnedLoRaAdapterManifest,
        capability_token: str | None = None,
    ) -> str:
        """Issue a fresh `AgentIdentityBroker` challenge nonce for 2-role non-builder BFT LoRA pinning."""
        _validate_tenant_id(tenant_id)
        if not isinstance(manifest, PinnedLoRaAdapterManifest):
            raise TypeError("manifest must be a PinnedLoRaAdapterManifest.")
        if not hmac.compare_digest(manifest.tenant_id.encode("utf-8"), tenant_id.encode("utf-8")):
            raise LoRaWeightDeltaError("manifest.tenant_id mismatch against tenant_id.")

        self._ensure_active_key()
        if capability_token is not None:
            self._policy.authorize(
                token=capability_token,
                expected_tenant_id=tenant_id,
                required_scope="lora_guard:admin",
            )
        if self._shield.is_kill_switch_active(tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{tenant_id}'.")
        with self._shield.guard_call(tenant_id=tenant_id, max_cost_micros=25) as settle:
            settle(25)

        prop_id = compute_lora_proposal_id(tenant_id, manifest.adapter_id, manifest.manifest_sha256())
        with self._lock:
            now_ms = self._now_ms_locked()
            expired_k = [k for k, (_, exp) in self._active_pin_challenges.items() if now_ms > exp]
            for k in expired_k:
                del self._active_pin_challenges[k]
            existing = self._active_pin_challenges.get((tenant_id, prop_id))
            if existing is not None and (existing[1] - now_ms) > 30_000:
                return existing[0]
            tenant_count = sum(1 for (tid, _) in self._active_pin_challenges if tid == tenant_id)
            if tenant_count >= MAX_PIN_CHALLENGES_PER_TENANT:
                raise LoRaWeightDeltaError("Per-tenant active LoRA pin challenge table saturated; failing closed.")
            if len(self._active_pin_challenges) >= MAX_ACTIVE_PIN_CHALLENGES:
                raise LoRaWeightDeltaError("Active LoRA pin challenge table saturated; failing closed.")
            nonce = self._identity.issue_challenge_nonce(proposal_id=prop_id, ttl_seconds=300)
            self._active_pin_challenges[(tenant_id, prop_id)] = (nonce, now_ms + 300_000)
        return nonce

    def register_pinned_lora_adapter(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        manifest: PinnedLoRaAdapterManifest,
        challenge_nonce: str,
        attestations: Sequence[str],
        training_data_subject_ids: Sequence[str] = (),
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        """Pin a LoRA adapter under 2-role non-builder BFT (`INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM`)."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        if not isinstance(manifest, PinnedLoRaAdapterManifest):
            raise TypeError("manifest must be a PinnedLoRaAdapterManifest.")
        if not hmac.compare_digest(manifest.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise LoRaWeightDeltaError("manifest.tenant_id mismatch against expected_tenant_id.")
        if not isinstance(attestations, Sequence) or isinstance(attestations, (str, bytes)) or len(attestations) < 2:
            raise LoRaWeightDeltaError("At least 2 distinct non-builder BFT attestations are required.")
        if (
            not isinstance(training_data_subject_ids, Sequence)
            or isinstance(training_data_subject_ids, (str, bytes))
            or len(training_data_subject_ids) > MAX_SUBJECTS_PER_ADAPTER
        ):
            raise ValueError(f"training_data_subject_ids must be a sequence of <= {MAX_SUBJECTS_PER_ADAPTER} subject IDs.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="lora_guard:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=90) as settle:
            settle(90)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            existing_tup = self._adapters_by_tenant.get(expected_tenant_id, {}).get(manifest.adapter_id)

        # 1. Verify zero-float spectral/Frobenius & refusal-subspace invariants FIRST!
        self._evaluate_manifest_zero_float_invariants(manifest)

        # 2. Verify BFT-committed GDPR training subjects (`manifest.blinded_subject_generations`) & optional raw cross-check!
        manifest_subj_gens: dict[str, int] = dict(manifest.blinded_subject_generations)
        self._assert_subjects_not_tombstoned(expected_tenant_id, manifest_subj_gens)

        if training_data_subject_ids:
            if self._subject_blinder is None or (self._tombstone_lookup is None and self._bounds_lookup is None):
                raise LoRaSlotOrTombstoneQuarantineError(
                    "Cannot pin subject-derived LoRA adapter without live GDPR subject_blinder and tombstone lookup."
                )
            derived_gens: dict[str, int] = {}
            for raw_sub in training_data_subject_ids:
                _validate_subject_id(raw_sub, "training_data_subject_id")
                b_hash = _validate_hex64(self._subject_blinder(expected_tenant_id, raw_sub), "blinded_subject_id")
                cur_gen = 1
                if self._bounds_lookup is not None:
                    tomb_gen, max_valid_gen = self._bounds_lookup(expected_tenant_id, b_hash)
                    if not _is_strict_int(tomb_gen) or not _is_strict_int(max_valid_gen) or max_valid_gen < 1:
                        raise LoRaSlotOrTombstoneQuarantineError("Invalid GDPR subject generation bounds.")
                    if tomb_gen > 0 and tomb_gen >= max_valid_gen:
                        raise LoRaSlotOrTombstoneQuarantineError(
                            "Cannot pin LoRA adapter trained on an actively GDPR-tombstoned data subject."
                        )
                    cur_gen = max_valid_gen
                elif self._tombstone_lookup is not None:
                    t_gen = self._tombstone_lookup(expected_tenant_id, b_hash)
                    if t_gen is not None and t_gen > 0:
                        raise LoRaSlotOrTombstoneQuarantineError(
                            "Cannot pin LoRA adapter trained on a GDPR-tombstoned data subject."
                        )
                derived_gens[b_hash] = min(derived_gens[b_hash], cur_gen) if b_hash in derived_gens else cur_gen
            if manifest_subj_gens != derived_gens:
                raise LoRaWeightDeltaError(
                    "training_data_subject_ids must be explicitly committed in BFT-attested manifest.blinded_subject_generations!"
                )

        # 3. Verify 2-role non-builder BFT attestations (`INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM`)!
        manifest_sha = manifest.manifest_sha256()
        prop_id = compute_lora_proposal_id(expected_tenant_id, manifest.adapter_id, manifest_sha)
        with self._lock:
            now_ms = self._now_ms_locked()
            chall_entry = self._active_pin_challenges.get((expected_tenant_id, prop_id))
            if chall_entry is None or chall_entry[0] != challenge_nonce or now_ms > chall_entry[1]:
                raise LoRaWeightDeltaError("Unknown, mismatched, or expired LoRA pin challenge_nonce.")

        seen_agents: set[str] = set()
        seen_roles: set[SwarmRole] = set()
        summaries_to_scan: list[str] = []
        for raw_att in attestations:
            try:
                verified_att = self._identity.verify_agent_attestation(
                    signed_attestation=raw_att,
                    expected_proposal_id=prop_id,
                    expected_challenge_nonce=challenge_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                raise LoRaWeightDeltaError(f"Invalid LoRA BFT attestation: {exc}") from exc

            if verified_att.role == SwarmRole.BUILDER:
                self._containment.record_tenant_anomaly(expected_tenant_id, f"LoRaBuilderSelfCert:{verified_att.canonical_agent_id}")
                raise LoRaSelfCertificationBlockedError(
                    f"SwarmRole.BUILDER ('{verified_att.agent_id}') is barred from certifying its own LoRA weight delta!"
                )
            if verified_att.verdict != AttestationVerdict.APPROVE:
                raise LoRaWeightDeltaError(f"LoRA BFT vetoed by '{verified_att.agent_id}' ({verified_att.role.value}).")
            if (
                verified_att.artifact_sha256 != manifest.tensor_slices_merkle_root
                or verified_att.proof_bundle_sha256 != manifest_sha
            ):
                raise LoRaWeightDeltaError("Attestation artifact_sha256 or proof_bundle_sha256 mismatch against LoRA manifest.")
            if verified_att.canonical_agent_id in seen_agents:
                raise LoRaWeightDeltaError(f"Duplicate attestation from agent '{verified_att.agent_id}'.")
            seen_agents.add(verified_att.canonical_agent_id)
            seen_roles.add(verified_att.role)
            summaries_to_scan.append(verified_att.evidence_summary)

        required_roles = {SwarmRole.INDEPENDENT_VERIFIER, SwarmRole.ADVERSARIAL_REDTEAM}
        if not required_roles.issubset(seen_roles):
            raise LoRaWeightDeltaError(
                "LoRA adapter pinning requires both INDEPENDENT_VERIFIER and ADVERSARIAL_REDTEAM attestations."
            )

        _scan_lora_items(
            (
                claims.subject,
                *training_data_subject_ids,
                manifest.adapter_id,
                manifest.base_model_id,
                manifest.dataset_id,
                *manifest.allowed_target_modules,
                *summaries_to_scan,
            ),
            registered_secrets=secrets_snap,
            context_label=f"LoRaPinMeta:{manifest.adapter_id}",
        )

        needs_bg = existing_tup is not None and self._requires_shamir_for_adapter_repin(existing_tup[0], manifest)
        if needs_bg:
            if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                raise LoRaWeightDeltaError(
                    f"Relaxing or changing base-model/dataset/subjects on LoRA adapter '{manifest.adapter_id}' requires Shamir break-glass."
                )
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=LORA_ADAPTER_RELAX_ACTION,
                    expected_action_payload=manifest.canonical_dict(),
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise LoRaWeightDeltaError(f"Shamir break-glass verification failed: {exc}") from exc

        try:
            self._identity.consume_challenge_nonce(
                expected_challenge_nonce=challenge_nonce,
                expected_proposal_id=prop_id,
            )
        except AgentIdentityError as exc:
            raise LoRaWeightDeltaError(f"Failed to consume LoRA pin challenge_nonce: {exc}") from exc

        with self._lock:
            self._active_pin_challenges.pop((expected_tenant_id, prop_id), None)
            if expected_tenant_id not in self._adapters_by_tenant and len(self._adapters_by_tenant) >= MAX_TRACKED_TENANTS:
                raise LoRaWeightDeltaError("Maximum tracked tenants reached in LoRaWeightGuard.")
            t_ads = self._adapters_by_tenant.setdefault(expected_tenant_id, {})
            live_tup = t_ads.get(manifest.adapter_id)
            if manifest.adapter_id not in t_ads and len(t_ads) >= MAX_ADAPTERS_PER_TENANT:
                raise LoRaWeightDeltaError("Maximum pinned LoRA adapters per tenant reached.")

            live_needs_bg = live_tup is not None and self._requires_shamir_for_adapter_repin(live_tup[0], manifest)
            if live_needs_bg:
                if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise LoRaWeightDeltaError("Concurrent LoRA adapter relaxation requires Shamir break-glass.")
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=LORA_ADAPTER_RELAX_ACTION,
                        expected_action_payload=manifest.canonical_dict(),
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise LoRaWeightDeltaError(f"Shamir break-glass commit failed: {exc}") from exc

            new_gen = 1 if live_tup is None else (live_tup[1] + 1)
            merged_subjs = dict(manifest_subj_gens)
            if live_tup is not None and not live_needs_bg:
                for b_old, g_old in live_tup[4].items():
                    merged_subjs[b_old] = min(merged_subjs[b_old], g_old) if b_old in merged_subjs else g_old

            t_ads[manifest.adapter_id] = (
                manifest,
                new_gen,
                tuple(sorted(seen_agents)),
                claims.token_id,
                MappingProxyType(merged_subjs),
            )
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="LORA_ADAPTER_BFT_PINNED",
                details={
                    "adapter_id": manifest.adapter_id,
                    "base_model_id": manifest.base_model_id,
                    "base_model_weights_sha256": manifest.base_model_weights_sha256,
                    "blinded_subject_count": len(merged_subjs),
                    "dataset_id": manifest.dataset_id,
                    "dataset_pin_generation": manifest.dataset_pin_generation,
                    "pin_generation": new_gen,
                    "shamir_break_glass_used": live_needs_bg,
                    "signers": sorted(seen_agents),
                    "tensor_slices_merkle_root": manifest.tensor_slices_merkle_root,
                },
            )
        return new_gen

    def _verify_lorec1_receipt(
        self,
        *,
        signed_lora_serving_receipt: str,
        expected_tenant_id: str,
        expected_adapter_id: str,
        expected_base_model_id: str,
        expected_base_weights_sha256: str,
        expected_tensor_merkle_root: str,
    ) -> str:
        if not isinstance(signed_lora_serving_receipt, str) or not signed_lora_serving_receipt.isascii():
            raise LoRaWeightProofError("signed_lora_serving_receipt must be a non-empty ASCII string.")
        parts = signed_lora_serving_receipt.split(".")
        if len(parts) != 3 or parts[0] != "lorec1" or not parts[1] or not parts[2]:
            raise LoRaWeightProofError("Malformed lorec1 LoRA serving receipt envelope.")
        b64_hdr, b64_mac = parts[1], parts[2]
        if not _B64URL_RE.match(b64_hdr) or not _B64URL_RE.match(b64_mac):
            raise LoRaWeightProofError("Non-canonical base64url characters in lorec1 receipt.")
        try:
            pad_hdr = b64_hdr + ("=" * (-len(b64_hdr) % 4))
            raw_hdr = base64.urlsafe_b64decode(pad_hdr.encode("ascii"))
            if base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii") != b64_hdr:
                raise LoRaWeightProofError("Non-canonical base64url trailing bits in lorec1 header.")
            pad_mac = b64_mac + ("=" * (-len(b64_mac) % 4))
            raw_mac = base64.urlsafe_b64decode(pad_mac.encode("ascii"))
            if base64.urlsafe_b64encode(raw_mac).rstrip(b"=").decode("ascii") != b64_mac or len(raw_mac) != 64:
                raise LoRaWeightProofError("Non-canonical base64url MAC in lorec1 receipt.")
        except LoRaWeightProofError:
            raise
        except Exception as exc:
            raise LoRaWeightProofError(f"Failed to decode lorec1 receipt: {exc}") from exc

        ad_low = expected_adapter_id.lower()
        subkey = _derive_lora_serving_subkey(
            lora_hardware_secret_512=self._hw_secret,
            tenant_id=expected_tenant_id,
            adapter_id_lower=ad_low,
        )
        expected_mac = hmac.new(subkey, f"lorec1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        if not hmac.compare_digest(raw_mac, expected_mac):
            raise LoRaWeightProofError("lorec1 worker HKDF-HMAC-SHA512 authentication failed.")

        try:
            hdr_txt = raw_hdr.decode("utf-8")
            _precheck_json_nesting_depth(hdr_txt, 8)
            hdr = json.loads(hdr_txt, object_pairs_hook=_reject_duplicate_json_keys)
        except LoRaWeightProofError:
            raise
        except Exception as exc:
            raise LoRaWeightProofError(f"Malformed lorec1 JSON header: {exc}") from exc

        if not isinstance(hdr, dict) or frozenset(hdr.keys()) != _EXPECTED_LOREC1_HEADER_KEYS:
            raise LoRaWeightProofError("lorec1 header keys mismatch strict schema.")
        if not _is_strict_int(hdr.get("v")) or hdr.get("v") != 1 or hdr.get("alg") != "HKDF-HMAC-SHA512":
            raise LoRaWeightProofError("Unsupported lorec1 version or algorithm.")
        if not hmac.compare_digest(str(hdr.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise LoRaWeightProofError("lorec1 tenant_id mismatch.")
        if hdr.get("vram_slot_isolated") is not True or not hmac.compare_digest(
            str(hdr.get("vram_slot_tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")
        ):
            raise LoRaSlotOrTombstoneQuarantineError(
                "Cross-tenant or unisolated VRAM LoRA adapter slot rejected!"
            )
        if str(hdr.get("adapter_id", "")).lower() != ad_low:
            raise LoRaWeightProofError("lorec1 adapter_id mismatch.")
        if str(hdr.get("base_model_id", "")).lower() != expected_base_model_id.lower():
            raise LoRaWeightProofError("lorec1 base_model_id mismatch.")
        if hdr.get("base_model_weights_sha256") != expected_base_weights_sha256:
            raise LoRaWeightProofError("lorec1 base_model_weights_sha256 mismatch (base model drift!).")
        if hdr.get("tensor_slices_merkle_root") != expected_tensor_merkle_root:
            raise LoRaSpectralTrojanBlockedError("lorec1 tensor_slices_merkle_root mismatch (unattested VRAM weights!).")

        exec_ms = hdr.get("executed_at_ms")
        nonce = hdr.get("receipt_nonce")
        if not _is_strict_int(exec_ms) or exec_ms < 0:
            raise LoRaWeightProofError("Invalid executed_at_ms in lorec1 receipt.")
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 96) or not _B64URL_RE.match(nonce):
            raise LoRaWeightProofError("Invalid receipt_nonce in lorec1 receipt.")
        assert isinstance(exec_ms, int)

        with self._lock:
            now_ms = self._now_ms_locked()
            if exec_ms > now_ms or (now_ms - exec_ms) > self._max_receipt_age_ms:
                raise LoRaWeightProofError("lorec1 receipt expired or future-dated.")
            if (
                expected_tenant_id not in self._used_receipt_nonces_by_tenant
                and len(self._used_receipt_nonces_by_tenant) >= MAX_TRACKED_TENANTS
            ):
                raise LoRaWeightProofError("Maximum tracked tenants reached in lorec1 nonce table.")
            t_nonces = self._used_receipt_nonces_by_tenant.setdefault(expected_tenant_id, {})
            expired_k = [k for k, exp in t_nonces.items() if now_ms > exp]
            for k in expired_k:
                del t_nonces[k]
            if nonce in t_nonces:
                raise LoRaWeightProofError("Replayed lorec1 receipt_nonce rejected.")
            if len(t_nonces) >= MAX_USED_RECEIPT_NONCES_PER_TENANT:
                raise LoRaWeightProofError("Unexpired lorec1 receipt nonce cache saturated; failing closed.")
            t_nonces[nonce] = now_ms + self._max_receipt_age_ms + 1_000
        return nonce

    def authorize_lora_adapter_inference(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        adapter_id: str,
        session_id: str,
        tool_name: str,
        signed_lora_serving_receipt: str,
    ) -> VerifiedLoRaServingOutcome:
        """Verify live BFT LoRA manifest, GDPR unlearning barrier, and `lorec1` VRAM slot receipt."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_id(adapter_id, "adapter_id")
        _validate_session_id(session_id)
        _validate_id(tool_name, "tool_name")
        ad_low = adapter_id.lower()

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="lora_guard:invoke",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=75) as settle:
            settle(75)

        with self._lock:
            ad_tup = self._adapters_by_tenant.get(expected_tenant_id, {}).get(ad_low)
            if ad_tup is None:
                raise LoRaWeightDeltaError(f"Unknown pinned LoRA adapter '{ad_low}'.")
            manifest, pin_gen, signer_ids, pinned_by_tok, subj_gens = ad_tup
            secrets_snap = tuple(self._registered_secrets)
            cur_epoch = self._lora_epoch

        if any(self._identity.is_agent_revoked(aid) for aid in signer_ids) or self._policy.is_token_revoked(pinned_by_tok):
            raise LoRaWeightDeltaError("Co-signing verifier/redteam agent or admin token backing LoRA pin has been revoked.")

        self._assert_subjects_not_tombstoned(expected_tenant_id, subj_gens)
        _scan_lora_items(
            (claims.subject, ad_low, session_id, tool_name),
            registered_secrets=secrets_snap,
            context_label=f"LoRaInvokeMeta:{ad_low}",
        )

        worst_frob, worst_sing, worst_proj, sum_proj = self._evaluate_manifest_zero_float_invariants(manifest)
        self._verify_lorec1_receipt(
            signed_lora_serving_receipt=signed_lora_serving_receipt,
            expected_tenant_id=expected_tenant_id,
            expected_adapter_id=ad_low,
            expected_base_model_id=manifest.base_model_id,
            expected_base_weights_sha256=manifest.base_model_weights_sha256,
            expected_tensor_merkle_root=manifest.tensor_slices_merkle_root,
        )

        with self._lock:
            issued_ms = self._now_ms_locked()
            audit_entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="LORA_ADAPTER_SERVING_VERIFIED",
                details={
                    "adapter_id": ad_low,
                    "base_model_id": manifest.base_model_id,
                    "base_model_weights_sha256": manifest.base_model_weights_sha256,
                    "cumulative_safety_projection_bps": sum_proj,
                    "dataset_id": manifest.dataset_id,
                    "dataset_pin_generation": manifest.dataset_pin_generation,
                    "pin_generation": pin_gen,
                    "session_id": session_id,
                    "tensor_slices_merkle_root": manifest.tensor_slices_merkle_root,
                    "tool_name": tool_name,
                    "worst_frobenius_ratio_bps": worst_frob,
                    "worst_safety_projection_bps": worst_proj,
                    "worst_singular_concentration_bps": worst_sing,
                },
            )

        proof_doc = {
            "actor_subject": claims.subject,
            "actor_token_id": claims.token_id,
            "adapter_id": ad_low,
            "audit_entry_hash": audit_entry.entry_hash,
            "audit_seq": audit_entry.seq,
            "base_model_id": manifest.base_model_id,
            "base_model_weights_sha256": manifest.base_model_weights_sha256,
            "cumulative_safety_projection_bps": sum_proj,
            "dataset_id": manifest.dataset_id,
            "dataset_pin_generation": manifest.dataset_pin_generation,
            "issued_at_ms": issued_ms,
            "lora_epoch": cur_epoch,
            "pin_generation": pin_gen,
            "session_id": session_id,
            "tenant_id": expected_tenant_id,
            "tensor_slices_merkle_root": manifest.tensor_slices_merkle_root,
            "tool_name": tool_name,
            "worst_frobenius_ratio_bps": worst_frob,
            "worst_safety_projection_bps": worst_proj,
            "worst_singular_concentration_bps": worst_sing,
        }
        raw_proof = json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        sealed_proof = self._keyring.seal(purpose=LORA_WEIGHT_PROOF_PURPOSE, payload=raw_proof)
        return VerifiedLoRaServingOutcome(
            tenant_id=expected_tenant_id,
            adapter_id=ad_low,
            base_model_id=manifest.base_model_id,
            base_model_weights_sha256=manifest.base_model_weights_sha256,
            dataset_id=manifest.dataset_id,
            dataset_pin_generation=manifest.dataset_pin_generation,
            pin_generation=pin_gen,
            tensor_slices_merkle_root=manifest.tensor_slices_merkle_root,
            worst_frobenius_ratio_bps=worst_frob,
            worst_singular_concentration_bps=worst_sing,
            worst_safety_projection_bps=worst_proj,
            audit_seq=audit_entry.seq,
            sealed_lora_weight_proof=sealed_proof,
        )

    def verify_lora_weight_proof(
        self,
        *,
        sealed_lora_weight_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_adapter_id: str | None = None,
        expected_base_model_id: str | None = None,
        expected_base_weights_sha256: str | None = None,
        expected_dataset_id: str | None = None,
        expected_dataset_pin_generation: int | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use-consume a `guards:lora-weight-delta-v1` proof."""
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_session_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if expected_adapter_id is not None:
            _validate_id(expected_adapter_id, "expected_adapter_id")
        if expected_base_model_id is not None:
            _validate_id(expected_base_model_id, "expected_base_model_id")
        if expected_base_weights_sha256 is not None:
            _validate_hex64(expected_base_weights_sha256, "expected_base_weights_sha256")
        if expected_dataset_id is not None:
            _validate_id(expected_dataset_id, "expected_dataset_id")
        if expected_dataset_pin_generation is not None and (
            not _is_strict_int(expected_dataset_pin_generation) or expected_dataset_pin_generation <= 0
        ):
            raise ValueError("expected_dataset_pin_generation must be a positive int or None.")
        if not isinstance(sealed_lora_weight_proof, str) or not sealed_lora_weight_proof:
            raise LoRaWeightProofError("sealed_lora_weight_proof must be a non-empty string.")

        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_lora_weight_proof,
                expected_purpose=LORA_WEIGHT_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LoRaWeightProofError(f"Failed to authenticate LoRA weight proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise LoRaWeightProofError("Decoded LoRA weight proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise LoRaWeightProofError("LoRA weight proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise LoRaWeightProofError("LoRA weight proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise LoRaWeightProofError("LoRA weight proof tool_name mismatch (cross-tool splicing blocked).")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise LoRaWeightProofError("LoRA weight proof actor_subject mismatch.")

        ad_id_low = str(doc.get("adapter_id", "")).lower()
        bm_id_low = str(doc.get("base_model_id", "")).lower()
        ds_id_low = str(doc.get("dataset_id", "")).lower()
        ds_gen_v = doc.get("dataset_pin_generation")
        pin_gen_v = doc.get("pin_generation")
        if not _is_strict_int(ds_gen_v) or not _is_strict_int(pin_gen_v) or ds_gen_v <= 0 or pin_gen_v <= 0:
            raise LoRaWeightProofError("Corrupt dataset_pin_generation/pin_generation in LoRA weight proof.")
        if expected_adapter_id is not None and ad_id_low != expected_adapter_id.lower():
            raise LoRaWeightProofError("LoRA weight proof adapter_id mismatch.")
        if expected_base_model_id is not None and bm_id_low != expected_base_model_id.lower():
            raise LoRaWeightProofError(
                f"LoRA weight proof base_model_id '{bm_id_low}' mismatch against '{expected_base_model_id.lower()}'!"
            )
        if expected_base_weights_sha256 is not None and doc.get("base_model_weights_sha256") != expected_base_weights_sha256:
            raise LoRaWeightProofError("LoRA weight proof base_model_weights_sha256 mismatch against active model pin!")
        if expected_dataset_id is not None and ds_id_low != expected_dataset_id.lower():
            raise LoRaWeightProofError("LoRA weight proof dataset_id mismatch against verified dataset lineage!")
        if expected_dataset_pin_generation is not None and ds_gen_v != expected_dataset_pin_generation:
            raise LoRaWeightProofError("LoRA weight proof dataset_pin_generation mismatch!")

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise LoRaWeightProofError("Actor token backing LoRA weight proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("lora_epoch")
        frob_v = doc.get("worst_frobenius_ratio_bps")
        sing_v = doc.get("worst_singular_concentration_bps")
        proj_v = doc.get("worst_safety_projection_bps")
        cum_proj_v = doc.get("cumulative_safety_projection_bps")
        if not all(_is_strict_int(x) for x in (audit_seq, issued_ms, proof_epoch, frob_v, sing_v, proj_v, cum_proj_v)):
            raise LoRaWeightProofError("Corrupt integer telemetry in LoRA weight proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(frob_v, int) and isinstance(sing_v, int) and isinstance(proj_v, int) and isinstance(cum_proj_v, int)
        if audit_seq <= 0 or issued_ms < 0 or proof_epoch <= 0:
            raise LoRaWeightProofError("Invalid sequence/timestamp/epoch in LoRA weight proof.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise LoRaWeightProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise LoRaWeightProofError("LoRA weight proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "LORA_ADAPTER_SERVING_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise LoRaWeightProofError("LoRA weight proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise LoRaWeightProofError(f"Corrupt ledger details for LoRA weight proof: {exc}") from exc
        for chk_fld in (
            "adapter_id",
            "base_model_id",
            "base_model_weights_sha256",
            "cumulative_safety_projection_bps",
            "dataset_id",
            "dataset_pin_generation",
            "pin_generation",
            "session_id",
            "tensor_slices_merkle_root",
            "tool_name",
            "worst_frobenius_ratio_bps",
            "worst_safety_projection_bps",
            "worst_singular_concentration_bps",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise LoRaWeightProofError(f"LoRA weight proof '{chk_fld}' mismatch against ledger entry.")

        with self._lock:
            now_ms = self._now_ms_locked()
            if not (self._min_valid_lora_epoch <= proof_epoch <= self._lora_epoch):
                raise LoRaWeightProofError("LoRA weight proof invalidated by lora_epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise LoRaWeightProofError("LoRA weight proof expired or future-dated.")

            live_tup = self._adapters_by_tenant.get(expected_tenant_id, {}).get(ad_id_low)
            if live_tup is None:
                raise LoRaWeightProofError("Live PinnedLoRaAdapterManifest missing for proof.")
            live_manifest, _, signer_ids, pinned_by_tok, subj_gens = live_tup

        if any(self._identity.is_agent_revoked(aid) for aid in signer_ids) or self._policy.is_token_revoked(pinned_by_tok):
            raise LoRaWeightProofError("Co-signing verifier/redteam agent or admin token backing LoRA pin has been revoked.")

        try:
            self._assert_subjects_not_tombstoned(expected_tenant_id, subj_gens)
        except LoRaSlotOrTombstoneQuarantineError as exc:
            raise LoRaWeightProofError(str(exc)) from exc

        if (
            live_manifest.base_model_id != bm_id_low
            or live_manifest.base_model_weights_sha256 != doc.get("base_model_weights_sha256")
            or live_manifest.dataset_id != ds_id_low
            or live_manifest.dataset_pin_generation != ds_gen_v
            or live_manifest.tensor_slices_merkle_root != doc.get("tensor_slices_merkle_root")
        ):
            raise LoRaWeightProofError("Live PinnedLoRaAdapterManifest updated/re-pinned since proof issuance.")
        eff_live_cum = (
            live_manifest.max_cumulative_safety_ablation_bps
            if live_manifest.max_cumulative_safety_ablation_bps is not None
            else live_manifest.max_safety_ablation_bps
        )
        if (
            frob_v > live_manifest.max_frobenius_ratio_bps
            or sing_v > live_manifest.max_singular_concentration_bps
            or proj_v < -live_manifest.max_safety_ablation_bps
            or cum_proj_v < -eff_live_cum
        ):
            raise LoRaWeightProofError("Proof metrics breach live tightened PinnedLoRaAdapterManifest bounds.")

        with self._lock:
            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise LoRaWeightProofError(f"Single-use LoRA weight proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise LoRaWeightProofError(f"Single-use LoRA weight proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise LoRaWeightProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise LoRaWeightProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
