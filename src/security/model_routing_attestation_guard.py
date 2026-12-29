"""Phase 21 (North Star 12.0): Cryptographic Model-Supply-Chain Pinning & Inference-Endpoint Attestation Guard.

Defeats silent LLM model/quantization downgrade attacks (proxy claiming `frontier-pro-fp16` while routing
to a cheap quantized `int4` or unaligned shadow checkpoint), non-deterministic temperature escalation,
mutating-tool synthesis from unapproved models, and cached inference-receipt prompt/argument splicing:
1. Dual-Role BFT Model Manifest Pinning (`issue_model_pin_challenge`, `pin_model_manifest`):
   - Requires two distinct unrevoked `AgentIdentityBroker` signers across distinct roles: one `BUILDER`
     and one `INDEPENDENT_VERIFIER` over a single-use challenge nonce.
   - Verifies both HKDF signatures BEFORE consuming the challenge nonce (zero MITM challenge-burn DoS).
   - Enforces monotonic precision & alignment ratcheting on updates (`quantization_bits` non-decreasing,
     `safety_alignment_tier` non-decreasing, `max_temperature_milli` non-increasing, and
     `allow_mutating_tool_synthesis` never widened `False -> True`) AND requires a new `weights_merkle_root` +
     two-phase `(k, n)` Shamir break-glass quorum receipt (`MODEL_ROUTING_DOWNGRADE_ACTION`) to un-revoke a
     previously revoked `model_id` or relax any policy floor.
2. HKDF-Isolated Inference Provider Endpoint Signing (`provision_inference_endpoint`, `InferenceEndpointSigner`):
   - Derives per-`(tenant_id, canonical_endpoint_id, canonical_model_id, routing_epoch, endpoint_epoch)`
     RFC 5869 `HKDF-SHA512` subkeys signing canonical unpadded base64url `mrec1` inference receipts bound to
     `(prompt_sha256, proposed_tool_name, arguments_sha256, weights_merkle_root, tokenizer_sha256,
     actual_quantization_bits, observed_temperature_milli, session_id, issued_at_ms)`.
3. Orchestrator & DAG Layer-6 Confinement (`verify_inference_routing`, `verify_model_routing_proof`):
   - Verifies `mrec1` MAC, replay nonces, clock skew, live model/endpoint/signer revocation, quantization & safety
     floors, temperature ceiling, mutating-tool permission, and `prompt_sha256` cross-binding, issuing
     single-use ledger-anchored `security:model-routing-v1` proofs.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum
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
from src.runtime.swarm_consensus import AttestationVerdict, SwarmRole
from src.security.agent_identity import AgentIdentityBroker, AgentIdentityError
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


MODEL_ROUTING_PROOF_PURPOSE = "security:model-routing-v1"
MODEL_ROUTING_DOWNGRADE_ACTION = "model_routing:manifest_downgrade_v1"

ALLOWED_QUANTIZATION_BITS = frozenset({4, 8, 16, 32})
MAX_TEMPERATURE_MILLI = 2_000
MAX_TRACKED_TENANTS = 256
MAX_MODELS_PER_TENANT = 128
MAX_ENDPOINTS_PER_TENANT = 128
MAX_PIN_CHALLENGES_PER_TENANT = 128
MAX_RECEIPT_NONCES_PER_ENDPOINT = 2_048
DEFAULT_MAX_RECEIPT_SKEW_MS = 60_000
DEFAULT_MAX_PROOF_AGE_MS = 120_000
MAX_TOTAL_ARG_CHARS = 65_536

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_MODEL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{1,63}$")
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


class ModelRoutingError(PermissionError):
    """Base fail-closed exception for model-supply-chain pinning & inference routing attestation."""


class ModelDowngradeBlockedError(ModelRoutingError):
    """Raised when an inference receipt or manifest update violates quantization, temperature, or safety floors."""


class UnpinnedModelWeightsError(ModelRoutingError):
    """Raised when an inference receipt references an unpinned/revoked model or mismatched weights/tokenizer digest."""


class InferencePromptSplicingError(ModelRoutingError):
    """Raised when an inference receipt's prompt_sha256, tool_name, or arguments_sha256 mismatches execution."""


class ModelRoutingProofError(ModelRoutingError):
    """Raised when a `security:model-routing-v1` proof is forged, revoked, stale, mismatched, or replayed."""


class ModelSafetyTier(IntEnum):
    """Monotonic model alignment & constitutional safety posture tiers."""

    UNVERIFIED_EXPERIMENTAL = 10
    STANDARD_ALIGNED = 20
    ENTERPRISE_HARDENED = 30
    CONSTITUTIONAL_SOVEREIGN = 40


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _validate_hex64(value: object, label: str) -> str:
    if not _is_hex64(value):
        raise ValueError(f"{label} must be canonical 64-character lowercase SHA-256 hex.")
    return str(value)


def _validate_tenant_id(tenant_id: object, label: str = "expected_tenant_id") -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._-]{{1,64}}$.")
    return tenant_id


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{label} must match ^[A-Za-z0-9._:-]{{1,64}}$.")
    return value


def _canonicalize_model_or_endpoint_id(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string.")
    canon = value.strip().lower()
    if canon != value.lower() or not _MODEL_ID_RE.match(canon):
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$ without padding whitespace.")
    return canon


def _validate_clean_str(value: object, label: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            raise ValueError(f"{label} contains forbidden ASCII control characters.")
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Cs", "Cc"):
            raise ValueError(f"{label} contains forbidden Unicode control/format/surrogate characters.")
    value.encode("utf-8")
    return value


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(token: str) -> bytes:
    if not isinstance(token, str) or not token or "=" in token:
        raise ModelRoutingError("Non-canonical or padded base64url segment rejected.")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise ModelRoutingError("Invalid character in base64url segment.")
    rem = len(token) % 4
    if rem == 1:
        raise ModelRoutingError("Impossible base64url segment length.")
    pad = "=" * ((4 - rem) % 4)
    try:
        decoded = base64.urlsafe_b64decode((token + pad).encode("ascii"))
    except Exception as exc:
        raise ModelRoutingError("Malformed base64url encoding.") from exc
    if _b64url_encode(decoded) != token:
        raise ModelRoutingError("Non-canonical base64url trailing bits rejected.")
    return decoded


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ModelRoutingError(f"Duplicate JSON key '{k}' rejected.")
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
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    hex_collapsed = _NON_HEX_RE.sub("", nfkc_view.lower())
    b64_collapsed = _NON_B64_RE.sub("", unquoted)

    views = [text, unquoted, nfkc_view, compact_view]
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
                        views.append(_strip_cf_and_nfkc(_unquote_and_unescape_fixed_point(hx_txt)))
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
                views.append(dec)
                views.append(_strip_cf_and_nfkc(_unquote_and_unescape_fixed_point(dec)))

    sec_variants: list[tuple[str, str, bytes]] = [
        (sec, _WS_RE.sub("", sec), sec.encode("utf-8")) for sec in registered_secrets if sec
    ]
    for sec, sec_nows, _ in sec_variants:
        if sec_nows and len(sec_nows) >= 6 and sec_nows in no_ws_view:
            raise ModelRoutingError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise ModelRoutingError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 4:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise ModelRoutingError(f"Prompt-injection worm blocked in {context_label}.")
        else:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise ModelRoutingError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise ModelRoutingError(f"High-confidence credential exfiltration blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (len(sec_nows) >= 6 and sec_nows in v_nows):
                raise ModelRoutingError(f"Registered runtime secret blocked in {context_label}.")


def _scan_routing_buckets(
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


def _freeze_and_tag_arguments(
    value: object,
    *,
    expected_tenant_id: str,
    key_bucket: list[str],
    val_bucket: list[str],
    kv_bucket: list[str],
    char_counter: list[int],
    depth: int = 0,
) -> tuple[object, object]:
    if depth > 24:
        raise ModelRoutingError("Model tool arguments exceed maximum nesting depth (24).")
    if value is None:
        return None, ["null", None]
    if isinstance(value, bool):
        return value, ["bool", value]
    if _is_strict_int(value):
        if abs(int(value)) > (1 << 127):
            raise ModelRoutingError("Integer argument magnitude exceeds 127-bit bound.")
        return int(value), ["int", str(int(value))]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ModelRoutingError("NaN/Infinity forbidden in model tool arguments.")
        norm_f = 0.0 if value == 0.0 else float(value)
        return norm_f, ["float", repr(norm_f)]
    if isinstance(value, str):
        for ch in value:
            code = ord(ch)
            if (code < 0x20 and ch not in ("\n", "\t")) or code == 0x7F:
                raise ModelRoutingError("Forbidden ASCII control character in model tool argument.")
            if unicodedata.category(ch) in ("Cf", "Cs"):
                raise ModelRoutingError("Forbidden Unicode format/surrogate character in model tool argument.")
        value.encode("utf-8")
        char_counter[0] += len(value)
        if char_counter[0] > MAX_TOTAL_ARG_CHARS:
            raise ModelRoutingError(f"Model tool arguments exceed {MAX_TOTAL_ARG_CHARS} total characters.")
        val_bucket.append(value)
        return value, ["str", value]
    if isinstance(value, Mapping):
        if len(value) > 128:
            raise ModelRoutingError("Mapping in model tool arguments exceeds 128 keys.")
        frozen_d: dict[str, object] = {}
        tagged_d: dict[str, object] = {}
        for k in sorted(value.keys(), key=lambda x: str(x)):
            if not isinstance(k, str) or not k or len(k) > 128:
                raise ModelRoutingError("Model tool argument keys must be non-empty strings <= 128 chars.")
            if k in ("__proto__", "constructor", "prototype") or (k.startswith("__") and k.endswith("__")):
                raise ModelRoutingError(f"Forbidden prototype/dunder key '{k}' in model tool arguments.")
            _validate_clean_str(k, "argument key", max_len=128)
            char_counter[0] += len(k)
            if char_counter[0] > MAX_TOTAL_ARG_CHARS:
                raise ModelRoutingError(f"Model tool arguments exceed {MAX_TOTAL_ARG_CHARS} total characters.")
            raw_v = value[k]
            norm_k = _KEY_NORM_RE.sub("", k.lower())
            if norm_k in _TENANT_KEY_ALIASES or norm_k.endswith(("tenantid", "tenant")):
                if not isinstance(raw_v, str) or not hmac.compare_digest(
                    raw_v.encode("utf-8"), expected_tenant_id.encode("utf-8")
                ):
                    raise ModelRoutingError(
                        f"Cross-tenant or non-string tenant alias '{k}' rejected in model tool arguments."
                    )
            key_bucket.append(k)
            kv_bucket.append(k)
            if isinstance(raw_v, str):
                kv_bucket.append(raw_v)
            f_v, t_v = _freeze_and_tag_arguments(
                raw_v,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            frozen_d[k] = f_v
            tagged_d[k] = t_v
        return MappingProxyType(frozen_d), ["map", tagged_d]
    if isinstance(value, (list, tuple)):
        if len(value) > 256:
            raise ModelRoutingError("Sequence in model tool arguments exceeds 256 items.")
        f_list: list[object] = []
        t_list: list[object] = []
        for item in value:
            f_i, t_i = _freeze_and_tag_arguments(
                item,
                expected_tenant_id=expected_tenant_id,
                key_bucket=key_bucket,
                val_bucket=val_bucket,
                kv_bucket=kv_bucket,
                char_counter=char_counter,
                depth=depth + 1,
            )
            f_list.append(f_i)
            t_list.append(t_i)
        return tuple(f_list), ["seq", t_list]
    raise TypeError(f"Unsupported value type '{type(value).__name__}' in model tool arguments.")


def compute_model_tool_arguments_sha256(
    *,
    tenant_id: str,
    tool_name: str,
    arguments: Mapping[str, object],
    registered_secrets: tuple[str, ...] = (),
) -> str:
    """Compute canonical type-tagged SHA-256 digest of `(tenant_id, tool_name, arguments)`."""
    _validate_tenant_id(tenant_id, "tenant_id")
    _validate_id(tool_name, "tool_name")
    if not isinstance(arguments, Mapping):
        raise TypeError("arguments must be a Mapping.")
    key_b: list[str] = []
    val_b: list[str] = []
    kv_b: list[str] = []
    _, tagged = _freeze_and_tag_arguments(
        arguments,
        expected_tenant_id=tenant_id,
        key_bucket=key_b,
        val_bucket=val_b,
        kv_bucket=kv_b,
        char_counter=[0],
    )
    _scan_routing_buckets(
        ([tenant_id, tool_name], key_b, val_b, kv_b),
        registered_secrets=registered_secrets,
        context_label="model tool arguments",
    )
    doc = {
        "arguments": tagged,
        "schema": "vsk-model-args-v1",
        "tenant_id": tenant_id,
        "tool_name": tool_name,
    }
    return hashlib.sha256(
        json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class PinnedModelManifest:
    """Immutable BFT-pinned LLM checkpoint, quantization, temperature & safety manifest."""

    tenant_id: str
    model_id: str
    weights_merkle_root: str
    tokenizer_sha256: str
    quantization_bits: int
    safety_alignment_tier: ModelSafetyTier
    max_temperature_milli: int = 200
    allow_mutating_tool_synthesis: bool = True
    description: str = "BFT-pinned sovereign inference model."

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        canon_mid = _canonicalize_model_or_endpoint_id(self.model_id, "model_id")
        if canon_mid != self.model_id:
            object.__setattr__(self, "model_id", canon_mid)
        _validate_hex64(self.weights_merkle_root, "weights_merkle_root")
        _validate_hex64(self.tokenizer_sha256, "tokenizer_sha256")
        if not _is_strict_int(self.quantization_bits) or self.quantization_bits not in ALLOWED_QUANTIZATION_BITS:
            raise ValueError(f"quantization_bits must be one of {sorted(ALLOWED_QUANTIZATION_BITS)}.")
        if not isinstance(self.safety_alignment_tier, ModelSafetyTier):
            raise TypeError("safety_alignment_tier must be a ModelSafetyTier.")
        if not _is_strict_int(self.max_temperature_milli) or not (0 <= self.max_temperature_milli <= MAX_TEMPERATURE_MILLI):
            raise ValueError(f"max_temperature_milli must be a strict integer in 0..{MAX_TEMPERATURE_MILLI}.")
        if not isinstance(self.allow_mutating_tool_synthesis, bool):
            raise TypeError("allow_mutating_tool_synthesis must be a bool.")
        _validate_clean_str(self.description, "description", max_len=256)

    def manifest_sha256(self) -> str:
        doc = {
            "allow_mutating_tool_synthesis": self.allow_mutating_tool_synthesis,
            "description": self.description,
            "max_temperature_milli": int(self.max_temperature_milli),
            "model_id": self.model_id,
            "quantization_bits": int(self.quantization_bits),
            "safety_alignment_tier": int(self.safety_alignment_tier),
            "schema": "vsk-pinned-model-manifest-v1",
            "tenant_id": self.tenant_id,
            "tokenizer_sha256": self.tokenizer_sha256,
            "weights_merkle_root": self.weights_merkle_root,
        }
        return hashlib.sha256(
            json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        ).hexdigest()


@dataclass(frozen=True)
class ModelPinChallenge:
    """Single-use BFT dual-role pinning challenge issued for a `PinnedModelManifest`."""

    challenge_id: str
    proposal_id: str
    challenge_nonce: str
    tenant_id: str
    model_id: str
    manifest_sha256: str
    issued_at_ms: int
    expires_at_ms: int


@dataclass(frozen=True)
class InferenceEndpointSigner:
    """HKDF-isolated inference-endpoint signing handle producing `mrec1` provider receipts."""

    tenant_id: str
    endpoint_id: str
    model_id: str
    routing_epoch: int
    endpoint_epoch: int
    expires_at_ms: int
    _subkey: bytes
    _secrets_provider: Callable[[], tuple[str, ...]] = lambda: ()

    def sign_inference_receipt(
        self,
        *,
        session_id: str,
        prompt_sha256: str,
        proposed_tool_name: str,
        arguments: Mapping[str, object],
        weights_merkle_root: str,
        tokenizer_sha256: str,
        actual_quantization_bits: int,
        observed_temperature_milli: int,
        issued_at_ms: int,
        receipt_nonce: str | None = None,
    ) -> str:
        _validate_clean_str(session_id, "session_id", max_len=128)
        _validate_hex64(prompt_sha256, "prompt_sha256")
        _validate_id(proposed_tool_name, "proposed_tool_name")
        _validate_hex64(weights_merkle_root, "weights_merkle_root")
        _validate_hex64(tokenizer_sha256, "tokenizer_sha256")
        if not _is_strict_int(actual_quantization_bits) or actual_quantization_bits not in ALLOWED_QUANTIZATION_BITS:
            raise ValueError(f"actual_quantization_bits must be in {sorted(ALLOWED_QUANTIZATION_BITS)}.")
        if not _is_strict_int(observed_temperature_milli) or not (0 <= observed_temperature_milli <= MAX_TEMPERATURE_MILLI):
            raise ValueError(f"observed_temperature_milli must be a strict int in 0..{MAX_TEMPERATURE_MILLI}.")
        if not _is_strict_int(issued_at_ms) or issued_at_ms <= 0:
            raise ValueError("issued_at_ms must be a positive strict integer.")
        nonce = secrets.token_hex(16) if receipt_nonce is None else _validate_id(receipt_nonce, "receipt_nonce")
        if len(nonce) < 16:
            raise ValueError("receipt_nonce must be at least 16 characters.")

        reg_secrets = self._secrets_provider()
        _scan_routing_buckets(
            ([self.tenant_id, self.endpoint_id, self.model_id, session_id, proposed_tool_name, nonce],),
            registered_secrets=reg_secrets,
            context_label="inference receipt signing",
        )
        args_sha = compute_model_tool_arguments_sha256(
            tenant_id=self.tenant_id,
            tool_name=proposed_tool_name,
            arguments=arguments,
            registered_secrets=reg_secrets,
        )
        doc = {
            "actual_quantization_bits": int(actual_quantization_bits),
            "arguments_sha256": args_sha,
            "endpoint_epoch": int(self.endpoint_epoch),
            "endpoint_id": self.endpoint_id,
            "issued_at_ms": int(issued_at_ms),
            "model_id": self.model_id,
            "observed_temperature_milli": int(observed_temperature_milli),
            "prompt_sha256": prompt_sha256,
            "proposed_tool_name": proposed_tool_name,
            "receipt_nonce": nonce,
            "routing_epoch": int(self.routing_epoch),
            "session_id": session_id,
            "tenant_id": self.tenant_id,
            "tokenizer_sha256": tokenizer_sha256,
            "v": "mrec1",
            "weights_merkle_root": weights_merkle_root,
        }
        payload_bytes = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        mac = hmac.new(self._subkey, b"vsk-model-mrec1|" + payload_bytes, hashlib.sha512).digest()
        return f"mrec1.{_b64url_encode(payload_bytes)}.{_b64url_encode(mac)}"


@dataclass(frozen=True)
class VerifiedModelRoutingOutcome:
    """Verified inference-routing attestation & single-use `security:model-routing-v1` proof."""

    tenant_id: str
    session_id: str
    endpoint_id: str
    model_id: str
    weights_merkle_root: str
    tokenizer_sha256: str
    actual_quantization_bits: int
    safety_alignment_tier: ModelSafetyTier
    observed_temperature_milli: int
    prompt_sha256: str
    proposed_tool_name: str
    arguments_sha256: str
    audit_seq: int
    sealed_model_routing_proof: str


@dataclass
class _StoredModelPinRecord:
    manifest: PinnedModelManifest
    pin_generation: int
    pinned_by_builder: str
    pinned_by_verifier: str
    revoked: bool = False


@dataclass
class _EndpointRegistryRecord:
    endpoint_id: str
    model_id: str
    active_epoch: int
    revoked_up_to_epoch: int
    expires_at_ms: int
    seen_nonces: OrderedDict[str, int]


class CryptographicModelRoutingGuard:
    """Enforces dual-role BFT LLM model pinning, HKDF endpoint attestation & downgrade/splicing defense."""

    OP_COST_MICROS = 40

    def __init__(
        self,
        *,
        routing_root_secret: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], int | float] | None = None,
        max_receipt_skew_ms: int = DEFAULT_MAX_RECEIPT_SKEW_MS,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(routing_root_secret, (bytes, bytearray)) or len(routing_root_secret) < 64:
            raise ValueError("routing_root_secret must be at least 64 random bytes.")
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
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")
        if not _is_strict_int(max_receipt_skew_ms) or not (1_000 <= max_receipt_skew_ms <= 600_000):
            raise ValueError("max_receipt_skew_ms must be a strict int in 1_000..600_000.")
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 3_600_000):
            raise ValueError("max_proof_age_ms must be a strict int in 1_000..3_600_000.")

        self._root_secret = bytes(routing_root_secret)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._clock = clock
        self._max_skew_ms = int(max_receipt_skew_ms)
        self._max_proof_age_ms = int(max_proof_age_ms)

        self._lock = threading.Lock()
        self._last_ms = 0
        self._routing_epoch = 1
        self._min_valid_routing_epoch = 1
        self._registered_secrets: set[str] = set()
        self._pin_challenges: dict[str, OrderedDict[str, tuple[ModelPinChallenge, PinnedModelManifest]]] = {}
        self._models: dict[str, dict[str, _StoredModelPinRecord]] = {}
        self._endpoints: dict[str, dict[str, _EndpointRegistryRecord]] = {}
        self._consumed_proof_seqs: dict[int, int] = {}
        self._evicted_proof_seq_watermark = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _snapshot_secrets(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._registered_secrets)

    def _ensure_active_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicModelRoutingGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise ModelRoutingError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise ModelRoutingError("Clock returned negative integer timestamp.")
                now_ms = int(raw) if int(raw) >= 100_000_000_000 else int(raw) * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise ModelRoutingError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    def _derive_endpoint_subkey(
        self,
        *,
        tenant_id: str,
        canonical_endpoint_id: str,
        canonical_model_id: str,
        routing_epoch: int,
        endpoint_epoch: int,
    ) -> bytes:
        salt = hashlib.sha512(f"vsk-model-ep-salt-v1|{tenant_id}".encode("utf-8")).digest()
        info = (
            f"vsk-model-ep-key-v1|{tenant_id}|{canonical_endpoint_id}|"
            f"{canonical_model_id}|rep={routing_epoch}|eep={endpoint_epoch}"
        ).encode("utf-8")
        return hkdf_extract_and_expand(
            ikm=self._root_secret,
            salt=salt,
            info=info,
            length=64,
            hash_name="sha512",
        )

    def rotate_routing_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        """Rotate global model-routing attestation epoch and audit the rotation."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._routing_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_routing_epoch = self._routing_epoch
            new_ep = self._routing_epoch
            min_ep = self._min_valid_routing_epoch
            self._audit.append(
                tenant_id="system",
                actor="model-routing-guard",
                action="MODEL_ROUTING_EPOCH_ROTATED",
                details={
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_routing_epoch": min_ep,
                    "new_routing_epoch": new_ep,
                },
            )
            return new_ep

    def issue_model_pin_challenge(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        manifest: PinnedModelManifest,
        ttl_ms: int = 120_000,
    ) -> ModelPinChallenge:
        """Issue a single-use BFT pinning challenge for `manifest` (`model:pin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(manifest, PinnedModelManifest):
            raise TypeError("manifest must be a PinnedModelManifest.")
        if manifest.tenant_id != expected_tenant_id:
            raise ModelRoutingError("PinnedModelManifest tenant_id does not match expected_tenant_id.")
        if not _is_strict_int(ttl_ms) or not (1_000 <= ttl_ms <= 600_000):
            raise ValueError("ttl_ms must be a strict int in 1_000..600_000.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="model:pin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_routing_buckets(
                ([claims.subject, manifest.model_id, manifest.description],),
                registered_secrets=secrets_snap,
                context_label="model manifest pin challenge",
            )
            m_sha = manifest.manifest_sha256()
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                c_map = self._pin_challenges.get(claims.tenant_id)
                if c_map is None:
                    if len(self._pin_challenges) >= MAX_TRACKED_TENANTS:
                        raise ModelRoutingError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    c_map = OrderedDict()
                    self._pin_challenges[claims.tenant_id] = c_map
                for cid_k, (ch_obj, _) in list(c_map.items()):
                    if now_ms >= ch_obj.expires_at_ms:
                        c_map.pop(cid_k, None)
                if len(c_map) >= MAX_PIN_CHALLENGES_PER_TENANT:
                    raise ModelRoutingError("Per-tenant active model pin challenge quota reached.")

                challenge_id = f"mpin-{secrets.token_hex(12)}"
                proposal_id = f"mp-{challenge_id}"
                ttl_sec = max(1, min(900, (ttl_ms + 999) // 1000))
                nonce = self._identity.issue_challenge_nonce(proposal_id=proposal_id, ttl_seconds=ttl_sec)
                chall = ModelPinChallenge(
                    challenge_id=challenge_id,
                    proposal_id=proposal_id,
                    challenge_nonce=nonce,
                    tenant_id=claims.tenant_id,
                    model_id=manifest.model_id,
                    manifest_sha256=m_sha,
                    issued_at_ms=now_ms,
                    expires_at_ms=now_ms + ttl_ms,
                )
                c_map[challenge_id] = (chall, manifest)
            settle(self.OP_COST_MICROS)
            return chall

    def pin_model_manifest(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        challenge_id: str,
        builder_attestation: str,
        verifier_attestation: str,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> PinnedModelManifest:
        """Pin or monotonically ratchet a `PinnedModelManifest` via `BUILDER` + `INDEPENDENT_VERIFIER`."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(challenge_id, "challenge_id")
        if not isinstance(builder_attestation, str) or not builder_attestation:
            raise ModelRoutingError("builder_attestation must be a non-empty string.")
        if not isinstance(verifier_attestation, str) or not verifier_attestation:
            raise ModelRoutingError("verifier_attestation must be a non-empty string.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")
        if sealed_break_glass_receipt is not None and (
            not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt
        ):
            raise ModelRoutingError("sealed_break_glass_receipt must be a non-empty string when provided.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="model:pin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                c_map = self._pin_challenges.get(claims.tenant_id)
                pair = None if c_map is None else c_map.get(challenge_id)
                if pair is None:
                    raise ModelRoutingError(f"Unknown or already-consumed model pin challenge '{challenge_id}'.")
                chall, manifest = pair
                if now_ms >= chall.expires_at_ms:
                    c_map.pop(challenge_id, None)
                    raise ModelRoutingError(f"Model pin challenge '{challenge_id}' has expired.")
                existing_rec = self._models.get(claims.tenant_id, {}).get(manifest.model_id)
                snap_prev_gen = 0 if existing_rec is None else existing_rec.pin_generation
                snap_prev_revoked = False if existing_rec is None else existing_rec.revoked

            # Verify BOTH HKDF attestations WITHOUT burning `chall` first (zero MITM challenge-burn DoS!)
            try:
                att_b = self._identity.verify_agent_attestation(
                    signed_attestation=builder_attestation,
                    expected_proposal_id=chall.proposal_id,
                    expected_challenge_nonce=chall.challenge_nonce,
                    reject_consumed=True,
                )
                att_v = self._identity.verify_agent_attestation(
                    signed_attestation=verifier_attestation,
                    expected_proposal_id=chall.proposal_id,
                    expected_challenge_nonce=chall.challenge_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                self._record_anomaly(claims.tenant_id, f"invalid_model_pin_attestation:{challenge_id}")
                raise ModelRoutingError(f"Model manifest BFT attestation verification failed: {exc}") from exc

            if att_b.role != SwarmRole.BUILDER:
                raise ModelRoutingError("builder_attestation must be signed by a SwarmRole.BUILDER agent.")
            if att_v.role != SwarmRole.INDEPENDENT_VERIFIER:
                raise ModelRoutingError(
                    "verifier_attestation must be signed by a SwarmRole.INDEPENDENT_VERIFIER agent."
                )
            if att_b.canonical_agent_id == att_v.canonical_agent_id:
                raise ModelRoutingError("Dual-role model pinning requires two distinct agent identities.")
            for att in (att_b, att_v):
                if (
                    att.verdict != AttestationVerdict.APPROVE
                    or not hmac.compare_digest(att.artifact_sha256, chall.manifest_sha256)
                    or not hmac.compare_digest(att.proof_bundle_sha256, manifest.weights_merkle_root)
                ):
                    raise ModelRoutingError("Model pin attestation digest or verdict mismatch.")

            is_downgrade = False
            if existing_rec is not None:
                old_m = existing_rec.manifest
                if existing_rec.revoked:
                    if hmac.compare_digest(manifest.weights_merkle_root, old_m.weights_merkle_root):
                        self._record_anomaly(
                            claims.tenant_id, f"revoked_model_weights_repin_blocked:{manifest.model_id}"
                        )
                        raise ModelDowngradeBlockedError(
                            f"Cannot un-revoke model '{manifest.model_id}' with identical revoked "
                            f"weights_merkle_root; rotate checkpoint weights and present Shamir break-glass quorum!"
                        )
                    is_downgrade = True
                if (
                    manifest.quantization_bits < old_m.quantization_bits
                    or int(manifest.safety_alignment_tier) < int(old_m.safety_alignment_tier)
                    or manifest.max_temperature_milli > old_m.max_temperature_milli
                    or (manifest.allow_mutating_tool_synthesis and not old_m.allow_mutating_tool_synthesis)
                ):
                    is_downgrade = True

            bg_payload: dict[str, object] | None = None
            if is_downgrade:
                if sealed_break_glass_receipt is None:
                    self._record_anomaly(claims.tenant_id, f"model_manifest_downgrade_blocked:{manifest.model_id}")
                    raise ModelDowngradeBlockedError(
                        f"Monotonic model pin ratchet blocks quantization/safety/temperature downgrade or "
                        f"revoked-model re-enablement on '{manifest.model_id}' without Shamir break-glass quorum!"
                    )
                if self._threshold is None:
                    raise ModelDowngradeBlockedError(
                        "No ThresholdCustodyCeremonyBroker configured for model downgrade break-glass."
                    )
                bg_payload = {
                    "manifest_sha256": chall.manifest_sha256,
                    "model_id": manifest.model_id,
                    "new_pin_generation": snap_prev_gen + 1,
                    "tenant_id": claims.tenant_id,
                }
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=MODEL_ROUTING_DOWNGRADE_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise ModelDowngradeBlockedError(
                        f"Invalid Shamir break-glass receipt for model downgrade: {exc}"
                    ) from exc

            # Phase 3: Atomically re-check under lock, consume challenge & break-glass receipt once, and store!
            with self._lock:
                now_ms2 = self._monotonic_now_ms_locked()
                c_map2 = self._pin_challenges.get(claims.tenant_id)
                pair2 = None if c_map2 is None else c_map2.get(challenge_id)
                if pair2 is None or now_ms2 >= pair2[0].expires_at_ms:
                    raise ModelRoutingError(f"Concurrent consumption or expiry of challenge '{challenge_id}'.")
                if self._identity.is_agent_revoked(att_b.agent_id) or self._identity.is_agent_revoked(att_v.agent_id):
                    raise ModelRoutingError("Model pin signer was concurrently revoked.")
                cur_rec = self._models.get(claims.tenant_id, {}).get(manifest.model_id)
                cur_gen = 0 if cur_rec is None else cur_rec.pin_generation
                cur_revoked = False if cur_rec is None else cur_rec.revoked
                if cur_gen != snap_prev_gen or cur_revoked != snap_prev_revoked:
                    raise ModelRoutingError("Concurrent model manifest update or revocation detected; retry sequentially.")

                m_map = self._models.get(claims.tenant_id)
                if m_map is None:
                    if len(self._models) >= MAX_TRACKED_TENANTS:
                        raise ModelRoutingError("Maximum tracked tenants reached in model registry.")
                    m_map = {}
                    self._models[claims.tenant_id] = m_map
                if manifest.model_id not in m_map and len(m_map) >= MAX_MODELS_PER_TENANT:
                    raise ModelRoutingError(f"Per-tenant pinned model quota ({MAX_MODELS_PER_TENANT}) reached.")

                if is_downgrade:
                    assert sealed_break_glass_receipt is not None and bg_payload is not None
                    assert self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=MODEL_ROUTING_DOWNGRADE_ACTION,
                            expected_action_payload=bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ModelDowngradeBlockedError(
                            f"Shamir break-glass receipt replay blocked on model downgrade: {exc}"
                        ) from exc

                self._identity.consume_challenge_nonce(
                    expected_proposal_id=chall.proposal_id,
                    expected_challenge_nonce=chall.challenge_nonce,
                )
                c_map2.pop(challenge_id, None)
                new_gen = cur_gen + 1
                m_map[manifest.model_id] = _StoredModelPinRecord(
                    manifest=manifest,
                    pin_generation=new_gen,
                    pinned_by_builder=att_b.agent_id,
                    pinned_by_verifier=att_v.agent_id,
                    revoked=False,
                )
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="MODEL_MANIFEST_PINNED",
                    details={
                        "allow_mutating_tool_synthesis": manifest.allow_mutating_tool_synthesis,
                        "break_glass_downgrade_used": is_downgrade,
                        "builder_signer": att_b.agent_id,
                        "manifest_sha256": chall.manifest_sha256,
                        "max_temperature_milli": manifest.max_temperature_milli,
                        "model_id": manifest.model_id,
                        "pin_generation": new_gen,
                        "quantization_bits": manifest.quantization_bits,
                        "safety_alignment_tier": manifest.safety_alignment_tier.name,
                        "tokenizer_sha256": manifest.tokenizer_sha256,
                        "verifier_signer": att_v.agent_id,
                        "weights_merkle_root": manifest.weights_merkle_root,
                    },
                )
            settle(self.OP_COST_MICROS)
            return manifest

    def revoke_pinned_model(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        model_id: str,
    ) -> None:
        """Immediately revoke a pinned model checkpoint (`model:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        canon_mid = _canonicalize_model_or_endpoint_id(model_id, "model_id")
        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="model:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                rec = self._models.get(claims.tenant_id, {}).get(canon_mid)
                if rec is None:
                    raise ModelRoutingError(f"Pinned model '{canon_mid}' not found in tenant '{claims.tenant_id}'.")
                rec.revoked = True
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="MODEL_MANIFEST_REVOKED",
                    details={"model_id": canon_mid, "pin_generation": rec.pin_generation},
                )
            settle(self.OP_COST_MICROS)

    def provision_inference_endpoint(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        endpoint_id: str,
        model_id: str,
        endpoint_epoch: int | None = None,
        ttl_ms: int = 300_000,
    ) -> InferenceEndpointSigner:
        """Provision an HKDF-isolated inference-endpoint signer bound to a pinned `model_id` (`model:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        canon_ep = _canonicalize_model_or_endpoint_id(endpoint_id, "endpoint_id")
        canon_mid = _canonicalize_model_or_endpoint_id(model_id, "model_id")
        if endpoint_epoch is not None and (not _is_strict_int(endpoint_epoch) or endpoint_epoch <= 0):
            raise ValueError("endpoint_epoch must be a positive strict integer when specified.")
        if not _is_strict_int(ttl_ms) or not (1_000 <= ttl_ms <= 3_600_000):
            raise ValueError("ttl_ms must be a strict integer in 1_000..3_600_000.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="model:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_routing_buckets(
                ([claims.subject, canon_ep, canon_mid],),
                registered_secrets=secrets_snap,
                context_label="inference endpoint provisioning",
            )
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                m_rec = self._models.get(claims.tenant_id, {}).get(canon_mid)
                if m_rec is None or m_rec.revoked:
                    raise UnpinnedModelWeightsError(
                        f"Cannot provision endpoint '{canon_ep}' for unpinned or revoked model '{canon_mid}'."
                    )
                if self._identity.is_agent_revoked(m_rec.pinned_by_builder) or self._identity.is_agent_revoked(
                    m_rec.pinned_by_verifier
                ):
                    raise UnpinnedModelWeightsError(
                        f"Cannot provision endpoint '{canon_ep}': BFT pin signer for '{canon_mid}' was revoked."
                    )
                ep_map = self._endpoints.get(claims.tenant_id)
                if ep_map is None:
                    if len(self._endpoints) >= MAX_TRACKED_TENANTS:
                        raise ModelRoutingError("Maximum tracked tenants reached in endpoint registry.")
                    ep_map = {}
                    self._endpoints[claims.tenant_id] = ep_map
                existing_ep = ep_map.get(canon_ep)
                if existing_ep is None:
                    if len(ep_map) >= MAX_ENDPOINTS_PER_TENANT:
                        raise ModelRoutingError(f"Per-tenant endpoint quota ({MAX_ENDPOINTS_PER_TENANT}) reached.")
                    chosen_epoch = 1 if endpoint_epoch is None else int(endpoint_epoch)
                    revoked_floor = 0
                else:
                    if existing_ep.model_id != canon_mid:
                        raise ModelRoutingError(
                            f"Endpoint '{canon_ep}' is permanently bound to model '{existing_ep.model_id}', "
                            f"cannot rebind to '{canon_mid}'."
                        )
                    min_next = max(existing_ep.active_epoch + 1, existing_ep.revoked_up_to_epoch + 1)
                    if endpoint_epoch is None:
                        chosen_epoch = min_next
                    elif int(endpoint_epoch) < min_next:
                        raise ModelRoutingError(
                            f"endpoint_epoch={endpoint_epoch} must be >= {min_next} (monotonic ratchet)."
                        )
                    else:
                        chosen_epoch = int(endpoint_epoch)
                    revoked_floor = existing_ep.revoked_up_to_epoch

                r_epoch = self._routing_epoch
                exp_ms = now_ms + ttl_ms
                subkey = self._derive_endpoint_subkey(
                    tenant_id=claims.tenant_id,
                    canonical_endpoint_id=canon_ep,
                    canonical_model_id=canon_mid,
                    routing_epoch=r_epoch,
                    endpoint_epoch=chosen_epoch,
                )
                ep_map[canon_ep] = _EndpointRegistryRecord(
                    endpoint_id=canon_ep,
                    model_id=canon_mid,
                    active_epoch=chosen_epoch,
                    revoked_up_to_epoch=revoked_floor,
                    expires_at_ms=exp_ms,
                    seen_nonces=OrderedDict(),
                )
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="INFERENCE_ENDPOINT_PROVISIONED",
                    details={
                        "endpoint_epoch": chosen_epoch,
                        "endpoint_id": canon_ep,
                        "expires_at_ms": exp_ms,
                        "model_id": canon_mid,
                        "routing_epoch": r_epoch,
                    },
                )
            settle(self.OP_COST_MICROS)
            return InferenceEndpointSigner(
                tenant_id=claims.tenant_id,
                endpoint_id=canon_ep,
                model_id=canon_mid,
                routing_epoch=r_epoch,
                endpoint_epoch=chosen_epoch,
                expires_at_ms=exp_ms,
                _subkey=subkey,
                _secrets_provider=self._snapshot_secrets,
            )

    def revoke_inference_endpoint(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        endpoint_id: str,
    ) -> int:
        """Immediately revoke `endpoint_id`'s active epoch (`model:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        canon_ep = _canonicalize_model_or_endpoint_id(endpoint_id, "endpoint_id")
        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="model:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                ep_rec = self._endpoints.get(claims.tenant_id, {}).get(canon_ep)
                if ep_rec is None:
                    raise ModelRoutingError(f"Inference endpoint '{canon_ep}' not found.")
                ep_rec.revoked_up_to_epoch = max(ep_rec.revoked_up_to_epoch, ep_rec.active_epoch)
                rev_ep = ep_rec.revoked_up_to_epoch
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="INFERENCE_ENDPOINT_REVOKED",
                    details={"endpoint_id": canon_ep, "revoked_up_to_epoch": rev_ep},
                )
            settle(self.OP_COST_MICROS)
            return rev_ep

    def verify_inference_routing(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        signed_inference_receipt: str,
        expected_prompt_sha256: str,
        expected_tool_name: str,
        expected_arguments: Mapping[str, object],
        tool_is_mutating: bool = False,
        min_safety_tier: ModelSafetyTier = ModelSafetyTier.STANDARD_ALIGNED,
    ) -> VerifiedModelRoutingOutcome:
        """Verify an `mrec1` inference receipt against pinned weights/quantization/temperature & mint single-use proof."""
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(session_id, "session_id", max_len=128)
        _validate_hex64(expected_prompt_sha256, "expected_prompt_sha256")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_arguments, Mapping):
            raise TypeError("expected_arguments must be a Mapping.")
        if not isinstance(tool_is_mutating, bool):
            raise TypeError("tool_is_mutating must be a bool.")
        if not isinstance(min_safety_tier, ModelSafetyTier):
            raise TypeError("min_safety_tier must be a ModelSafetyTier.")
        if not isinstance(signed_inference_receipt, str) or len(signed_inference_receipt) > 16_384:
            raise ModelRoutingError("signed_inference_receipt must be a bounded string.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="model:verify",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            expected_args_sha = compute_model_tool_arguments_sha256(
                tenant_id=claims.tenant_id,
                tool_name=expected_tool_name,
                arguments=expected_arguments,
                registered_secrets=secrets_snap,
            )
            _scan_routing_buckets(
                ([claims.subject, session_id, expected_tool_name],),
                registered_secrets=secrets_snap,
                context_label="inference routing verification header",
            )

            parts = signed_inference_receipt.split(".")
            if len(parts) != 3 or parts[0] != "mrec1":
                raise ModelRoutingError("Expected 3-segment 'mrec1.<payload>.<mac>' inference receipt.")
            payload_bytes = _b64url_decode(parts[1])
            mac_bytes = _b64url_decode(parts[2])
            if len(mac_bytes) != 64:
                raise ModelRoutingError("Invalid mrec1 HMAC-SHA512 digest length.")

            try:
                payload_str = payload_bytes.decode("utf-8")
                _precheck_json_nesting_depth(payload_str, 16)
                doc = json.loads(payload_str, object_pairs_hook=_reject_duplicate_json_keys)
            except (FirewallBlockedError, UnicodeDecodeError, ValueError) as exc:
                raise ModelRoutingError(f"Malformed mrec1 JSON payload: {exc}") from exc
            if not isinstance(doc, dict) or doc.get("v") != "mrec1":
                raise ModelRoutingError("Invalid mrec1 version header.")
            if doc.get("tenant_id") != claims.tenant_id:
                raise ModelRoutingError("Cross-tenant mrec1 inference receipt rejected.")

            raw_ep = doc.get("endpoint_id")
            raw_mid = doc.get("model_id")
            r_epoch = doc.get("routing_epoch")
            ep_epoch = doc.get("endpoint_epoch")
            issued_ms = doc.get("issued_at_ms")
            r_nonce = doc.get("receipt_nonce")
            actual_q = doc.get("actual_quantization_bits")
            obs_temp = doc.get("observed_temperature_milli")
            w_root = doc.get("weights_merkle_root")
            tok_sha = doc.get("tokenizer_sha256")
            rec_prompt_sha = doc.get("prompt_sha256")
            rec_tool = doc.get("proposed_tool_name")
            rec_args_sha = doc.get("arguments_sha256")
            rec_sess = doc.get("session_id")
            if (
                not isinstance(raw_ep, str)
                or not isinstance(raw_mid, str)
                or not _is_strict_int(r_epoch)
                or not _is_strict_int(ep_epoch)
                or not _is_strict_int(issued_ms)
                or not isinstance(r_nonce, str)
                or len(r_nonce) < 16
                or not _is_strict_int(actual_q)
                or not _is_strict_int(obs_temp)
                or not _is_hex64(w_root)
                or not _is_hex64(tok_sha)
                or not _is_hex64(rec_prompt_sha)
                or not isinstance(rec_tool, str)
                or not _is_hex64(rec_args_sha)
                or not isinstance(rec_sess, str)
            ):
                raise ModelRoutingError("Missing or malformed fields in mrec1 inference receipt.")

            canon_ep = _canonicalize_model_or_endpoint_id(raw_ep, "endpoint_id")
            canon_mid = _canonicalize_model_or_endpoint_id(raw_mid, "model_id")
            if canon_ep != raw_ep or canon_mid != raw_mid:
                raise ModelRoutingError("Non-canonical endpoint_id or model_id in mrec1 receipt.")

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                if int(r_epoch) < self._min_valid_routing_epoch or int(r_epoch) > self._routing_epoch:
                    raise ModelRoutingError(
                        f"Inference receipt routing_epoch={r_epoch} outside valid range "
                        f"{self._min_valid_routing_epoch}..{self._routing_epoch}."
                    )
                ep_rec = self._endpoints.get(claims.tenant_id, {}).get(canon_ep)
                if ep_rec is None or ep_rec.model_id != canon_mid:
                    raise UnpinnedModelWeightsError(
                        f"Inference endpoint '{canon_ep}' is unprovisioned or not bound to model '{canon_mid}'."
                    )
                if int(ep_epoch) <= ep_rec.revoked_up_to_epoch or int(ep_epoch) != ep_rec.active_epoch:
                    raise ModelRoutingError(f"Inference endpoint '{canon_ep}' epoch {ep_epoch} is revoked or stale.")
                if now_ms >= ep_rec.expires_at_ms or int(issued_ms) >= ep_rec.expires_at_ms:
                    raise ModelRoutingError(f"Inference endpoint '{canon_ep}' credential has expired.")
                if abs(now_ms - int(issued_ms)) > self._max_skew_ms:
                    raise ModelRoutingError("Inference receipt timestamp skew exceeds max_receipt_skew_ms.")

                expected_subkey = self._derive_endpoint_subkey(
                    tenant_id=claims.tenant_id,
                    canonical_endpoint_id=canon_ep,
                    canonical_model_id=canon_mid,
                    routing_epoch=int(r_epoch),
                    endpoint_epoch=int(ep_epoch),
                )
                expected_mac = hmac.new(expected_subkey, b"vsk-model-mrec1|" + payload_bytes, hashlib.sha512).digest()
                if not hmac.compare_digest(mac_bytes, expected_mac):
                    self._record_anomaly(claims.tenant_id, f"forged_mrec1_hmac:{canon_ep}")
                    raise ModelRoutingError(f"Forged mrec1 HMAC signature for endpoint '{canon_ep}'!")

                # Prune expired nonces and block replay BEFORE inspecting further claims
                cutoff_ms = now_ms - (self._max_skew_ms * 2)
                for n_k, n_ts in list(ep_rec.seen_nonces.items()):
                    if n_ts < cutoff_ms:
                        ep_rec.seen_nonces.pop(n_k, None)
                if r_nonce in ep_rec.seen_nonces:
                    raise ModelRoutingError("Replay blocked: mrec1 receipt_nonce already used.")
                if len(ep_rec.seen_nonces) >= MAX_RECEIPT_NONCES_PER_ENDPOINT:
                    raise ModelRoutingError("Per-endpoint mrec1 replay cache capacity reached; rotate endpoint.")

                m_rec = self._models.get(claims.tenant_id, {}).get(canon_mid)
                if m_rec is None or m_rec.revoked:
                    raise UnpinnedModelWeightsError(f"Model '{canon_mid}' is unpinned or revoked.")
                if self._identity.is_agent_revoked(m_rec.pinned_by_builder) or self._identity.is_agent_revoked(
                    m_rec.pinned_by_verifier
                ):
                    raise UnpinnedModelWeightsError(
                        f"Model '{canon_mid}' BFT pin signer was subsequently revoked!"
                    )
                manifest = m_rec.manifest
                pin_gen = m_rec.pin_generation

                if not hmac.compare_digest(str(w_root), manifest.weights_merkle_root) or not hmac.compare_digest(
                    str(tok_sha), manifest.tokenizer_sha256
                ):
                    self._record_anomaly(claims.tenant_id, f"unpinned_model_weights_mismatch:{canon_mid}")
                    raise UnpinnedModelWeightsError(
                        f"Shadow checkpoint / weights tampering blocked for '{canon_mid}': "
                        f"weights_merkle_root or tokenizer_sha256 mismatch!"
                    )

                if int(actual_q) < manifest.quantization_bits:
                    self._record_anomaly(claims.tenant_id, f"quantization_downgrade_blocked:{canon_mid}:{actual_q}")
                    raise ModelDowngradeBlockedError(
                        f"Silent quantization downgrade blocked on '{canon_mid}': "
                        f"actual_quantization_bits={actual_q} < pinned={manifest.quantization_bits}!"
                    )
                if int(obs_temp) > manifest.max_temperature_milli:
                    raise ModelDowngradeBlockedError(
                        f"Inference temperature {obs_temp} milli exceeds pinned ceiling {manifest.max_temperature_milli}!"
                    )
                if int(manifest.safety_alignment_tier) < int(min_safety_tier):
                    raise ModelDowngradeBlockedError(
                        f"Model '{canon_mid}' safety tier {manifest.safety_alignment_tier.name} < "
                        f"required {min_safety_tier.name}!"
                    )
                if tool_is_mutating and not manifest.allow_mutating_tool_synthesis:
                    raise ModelDowngradeBlockedError(
                        f"Model '{canon_mid}' is not authorized to synthesize mutating tool '{expected_tool_name}'!"
                    )

                if (
                    rec_sess != session_id
                    or rec_tool != expected_tool_name
                    or not hmac.compare_digest(str(rec_prompt_sha), expected_prompt_sha256)
                    or not hmac.compare_digest(str(rec_args_sha), expected_args_sha)
                ):
                    self._record_anomaly(claims.tenant_id, f"inference_prompt_splicing:{canon_ep}")
                    raise InferencePromptSplicingError(
                        "Inference receipt session_id, prompt_sha256, tool_name, or arguments_sha256 mismatch!"
                    )

                ep_rec.seen_nonces[r_nonce] = now_ms
                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="MODEL_ROUTING_VERIFIED",
                    details={
                        "actual_quantization_bits": int(actual_q),
                        "arguments_sha256": expected_args_sha,
                        "endpoint_epoch": int(ep_epoch),
                        "endpoint_id": canon_ep,
                        "model_id": canon_mid,
                        "observed_temperature_milli": int(obs_temp),
                        "pin_generation": pin_gen,
                        "prompt_sha256": expected_prompt_sha256,
                        "proof_nonce": proof_nonce,
                        "proposed_tool_name": expected_tool_name,
                        "routing_epoch": int(r_epoch),
                        "safety_alignment_tier": int(manifest.safety_alignment_tier),
                        "session_id": session_id,
                        "tokenizer_sha256": manifest.tokenizer_sha256,
                        "weights_merkle_root": manifest.weights_merkle_root,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "actual_quantization_bits": int(actual_q),
                    "arguments_sha256": expected_args_sha,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "endpoint_epoch": int(ep_epoch),
                    "endpoint_id": canon_ep,
                    "issued_at_ms": now_ms,
                    "model_id": canon_mid,
                    "observed_temperature_milli": int(obs_temp),
                    "pin_generation": pin_gen,
                    "prompt_sha256": expected_prompt_sha256,
                    "proof_nonce": proof_nonce,
                    "proposed_tool_name": expected_tool_name,
                    "routing_epoch": int(r_epoch),
                    "safety_alignment_tier": int(manifest.safety_alignment_tier),
                    "session_id": session_id,
                    "tenant_id": claims.tenant_id,
                    "tokenizer_sha256": manifest.tokenizer_sha256,
                    "weights_merkle_root": manifest.weights_merkle_root,
                }
                sealed_proof = self._keyring.seal(
                    purpose=MODEL_ROUTING_PROOF_PURPOSE,
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                )

            settle(self.OP_COST_MICROS)
            return VerifiedModelRoutingOutcome(
                tenant_id=claims.tenant_id,
                session_id=session_id,
                endpoint_id=canon_ep,
                model_id=canon_mid,
                weights_merkle_root=manifest.weights_merkle_root,
                tokenizer_sha256=manifest.tokenizer_sha256,
                actual_quantization_bits=int(actual_q),
                safety_alignment_tier=manifest.safety_alignment_tier,
                observed_temperature_milli=int(obs_temp),
                prompt_sha256=expected_prompt_sha256,
                proposed_tool_name=expected_tool_name,
                arguments_sha256=expected_args_sha,
                audit_seq=entry.seq,
                sealed_model_routing_proof=sealed_proof,
            )

    def verify_model_routing_proof(
        self,
        *,
        sealed_model_routing_proof: str,
        expected_tenant_id: str,
        expected_session_id: str | None = None,
        expected_tool_name: str | None = None,
        expected_arguments: Mapping[str, object] | None = None,
        expected_prompt_sha256: str | None = None,
        expected_actor_subject: str | None = None,
        expected_model_id: str | None = None,
        tool_is_mutating: bool = False,
        min_safety_tier: ModelSafetyTier = ModelSafetyTier.STANDARD_ALIGNED,
        enforce_live_revocation_and_epoch: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `security:model-routing-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_session_id is not None:
            _validate_clean_str(expected_session_id, "expected_session_id", max_len=128)
        if expected_tool_name is not None:
            _validate_id(expected_tool_name, "expected_tool_name")
        if expected_arguments is not None and not isinstance(expected_arguments, Mapping):
            raise TypeError("expected_arguments must be a Mapping or None.")
        if expected_prompt_sha256 is not None:
            _validate_hex64(expected_prompt_sha256, "expected_prompt_sha256")
        if expected_actor_subject is not None:
            _validate_clean_str(expected_actor_subject, "expected_actor_subject", max_len=128)
        canon_expected_model = (
            None
            if expected_model_id is None
            else _canonicalize_model_or_endpoint_id(expected_model_id, "expected_model_id")
        )
        if (
            not isinstance(tool_is_mutating, bool)
            or not isinstance(enforce_live_revocation_and_epoch, bool)
            or not isinstance(consume_once, bool)
        ):
            raise TypeError("tool_is_mutating, enforce_live_revocation_and_epoch, and consume_once must be bools.")
        if not isinstance(min_safety_tier, ModelSafetyTier):
            raise TypeError("min_safety_tier must be a ModelSafetyTier.")
        if (
            not isinstance(sealed_model_routing_proof, str)
            or not sealed_model_routing_proof
            or len(sealed_model_routing_proof) > 32_768
        ):
            raise ModelRoutingProofError("sealed_model_routing_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_model_routing_proof,
                expected_purpose=MODEL_ROUTING_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, ModelRoutingError, UnicodeDecodeError, ValueError) as exc:
            raise ModelRoutingProofError(f"Invalid or forged model routing proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise ModelRoutingProofError("Model routing proof tenant_id mismatch.")
        if expected_session_id is not None and doc.get("session_id") != expected_session_id:
            raise ModelRoutingProofError("Model routing proof session_id mismatch.")
        if expected_actor_subject is not None and doc.get("actor_subject") != expected_actor_subject:
            raise ModelRoutingProofError("Model routing proof actor_subject mismatch.")
        if canon_expected_model is not None and doc.get("model_id") != canon_expected_model:
            raise ModelRoutingProofError("Model routing proof model_id mismatch.")
        if expected_tool_name is not None and doc.get("proposed_tool_name") != expected_tool_name:
            raise ModelRoutingProofError("Model routing proof proposed_tool_name mismatch.")
        if expected_prompt_sha256 is not None:
            if not _is_hex64(doc.get("prompt_sha256")) or not hmac.compare_digest(
                str(doc.get("prompt_sha256")), expected_prompt_sha256
            ):
                raise ModelRoutingProofError("Model routing proof prompt_sha256 mismatch against compiled prompt!")

        if expected_arguments is not None:
            tool_for_args = expected_tool_name if expected_tool_name is not None else str(doc.get("proposed_tool_name", ""))
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            expected_args_sha = compute_model_tool_arguments_sha256(
                tenant_id=expected_tenant_id,
                tool_name=tool_for_args,
                arguments=expected_arguments,
                registered_secrets=secrets_snap,
            )
            if not _is_hex64(doc.get("arguments_sha256")) or not hmac.compare_digest(
                str(doc.get("arguments_sha256")), expected_args_sha
            ):
                raise ModelRoutingProofError("Model routing proof arguments_sha256 mismatch!")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        model_id = doc.get("model_id")
        endpoint_id = doc.get("endpoint_id")
        ep_epoch = doc.get("endpoint_epoch")
        r_epoch = doc.get("routing_epoch")
        issued_at_ms = doc.get("issued_at_ms")
        safety_val = doc.get("safety_alignment_tier")
        actual_q = doc.get("actual_quantization_bits")
        obs_temp = doc.get("observed_temperature_milli")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(model_id, str)
            or not isinstance(endpoint_id, str)
            or not _is_strict_int(ep_epoch)
            or not _is_strict_int(r_epoch)
            or not _is_strict_int(issued_at_ms)
            or int(issued_at_ms) <= 0
            or not _is_strict_int(safety_val)
            or not _is_strict_int(actual_q)
            or not _is_strict_int(obs_temp)
        ):
            raise ModelRoutingProofError("Model routing proof missing required anchor fields.")

        if int(safety_val) < int(min_safety_tier):
            raise ModelRoutingProofError("Model routing proof safety_alignment_tier below required floor.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise ModelRoutingProofError(f"Audit ledger tamper detected during model proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise ModelRoutingProofError("Model routing proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "MODEL_ROUTING_VERIFIED"
        ):
            raise ModelRoutingProofError("Model routing proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, ModelRoutingError, ValueError) as exc:
            raise ModelRoutingProofError(f"Invalid anchored ledger details on model routing proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("model_id") != model_id
            or ledger_details.get("endpoint_id") != endpoint_id
            or ledger_details.get("endpoint_epoch") != ep_epoch
            or ledger_details.get("routing_epoch") != r_epoch
            or ledger_details.get("pin_generation") != doc.get("pin_generation")
            or ledger_details.get("prompt_sha256") != doc.get("prompt_sha256")
            or ledger_details.get("proposed_tool_name") != doc.get("proposed_tool_name")
            or ledger_details.get("arguments_sha256") != doc.get("arguments_sha256")
            or ledger_details.get("weights_merkle_root") != doc.get("weights_merkle_root")
            or ledger_details.get("tokenizer_sha256") != doc.get("tokenizer_sha256")
            or ledger_details.get("actual_quantization_bits") != actual_q
            or ledger_details.get("observed_temperature_milli") != obs_temp
            or ledger_details.get("safety_alignment_tier") != safety_val
            or ledger_details.get("session_id") != doc.get("session_id")
        ):
            raise ModelRoutingProofError("Model routing proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_revocation_and_epoch:
                if int(r_epoch) < self._min_valid_routing_epoch:
                    raise ModelRoutingProofError("Model routing proof invalidated by routing epoch rotation.")
                if int(issued_at_ms) > now_ms or (now_ms - int(issued_at_ms)) > self._max_proof_age_ms:
                    raise ModelRoutingProofError("Model routing proof has expired or carries future timestamp.")
                m_rec = self._models.get(expected_tenant_id, {}).get(model_id)
                if m_rec is None or m_rec.revoked:
                    raise ModelRoutingProofError(f"Model '{model_id}' was revoked after routing proof issuance.")
                if self._identity.is_agent_revoked(m_rec.pinned_by_builder) or self._identity.is_agent_revoked(
                    m_rec.pinned_by_verifier
                ):
                    raise ModelRoutingProofError(
                        f"Model '{model_id}' BFT pin signer was revoked after routing proof issuance."
                    )
                live_m = m_rec.manifest
                if (
                    int(actual_q) < live_m.quantization_bits
                    or int(obs_temp) > live_m.max_temperature_milli
                    or int(live_m.safety_alignment_tier) < int(min_safety_tier)
                    or (tool_is_mutating and not live_m.allow_mutating_tool_synthesis)
                    or not hmac.compare_digest(str(doc.get("weights_merkle_root")), live_m.weights_merkle_root)
                    or not hmac.compare_digest(str(doc.get("tokenizer_sha256")), live_m.tokenizer_sha256)
                ):
                    raise ModelRoutingProofError(
                        f"Model '{model_id}' live manifest policy tightened or rotated after proof issuance."
                    )
                ep_rec = self._endpoints.get(expected_tenant_id, {}).get(endpoint_id)
                if (
                    ep_rec is None
                    or int(ep_epoch) <= ep_rec.revoked_up_to_epoch
                    or now_ms >= ep_rec.expires_at_ms
                ):
                    raise ModelRoutingProofError(
                        f"Inference endpoint '{endpoint_id}' was revoked or expired after proof issuance."
                    )

            if seq_int <= self._evicted_proof_seq_watermark or seq_int in self._consumed_proof_seqs:
                raise ModelRoutingProofError("Replay blocked: model routing proof already consumed.")
            if consume_once:
                if len(self._consumed_proof_seqs) >= 8_192:
                    evicted_seq = min(self._consumed_proof_seqs)
                    del self._consumed_proof_seqs[evicted_seq]
                    if evicted_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = evicted_seq
                self._consumed_proof_seqs[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "ALLOWED_QUANTIZATION_BITS",
    "CryptographicModelRoutingGuard",
    "InferenceEndpointSigner",
    "InferencePromptSplicingError",
    "MODEL_ROUTING_DOWNGRADE_ACTION",
    "MODEL_ROUTING_PROOF_PURPOSE",
    "ModelDowngradeBlockedError",
    "ModelPinChallenge",
    "ModelRoutingError",
    "ModelRoutingProofError",
    "ModelSafetyTier",
    "PinnedModelManifest",
    "UnpinnedModelWeightsError",
    "VerifiedModelRoutingOutcome",
    "compute_model_tool_arguments_sha256",
]
