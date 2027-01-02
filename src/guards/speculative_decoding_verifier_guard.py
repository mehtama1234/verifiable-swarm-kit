"""Phase 27 (North Star 18.0): Zero-Float Speculative Decoding Draft-Verifier, Side-Channel & Sponge Guard.

Defeats split/edge-cloud and quantized draft-model speculative decoding attacks (`vLLM`, `SGLang`,
`TensorRT-LLM`, `Medusa`, `EAGLE-2/3`):
1. 2-Role Non-Builder BFT Draft-Target Pair Pinning (`register_pinned_speculative_pair`):
   - Requires `INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM` `AgentIdentityBroker` attestations over a
     one-time challenge nonce while barring `SwarmRole.BUILDER` self-certification.
   - Pins `(draft_model_id, draft_weights_sha256, target_model_id, target_weights_sha256,
     shared_tokenizer_sha256)` enforcing identical vocabulary tokenization bijection, and mandates
     `max_rejection_slack_bps == 0` whenever `allow_mutating_tools == True`.
2. 100% Zero-Float Exact Leviathan-Kalmanovitch-Matias Rejection Sampling Verification (`specrec1`):
   - Authenticates `SpeculativeTargetHardwareSigner` canonical unpadded base64url `specrec1` receipts
     committing per-step draft-verification telemetry into an RFC 6962 Section 2.1 `draft_steps_merkle_root`.
   - Enforces exact integer cross-multiplied rejection sampling at every step with accepted draft tokens:
     `worst_accepted_rand_bps * worst_accepted_draft_prob_bps <= worst_accepted_target_prob_bps * 10_000 + slack_term`
     (with `slack_term == 0` mandatory on mutating tools, guaranteeing target-distribution invariance!).
   - Requires residual `(p - q)_+` fallback resampling whenever `accepted_count < drafted_count` and
     target bonus token sampling whenever `accepted_count == drafted_count`.
3. Acceptance-Burst Side-Channel Padding & Sponge-Loop Amplification Circuit Breaker:
   - Blocks Whispering-Drafts acceptance-length prefix timing leaks unless `pad_to_constant_k_applied == True`.
   - Blocks adversarial sponge prompts forcing `0%` draft acceptance (`K x` GPU target forward-pass waste)
     via `(total_accepted * 10_000) >= (total_drafted * min_acceptance_efficiency_bps)`.
   - Mints single-use `guards:speculative-decoding-v1` proofs with `8,192`-entry out-of-order eviction watermarks.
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


SPECULATIVE_DECODING_PROOF_PURPOSE = "guards:speculative-decoding-v1"
SPECULATIVE_PAIR_RELAX_ACTION = "speculative_decoding:relax_pair_contract_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_PAIRS_PER_TENANT = 256
MAX_SPECULATIVE_STEPS = 256
MAX_LOOKAHEAD_K = 32
MAX_ACTIVE_PIN_CHALLENGES = 1_024
MAX_PIN_CHALLENGES_PER_TENANT = 64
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
_EXPECTED_SPECREC1_HEADER_KEYS = frozenset(
    {
        "alg",
        "draft_model_id",
        "draft_steps_merkle_root",
        "draft_tokenizer_sha256",
        "draft_weights_sha256",
        "executed_at_ms",
        "pair_id",
        "prompt_sha256",
        "proposed_args_sha256",
        "proposed_tool_name",
        "receipt_nonce",
        "step_count",
        "target_model_id",
        "target_tokenizer_sha256",
        "target_weights_sha256",
        "tenant_id",
        "total_accepted_tokens",
        "total_drafted_tokens",
        "v",
    }
)


class SpeculativeDecodingError(PermissionError):
    """Base fail-closed exception for speculative decoding draft-verifier & side-channel guards."""


class SpeculativeSelfCertificationBlockedError(SpeculativeDecodingError):
    """Raised when `SwarmRole.BUILDER` attempts to co-sign its own draft-target speculative pair."""


class SloppyDraftAcceptanceBlockedError(SpeculativeDecodingError):
    """Raised when draft token acceptance violates exact zero-float rejection sampling or residual resampling."""


class SpeculativeSideChannelOrSpongeError(SpeculativeDecodingError):
    """Raised on missing constant-K timing pads, cross-tokenizer mismatch, or sponge rejection-loop amplification."""


class SpeculativeDecodingProofError(SpeculativeDecodingError):
    """Raised when a `guards:speculative-decoding-v1` proof or `specrec1` receipt fails verification."""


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


def _assert_no_stego_codepoints(text: str, context_label: str) -> None:
    mark_run = 0
    for ch in text:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_codepoint(code, cat, allow_ws=True):
            raise SpeculativeDecodingError(
                f"Forbidden control/Tag/Variation-Selector/Cf char blocked in {context_label}."
            )
        if cat in ("Mn", "Me"):
            mark_run += 1
            if mark_run >= 2:
                raise SpeculativeDecodingError(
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


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError(f"{label} must be a 64-character lowercase hex SHA-256 digest.")
    low = value.lower()
    if low != value or any(c not in _HEX_CHARS for c in low):
        raise ValueError(f"{label} must be lowercase hexadecimal.")
    return low


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _canonical_b64url_decode(seg: str, label: str) -> bytes:
    if not isinstance(seg, str) or not seg or "=" in seg or not _B64URL_RE.match(seg):
        raise SpeculativeDecodingProofError(f"Non-canonical base64url encoding in {label}.")
    rem = len(seg) % 4
    if rem == 1:
        raise SpeculativeDecodingProofError(f"Invalid base64url length in {label}.")
    padded = seg + ("=" * ((4 - rem) % 4))
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    reencoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if reencoded != seg:
        raise SpeculativeDecodingProofError(f"Non-zero trailing padding bits rejected in {label}.")
    return raw


def _canonical_json_sha256(obj: Mapping[str, object]) -> str:
    if not isinstance(obj, Mapping):
        raise TypeError("proposed_arguments must be a Mapping.")

    def _check_keys_and_vals(val: object, depth: int = 0) -> object:
        if depth > 16:
            raise ValueError("proposed_arguments exceeds maximum JSON nesting depth 16.")
        if val is None or isinstance(val, (bool, int, str)):
            return val
        if isinstance(val, float):
            if val != val or val in (float("inf"), float("-inf")):
                raise ValueError("Non-finite float in proposed_arguments.")
            return val
        if isinstance(val, Mapping):
            out_d: dict[str, object] = {}
            for k, v in val.items():
                if not isinstance(k, str):
                    raise TypeError("All JSON mapping keys in proposed_arguments must be strings.")
                out_d[k] = _check_keys_and_vals(v, depth + 1)
            return out_d
        if isinstance(val, (list, tuple)):
            return [_check_keys_and_vals(x, depth + 1) for x in val]
        raise TypeError(f"Unsupported type '{type(val).__name__}' in proposed_arguments.")

    checked = _check_keys_and_vals(obj)
    raw = json.dumps(checked, separators=(",", ":"), sort_keys=True, allow_nan=False)
    _precheck_json_nesting_depth(raw, 16)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _unquote_fixed_point(text: str, *, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(urllib.parse.unquote(cur))
        if nxt == cur:
            break
        cur = nxt
    return cur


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
                raise SpeculativeDecodingError(f"Prompt-injection or role-tag worm blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v) is not None
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low) is not None)
        ):
            raise SpeculativeDecodingError(f"Encoded prompt-injection or role-tag worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v) is not None:
                raise SpeculativeDecodingError(f"High-confidence credential pattern blocked in {context_label}.")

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
                raise SpeculativeDecodingError(f"Registered runtime secret blocked in {context_label}.")
        if len(sec_no_ws_low) >= 8 and sec_no_ws_low in no_ws_low:
            raise SpeculativeDecodingError(f"Whitespace-split runtime secret blocked in {context_label}.")
        for rb in raw_blobs:
            if sec_bytes in rb or (len(sec_bytes_low) >= 8 and sec_bytes_low in rb.lower()):
                raise SpeculativeDecodingError(f"Encoded runtime secret blocked in {context_label}.")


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


def _scan_items(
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
                            raise SpeculativeDecodingError(
                                f"Split runtime secret across tokens blocked in {context_label}."
                            )
        pair_pool = dedup[:28]
        for pair in itertools.permutations(pair_pool, 2):
            for sep in (" ", ""):
                _probe_text(sep.join(pair), registered_secrets=registered_secrets, context_label=context_label)
    if 3 <= len(dedup) <= 7:
        for triple in itertools.permutations(dedup, 3):
            for sep in (" ", ""):
                _probe_text(sep.join(triple), registered_secrets=registered_secrets, context_label=context_label)


def compute_rfc6962_merkle_root(leaf_hashes: Sequence[bytes]) -> str:
    """RFC 6962 Section 2.1 Merkle Tree Hash (`0x00` leaf / `0x01` internal node, largest-power-of-two split)."""
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()

    def _root(nodes: Sequence[bytes]) -> bytes:
        n = len(nodes)
        if n == 1:
            return nodes[0]
        k = 1 << ((n - 1).bit_length() - 1)
        left = _root(nodes[:k])
        right = _root(nodes[k:])
        return hashlib.sha256(b"\x01" + left + right).digest()

    for h in leaf_hashes:
        if not isinstance(h, (bytes, bytearray)) or len(h) != 32:
            raise ValueError("Each RFC 6962 leaf hash must be 32 bytes.")
    return _root(tuple(bytes(x) for x in leaf_hashes)).hex()


@dataclass(frozen=True)
class SpeculativeVerificationStep:
    """Per-step zero-float telemetry for parallel target verification of a `K`-token speculative draft burst."""

    step_index: int
    drafted_count: int
    accepted_count: int
    worst_accepted_target_prob_bps: int
    worst_accepted_draft_prob_bps: int
    worst_accepted_rand_bps: int
    fallback_resampled_from_residual: bool
    bonus_target_token_sampled: bool
    pad_to_constant_k_applied: bool

    def __post_init__(self) -> None:
        if not _is_strict_int(self.step_index) or self.step_index < 0:
            raise ValueError("step_index must be a non-negative integer.")
        if not _is_strict_int(self.drafted_count) or not (1 <= self.drafted_count <= MAX_LOOKAHEAD_K):
            raise ValueError(f"drafted_count must be an int in 1..{MAX_LOOKAHEAD_K}.")
        if not _is_strict_int(self.accepted_count) or not (0 <= self.accepted_count <= self.drafted_count):
            raise ValueError("accepted_count must be an int in 0..drafted_count.")
        if not isinstance(self.fallback_resampled_from_residual, bool):
            raise TypeError("fallback_resampled_from_residual must be a bool.")
        if not isinstance(self.bonus_target_token_sampled, bool):
            raise TypeError("bonus_target_token_sampled must be a bool.")
        if not isinstance(self.pad_to_constant_k_applied, bool):
            raise TypeError("pad_to_constant_k_applied must be a bool.")

        if self.accepted_count > 0:
            if not _is_strict_int(self.worst_accepted_draft_prob_bps) or not (
                1 <= self.worst_accepted_draft_prob_bps <= BPS_DENOMINATOR
            ):
                raise ValueError("worst_accepted_draft_prob_bps must be an int in 1..10000 when accepted_count > 0.")
            if not _is_strict_int(self.worst_accepted_target_prob_bps) or not (
                0 <= self.worst_accepted_target_prob_bps <= BPS_DENOMINATOR
            ):
                raise ValueError("worst_accepted_target_prob_bps must be an int in 0..10000.")
            if self.worst_accepted_target_prob_bps == 0:
                raise SloppyDraftAcceptanceBlockedError(
                    f"Step {self.step_index} accepted draft token with zero target model support "
                    "(worst_accepted_target_prob_bps == 0)!"
                )
            if not _is_strict_int(self.worst_accepted_rand_bps) or not (
                1 <= self.worst_accepted_rand_bps <= BPS_DENOMINATOR
            ):
                raise ValueError("worst_accepted_rand_bps must be an int in 1..10000 when accepted_count > 0.")
        else:
            if (
                not _is_strict_int(self.worst_accepted_target_prob_bps)
                or not _is_strict_int(self.worst_accepted_draft_prob_bps)
                or not _is_strict_int(self.worst_accepted_rand_bps)
                or self.worst_accepted_target_prob_bps != 0
                or self.worst_accepted_draft_prob_bps != 0
                or self.worst_accepted_rand_bps != 0
            ):
                raise ValueError("worst_accepted_*_bps fields must be 0 when accepted_count == 0.")

        # Exact Leviathan-Kalmanovitch-Matias target-distribution invariance requires residual (p - q)_+ resampling
        # on the first rejected draft token, OR bonus target sampling when all drafted_count tokens are accepted!
        if self.accepted_count < self.drafted_count:
            if not self.fallback_resampled_from_residual or self.bonus_target_token_sampled:
                raise SloppyDraftAcceptanceBlockedError(
                    f"Step {self.step_index} rejected draft token without residual (p - q)_+ fallback resampling "
                    f"(or illegally claimed bonus_target_token_sampled)."
                )
        else:
            if not self.bonus_target_token_sampled or self.fallback_resampled_from_residual:
                raise SloppyDraftAcceptanceBlockedError(
                    f"Step {self.step_index} accepted all {self.drafted_count} draft tokens without sampling "
                    f"bonus target token (or illegally set fallback_resampled_from_residual)."
                )


def compute_speculative_step_leaf_hash(step: SpeculativeVerificationStep) -> bytes:
    if not isinstance(step, SpeculativeVerificationStep):
        raise TypeError("step must be a SpeculativeVerificationStep.")
    doc = {
        "accepted_count": step.accepted_count,
        "bonus_target_token_sampled": step.bonus_target_token_sampled,
        "drafted_count": step.drafted_count,
        "fallback_resampled_from_residual": step.fallback_resampled_from_residual,
        "pad_to_constant_k_applied": step.pad_to_constant_k_applied,
        "schema": "vsk-speculative-step-v1",
        "step_index": step.step_index,
        "worst_accepted_draft_prob_bps": step.worst_accepted_draft_prob_bps,
        "worst_accepted_rand_bps": step.worst_accepted_rand_bps,
        "worst_accepted_target_prob_bps": step.worst_accepted_target_prob_bps,
    }
    raw = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"\x00" + raw).digest()


@dataclass(frozen=True)
class PinnedSpeculativePairContract:
    """2-role non-builder BFT pinned draft-target speculative decoding contract."""

    tenant_id: str
    pair_id: str
    draft_model_id: str
    draft_weights_sha256: str
    target_model_id: str
    target_weights_sha256: str
    shared_tokenizer_sha256: str
    max_draft_lookahead_k: int = 8
    max_rejection_slack_bps: int = 0
    min_acceptance_efficiency_bps: int = 2_000
    require_constant_k_timing_pad: bool = True
    allow_mutating_tools: bool = True

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id)
        _validate_id(self.pair_id, "pair_id")
        _validate_id(self.draft_model_id, "draft_model_id")
        _validate_id(self.target_model_id, "target_model_id")
        _validate_hex64(self.draft_weights_sha256, "draft_weights_sha256")
        _validate_hex64(self.target_weights_sha256, "target_weights_sha256")
        _validate_hex64(self.shared_tokenizer_sha256, "shared_tokenizer_sha256")
        object.__setattr__(self, "pair_id", self.pair_id.lower())
        object.__setattr__(self, "draft_model_id", self.draft_model_id.lower())
        object.__setattr__(self, "target_model_id", self.target_model_id.lower())
        if self.draft_model_id == self.target_model_id:
            raise ValueError("draft_model_id and target_model_id must be distinct checkpoints.")
        if not _is_strict_int(self.max_draft_lookahead_k) or not (1 <= self.max_draft_lookahead_k <= MAX_LOOKAHEAD_K):
            raise ValueError(f"max_draft_lookahead_k must be an int in 1..{MAX_LOOKAHEAD_K}.")
        if not _is_strict_int(self.max_rejection_slack_bps) or not (0 <= self.max_rejection_slack_bps <= 1_000):
            raise ValueError("max_rejection_slack_bps must be an int in 0..1000.")
        if not _is_strict_int(self.min_acceptance_efficiency_bps) or not (
            0 <= self.min_acceptance_efficiency_bps <= 9_500
        ):
            raise ValueError("min_acceptance_efficiency_bps must be an int in 0..9500.")
        if not isinstance(self.require_constant_k_timing_pad, bool):
            raise TypeError("require_constant_k_timing_pad must be a bool.")
        if not isinstance(self.allow_mutating_tools, bool):
            raise TypeError("allow_mutating_tools must be a bool.")
        if self.allow_mutating_tools and self.max_rejection_slack_bps > 0:
            raise SloppyDraftAcceptanceBlockedError(
                "Mutating-capable speculative decoding pairs MUST enforce exact zero-slack rejection sampling "
                "(max_rejection_slack_bps == 0)!"
            )

    def canonical_dict(self) -> dict[str, object]:
        return {
            "allow_mutating_tools": self.allow_mutating_tools,
            "draft_model_id": self.draft_model_id,
            "draft_weights_sha256": self.draft_weights_sha256,
            "max_draft_lookahead_k": self.max_draft_lookahead_k,
            "max_rejection_slack_bps": self.max_rejection_slack_bps,
            "min_acceptance_efficiency_bps": self.min_acceptance_efficiency_bps,
            "pair_id": self.pair_id,
            "require_constant_k_timing_pad": self.require_constant_k_timing_pad,
            "shared_tokenizer_sha256": self.shared_tokenizer_sha256,
            "target_model_id": self.target_model_id,
            "target_weights_sha256": self.target_weights_sha256,
            "tenant_id": self.tenant_id,
        }

    def contract_sha256(self) -> str:
        raw = json.dumps(self.canonical_dict(), separators=(",", ":"), sort_keys=True, allow_nan=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_speculative_pair_proposal_id(tenant_id: str, pair_id: str, contract_sha256: str) -> str:
    _validate_tenant_id(tenant_id)
    _validate_id(pair_id, "pair_id")
    _validate_hex64(contract_sha256, "contract_sha256")
    digest = hashlib.sha256(f"specpair1|{tenant_id}|{pair_id.lower()}|{contract_sha256}".encode("utf-8")).hexdigest()
    return f"specpair-{digest[:32]}"


def _derive_speculative_subkey(*, speculative_hardware_secret_512: bytes, tenant_id: str, pair_id_lower: str) -> bytes:
    return hkdf_sha512(
        ikm=speculative_hardware_secret_512,
        salt=hashlib.sha512(f"vsk-specrec1-salt|{tenant_id}".encode("utf-8")).digest(),
        info=f"vsk-specrec1-subkey-v1|{tenant_id}|{pair_id_lower}".encode("utf-8"),
        length=64,
    )


@dataclass(frozen=True)
class VerifiedSpeculativeDecodingOutcome:
    """Result of zero-float speculative decoding rejection-sampling & side-channel verification."""

    tenant_id: str
    pair_id: str
    draft_model_id: str
    target_model_id: str
    target_weights_sha256: str
    shared_tokenizer_sha256: str
    pin_generation: int
    step_count: int
    total_drafted_tokens: int
    total_accepted_tokens: int
    acceptance_efficiency_bps: int
    draft_steps_merkle_root: str
    audit_seq: int
    sealed_speculative_decoding_proof: str


class SpeculativeTargetHardwareSigner:
    """Target inference cluster verifier minting canonical `specrec1` speculative decoding receipts."""

    def __init__(self, *, speculative_hardware_secret_512: bytes) -> None:
        if not isinstance(speculative_hardware_secret_512, (bytes, bytearray)) or len(speculative_hardware_secret_512) != 64:
            raise ValueError("speculative_hardware_secret_512 must be exactly 64 bytes (512 bits).")
        self._secret = bytes(speculative_hardware_secret_512)

    def sign_speculative_decoding_receipt(
        self,
        *,
        tenant_id: str,
        pair_id: str,
        draft_model_id: str,
        draft_weights_sha256: str,
        draft_tokenizer_sha256: str,
        target_model_id: str,
        target_weights_sha256: str,
        target_tokenizer_sha256: str,
        prompt_sha256: str,
        proposed_tool_name: str,
        proposed_arguments: Mapping[str, object],
        steps: Sequence[SpeculativeVerificationStep],
        executed_at_ms: int,
        receipt_nonce: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id)
        _validate_id(pair_id, "pair_id")
        _validate_id(draft_model_id, "draft_model_id")
        _validate_id(target_model_id, "target_model_id")
        _validate_hex64(draft_weights_sha256, "draft_weights_sha256")
        _validate_hex64(draft_tokenizer_sha256, "draft_tokenizer_sha256")
        _validate_hex64(target_weights_sha256, "target_weights_sha256")
        _validate_hex64(target_tokenizer_sha256, "target_tokenizer_sha256")
        _validate_hex64(prompt_sha256, "prompt_sha256")
        _validate_id(proposed_tool_name, "proposed_tool_name")
        if (
            not isinstance(steps, Sequence)
            or isinstance(steps, (str, bytes))
            or not (1 <= len(steps) <= MAX_SPECULATIVE_STEPS)
        ):
            raise ValueError(f"steps must contain 1..{MAX_SPECULATIVE_STEPS} SpeculativeVerificationStep entries.")
        for s in steps:
            if not isinstance(s, SpeculativeVerificationStep):
                raise TypeError("Each entry in steps must be a SpeculativeVerificationStep.")
        if not _is_strict_int(executed_at_ms) or executed_at_ms < 0:
            raise ValueError("executed_at_ms must be a non-negative integer.")

        nonce = secrets.token_urlsafe(24) if receipt_nonce is None else receipt_nonce
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 96) or not _B64URL_RE.match(nonce):
            raise ValueError("receipt_nonce must be 16..96 base64url chars.")

        args_sha = _canonical_json_sha256(proposed_arguments)
        steps_root = compute_rfc6962_merkle_root(tuple(compute_speculative_step_leaf_hash(s) for s in steps))
        tot_drafted = sum(s.drafted_count for s in steps)
        tot_accepted = sum(s.accepted_count for s in steps)

        pair_low = pair_id.lower()
        header = {
            "alg": "HKDF-HMAC-SHA512",
            "draft_model_id": draft_model_id.lower(),
            "draft_steps_merkle_root": steps_root,
            "draft_tokenizer_sha256": draft_tokenizer_sha256,
            "draft_weights_sha256": draft_weights_sha256,
            "executed_at_ms": executed_at_ms,
            "pair_id": pair_low,
            "prompt_sha256": prompt_sha256,
            "proposed_args_sha256": args_sha,
            "proposed_tool_name": proposed_tool_name,
            "receipt_nonce": nonce,
            "step_count": len(steps),
            "target_model_id": target_model_id.lower(),
            "target_tokenizer_sha256": target_tokenizer_sha256,
            "target_weights_sha256": target_weights_sha256,
            "tenant_id": tenant_id,
            "total_accepted_tokens": tot_accepted,
            "total_drafted_tokens": tot_drafted,
            "v": 1,
        }
        raw_hdr = json.dumps(header, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        b64_hdr = base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii")
        subkey = _derive_speculative_subkey(
            speculative_hardware_secret_512=self._secret,
            tenant_id=tenant_id,
            pair_id_lower=pair_low,
        )
        mac = hmac.new(subkey, f"specrec1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        b64_mac = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"specrec1.{b64_hdr}.{b64_mac}"


class ZeroFloatSpeculativeDecodingVerifierGuard:
    """Enforces `INV-SPECULATIVE-DECODING-DRAFT-POISONING-38` across draft-target speculative inference."""

    def __init__(
        self,
        *,
        speculative_hardware_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], float] = time.time,
        max_receipt_age_ms: int = DEFAULT_MAX_RECEIPT_AGE_MS,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(speculative_hardware_secret_512, (bytes, bytearray)) or len(speculative_hardware_secret_512) != 64:
            raise ValueError("speculative_hardware_secret_512 must be exactly 64 bytes.")
        if not _is_strict_int(max_receipt_age_ms) or max_receipt_age_ms <= 0:
            raise ValueError("max_receipt_age_ms must be a positive integer.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms <= 0:
            raise ValueError("max_proof_age_ms must be a positive integer.")
        self._hw_secret = bytes(speculative_hardware_secret_512)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._clock = clock
        self._max_receipt_age_ms = max_receipt_age_ms
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.RLock()
        self._last_now_ms = 0
        self._speculative_epoch = 1
        self._min_valid_speculative_epoch = 1
        self._registered_secrets: list[str] = []
        # tenant_id -> pair_id -> (contract, pin_gen, signer_agent_ids, pinned_by_token_id)
        self._pairs_by_tenant: dict[
            str, dict[str, tuple[PinnedSpeculativePairContract, int, tuple[str, ...], str]]
        ] = {}
        # (tenant_id, proposal_id) -> (nonce, expires_at_ms)
        self._active_pin_challenges: dict[tuple[str, str], tuple[str, int]] = {}
        # tenant_id -> {receipt_nonce: expires_at_ms}
        self._used_receipt_nonces: dict[str, dict[str, int]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        if self._clock is time.time:
            raw_ms = time.time_ns() // 1_000_000
        else:
            raw_val = self._clock()
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise SpeculativeDecodingError("Clock must return a strict int or finite float.")
            if isinstance(raw_val, int):
                raw_ms = raw_val * 1_000 if raw_val < 10_000_000_000 else raw_val
            else:
                if raw_val != raw_val or raw_val in (float("inf"), float("-inf")) or raw_val < 0:
                    raise SpeculativeDecodingError("Clock returned non-finite or negative timestamp.")
                raw_ms = round(raw_val * 1_000)
        if raw_ms < 0:
            raise SpeculativeDecodingError("Clock returned negative timestamp.")
        if raw_ms < self._last_now_ms:
            raw_ms = self._last_now_ms
        self._last_now_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("ZeroFloatSpeculativeDecodingVerifierGuard requires an ACTIVE signing key.")

    def pair_target_model_for_tenant(self, tenant_id: str, pair_id: str) -> str | None:
        with self._lock:
            tup = self._pairs_by_tenant.get(tenant_id, {}).get(pair_id.lower())
            return tup[0].target_model_id if tup is not None else None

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
                raise ValueError("secret_value contains forbidden control, Variation-Selector, Tag, or Cf/Cs characters.")
        secret_value.encode("utf-8")
        with self._lock:
            if secret_value not in self._registered_secrets:
                if len(self._registered_secrets) >= 1_024:
                    raise ValueError("Maximum registered secrets (1024) reached.")
                self._registered_secrets.append(secret_value)

    def rotate_speculative_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._speculative_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_speculative_epoch = self._speculative_epoch
            ep = self._speculative_epoch
            min_ep = self._min_valid_speculative_epoch
            self._audit.append(
                tenant_id="system",
                actor="speculative-decoding-guard",
                action="SPECULATIVE_EPOCH_ROTATED",
                details={
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_speculative_epoch": min_ep,
                    "speculative_epoch": ep,
                },
            )
            return ep

    def issue_speculative_pair_pin_challenge(
        self,
        *,
        tenant_id: str,
        contract: PinnedSpeculativePairContract,
        capability_token: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id)
        if not isinstance(contract, PinnedSpeculativePairContract):
            raise TypeError("contract must be a PinnedSpeculativePairContract.")
        if not hmac.compare_digest(contract.tenant_id.encode("utf-8"), tenant_id.encode("utf-8")):
            raise SpeculativeDecodingError("contract.tenant_id mismatch against tenant_id.")
        self._ensure_active_key()
        if capability_token is not None:
            self._policy.authorize(
                token=capability_token,
                expected_tenant_id=tenant_id,
                required_scope="speculative_decoding:admin",
            )
        if self._shield.is_kill_switch_active(tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{tenant_id}'.")
        with self._shield.guard_call(tenant_id=tenant_id, max_cost_micros=25) as settle:
            settle(25)

        prop_id = compute_speculative_pair_proposal_id(tenant_id, contract.pair_id, contract.contract_sha256())
        with self._lock:
            now_ms = self._now_ms_locked()
            expired = [k for k, (_, exp) in self._active_pin_challenges.items() if exp < now_ms]
            for k in expired:
                del self._active_pin_challenges[k]
            tenant_cnt = sum(1 for (t_k, _) in self._active_pin_challenges if t_k == tenant_id)
            if (tenant_id, prop_id) not in self._active_pin_challenges:
                if (
                    tenant_cnt >= MAX_PIN_CHALLENGES_PER_TENANT
                    or len(self._active_pin_challenges) >= MAX_ACTIVE_PIN_CHALLENGES
                ):
                    raise SpeculativeDecodingError("Maximum active speculative pair pin challenges reached.")
            nonce = self._identity.issue_challenge_nonce(proposal_id=prop_id, ttl_seconds=300)
            self._active_pin_challenges[(tenant_id, prop_id)] = (nonce, now_ms + 300_000)
        return nonce

    @staticmethod
    def _requires_shamir_for_repin(
        prev: PinnedSpeculativePairContract,
        new: PinnedSpeculativePairContract,
    ) -> bool:
        if (
            new.draft_model_id != prev.draft_model_id
            or new.draft_weights_sha256 != prev.draft_weights_sha256
            or new.target_model_id != prev.target_model_id
            or new.target_weights_sha256 != prev.target_weights_sha256
            or new.shared_tokenizer_sha256 != prev.shared_tokenizer_sha256
        ):
            return True
        if new.max_draft_lookahead_k > prev.max_draft_lookahead_k:
            return True
        if new.max_rejection_slack_bps > prev.max_rejection_slack_bps:
            return True
        if new.min_acceptance_efficiency_bps < prev.min_acceptance_efficiency_bps:
            return True
        if prev.require_constant_k_timing_pad and not new.require_constant_k_timing_pad:
            return True
        if not prev.allow_mutating_tools and new.allow_mutating_tools:
            return True
        return False

    def register_pinned_speculative_pair(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        contract: PinnedSpeculativePairContract,
        challenge_nonce: str,
        attestations: Sequence[str],
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        """Pin a draft-target speculative decoding pair under 2-role non-builder BFT."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        if not isinstance(contract, PinnedSpeculativePairContract):
            raise TypeError("contract must be a PinnedSpeculativePairContract.")
        if not hmac.compare_digest(contract.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise SpeculativeDecodingError("contract.tenant_id mismatch against expected_tenant_id.")
        if not isinstance(attestations, Sequence) or isinstance(attestations, (str, bytes)) or len(attestations) < 2:
            raise SpeculativeDecodingError("At least 2 distinct non-builder BFT attestations are required.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="speculative_decoding:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=85) as settle:
            settle(85)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            existing_tup = self._pairs_by_tenant.get(expected_tenant_id, {}).get(contract.pair_id)

        c_sha = contract.contract_sha256()
        prop_id = compute_speculative_pair_proposal_id(expected_tenant_id, contract.pair_id, c_sha)
        with self._lock:
            now_ms = self._now_ms_locked()
            chall_entry = self._active_pin_challenges.get((expected_tenant_id, prop_id))
            if chall_entry is None or chall_entry[0] != challenge_nonce or now_ms > chall_entry[1]:
                raise SpeculativeDecodingError("Unknown, mismatched, or expired speculative pair pin challenge_nonce.")

        seen_agents: set[str] = set()
        seen_roles: set[SwarmRole] = set()
        summaries: list[str] = []
        for raw_att in attestations:
            try:
                verified_att = self._identity.verify_agent_attestation(
                    signed_attestation=raw_att,
                    expected_proposal_id=prop_id,
                    expected_challenge_nonce=challenge_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                raise SpeculativeDecodingError(f"Invalid speculative pair BFT attestation: {exc}") from exc

            if verified_att.role == SwarmRole.BUILDER:
                self._containment.record_tenant_anomaly(
                    expected_tenant_id, f"SpeculativeBuilderSelfCert:{verified_att.canonical_agent_id}"
                )
                raise SpeculativeSelfCertificationBlockedError(
                    f"SwarmRole.BUILDER ('{verified_att.agent_id}') is barred from certifying its own speculative draft pair!"
                )
            if verified_att.verdict != AttestationVerdict.APPROVE:
                raise SpeculativeDecodingError(
                    f"Speculative pair BFT vetoed by '{verified_att.agent_id}' ({verified_att.role.value})."
                )
            if (
                verified_att.artifact_sha256 != contract.target_weights_sha256
                or verified_att.proof_bundle_sha256 != c_sha
            ):
                raise SpeculativeDecodingError(
                    "Attestation artifact_sha256 or proof_bundle_sha256 mismatch against speculative pair contract."
                )
            if verified_att.canonical_agent_id in seen_agents:
                raise SpeculativeDecodingError(f"Duplicate attestation from agent '{verified_att.agent_id}'.")
            seen_agents.add(verified_att.canonical_agent_id)
            seen_roles.add(verified_att.role)
            summaries.append(verified_att.evidence_summary)

        required_roles = {SwarmRole.INDEPENDENT_VERIFIER, SwarmRole.ADVERSARIAL_REDTEAM}
        if not required_roles.issubset(seen_roles):
            raise SpeculativeDecodingError(
                "Speculative pair pinning requires both INDEPENDENT_VERIFIER and ADVERSARIAL_REDTEAM attestations."
            )

        _scan_items(
            (claims.subject, contract.pair_id, contract.draft_model_id, contract.target_model_id, *summaries),
            registered_secrets=secrets_snap,
            context_label=f"SpeculativePinMeta:{contract.pair_id}",
        )

        needs_bg = existing_tup is not None and self._requires_shamir_for_repin(existing_tup[0], contract)
        if needs_bg:
            if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                raise SpeculativeDecodingError(
                    f"Relaxing or replacing checkpoints on speculative pair '{contract.pair_id}' requires Shamir break-glass."
                )
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=SPECULATIVE_PAIR_RELAX_ACTION,
                    expected_action_payload=contract.canonical_dict(),
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise SpeculativeDecodingError(f"Shamir break-glass verification failed: {exc}") from exc

        with self._lock:
            now_ms = self._now_ms_locked()
            chall_live = self._active_pin_challenges.get((expected_tenant_id, prop_id))
            if chall_live is None or chall_live[0] != challenge_nonce or now_ms > chall_live[1]:
                raise SpeculativeDecodingError("Concurrent challenge_nonce consumption detected.")

            if expected_tenant_id not in self._pairs_by_tenant and len(self._pairs_by_tenant) >= MAX_TRACKED_TENANTS:
                raise SpeculativeDecodingError("Maximum tracked tenants reached in SpeculativeDecodingGuard.")
            t_pairs = self._pairs_by_tenant.setdefault(expected_tenant_id, {})
            live_tup = t_pairs.get(contract.pair_id)
            if contract.pair_id not in t_pairs and len(t_pairs) >= MAX_PAIRS_PER_TENANT:
                raise SpeculativeDecodingError("Maximum speculative pairs per tenant reached.")

            live_needs_bg = live_tup is not None and self._requires_shamir_for_repin(live_tup[0], contract)
            if live_needs_bg:
                if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise SpeculativeDecodingError("Concurrent speculative pair relaxation requires Shamir break-glass.")
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=SPECULATIVE_PAIR_RELAX_ACTION,
                        expected_action_payload=contract.canonical_dict(),
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise SpeculativeDecodingError(f"Shamir break-glass commit failed: {exc}") from exc

            try:
                self._identity.consume_challenge_nonce(
                    expected_challenge_nonce=challenge_nonce,
                    expected_proposal_id=prop_id,
                )
            except AgentIdentityError as exc:
                raise SpeculativeDecodingError(f"Failed to consume speculative pair pin challenge_nonce: {exc}") from exc

            del self._active_pin_challenges[(expected_tenant_id, prop_id)]
            pin_gen = 1 if live_tup is None else (live_tup[1] + 1)
            signer_ids = tuple(sorted(seen_agents))
            t_pairs[contract.pair_id] = (contract, pin_gen, signer_ids, claims.token_id)
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="SPECULATIVE_PAIR_PINNED",
                details={
                    "contract_sha256": c_sha,
                    "draft_model_id": contract.draft_model_id,
                    "draft_weights_sha256": contract.draft_weights_sha256,
                    "max_draft_lookahead_k": contract.max_draft_lookahead_k,
                    "max_rejection_slack_bps": contract.max_rejection_slack_bps,
                    "pair_id": contract.pair_id,
                    "pin_generation": pin_gen,
                    "shamir_break_glass_used": live_needs_bg,
                    "signer_agents": list(signer_ids),
                    "target_model_id": contract.target_model_id,
                    "target_weights_sha256": contract.target_weights_sha256,
                },
            )
        return pin_gen

    def _verify_specrec1_receipt(
        self,
        *,
        signed_speculative_receipt: str,
        contract: PinnedSpeculativePairContract,
        expected_prompt_sha256: str,
        expected_tool_name: str,
        expected_args_sha256: str,
        expected_steps_merkle_root: str,
        expected_step_count: int,
        expected_total_drafted: int,
        expected_total_accepted: int,
    ) -> None:
        parts = signed_speculative_receipt.split(".")
        if len(parts) != 3 or parts[0] != "specrec1":
            raise SpeculativeDecodingProofError("Malformed specrec1 receipt envelope.")
        b64_hdr, b64_mac = parts[1], parts[2]
        raw_hdr = _canonical_b64url_decode(b64_hdr, "specrec1.header")
        raw_mac = _canonical_b64url_decode(b64_mac, "specrec1.mac")
        if len(raw_mac) != 64:
            raise SpeculativeDecodingProofError("Invalid HMAC-SHA512 length in specrec1 receipt.")

        subkey = _derive_speculative_subkey(
            speculative_hardware_secret_512=self._hw_secret,
            tenant_id=contract.tenant_id,
            pair_id_lower=contract.pair_id,
        )
        expected_mac = hmac.new(subkey, f"specrec1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        if not hmac.compare_digest(raw_mac, expected_mac):
            raise SpeculativeDecodingProofError("specrec1 hardware verifier signature mismatch.")

        try:
            hdr_txt = raw_hdr.decode("utf-8")
            _precheck_json_nesting_depth(hdr_txt, 8)
            hdr = json.loads(hdr_txt, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise SpeculativeDecodingProofError(f"Invalid specrec1 JSON header: {exc}") from exc

        if not isinstance(hdr, dict) or frozenset(hdr.keys()) != _EXPECTED_SPECREC1_HEADER_KEYS:
            raise SpeculativeDecodingProofError("Unexpected schema keys in specrec1 receipt header.")
        if (
            not _is_strict_int(hdr.get("v"))
            or hdr.get("v") != 1
            or hdr.get("alg") != "HKDF-HMAC-SHA512"
            or hdr.get("tenant_id") != contract.tenant_id
            or hdr.get("pair_id") != contract.pair_id
            or hdr.get("draft_model_id") != contract.draft_model_id
            or hdr.get("target_model_id") != contract.target_model_id
        ):
            raise SpeculativeDecodingProofError("specrec1 pair/model/tenant header mismatch.")
        if (
            hdr.get("draft_tokenizer_sha256") != contract.shared_tokenizer_sha256
            or hdr.get("target_tokenizer_sha256") != contract.shared_tokenizer_sha256
        ):
            self._containment.record_tenant_anomaly(
                contract.tenant_id, f"SpeculativeTokenizerMismatch:{contract.pair_id}"
            )
            raise SpeculativeSideChannelOrSpongeError(
                "Cross-tokenizer draft-vs-target vocabulary mismatch blocked in specrec1 receipt!"
            )
        if (
            hdr.get("draft_weights_sha256") != contract.draft_weights_sha256
            or hdr.get("target_weights_sha256") != contract.target_weights_sha256
        ):
            raise SpeculativeDecodingProofError("specrec1 draft or target checkpoint weights SHA-256 mismatch.")
        if (
            hdr.get("prompt_sha256") != expected_prompt_sha256
            or hdr.get("proposed_tool_name") != expected_tool_name
            or hdr.get("proposed_args_sha256") != expected_args_sha256
            or hdr.get("draft_steps_merkle_root") != expected_steps_merkle_root
        ):
            raise SpeculativeDecodingProofError(
                "specrec1 prompt_sha256, tool_name, arguments, or draft_steps_merkle_root mismatch!"
            )
        if (
            not _is_strict_int(hdr.get("step_count"))
            or hdr.get("step_count") != expected_step_count
            or not _is_strict_int(hdr.get("total_drafted_tokens"))
            or hdr.get("total_drafted_tokens") != expected_total_drafted
            or not _is_strict_int(hdr.get("total_accepted_tokens"))
            or hdr.get("total_accepted_tokens") != expected_total_accepted
        ):
            raise SpeculativeDecodingProofError("specrec1 step/token count mismatch.")

        exec_ms = hdr.get("executed_at_ms")
        nonce = hdr.get("receipt_nonce")
        if not _is_strict_int(exec_ms) or exec_ms < 0:
            raise SpeculativeDecodingProofError("Invalid executed_at_ms in specrec1 receipt.")
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 96) or not _B64URL_RE.match(nonce):
            raise SpeculativeDecodingProofError("Invalid receipt_nonce in specrec1 receipt.")

        with self._lock:
            now_ms = self._now_ms_locked()
            if exec_ms > now_ms or (now_ms - exec_ms) > self._max_receipt_age_ms:
                raise SpeculativeDecodingProofError("specrec1 receipt expired or future-dated.")
            if contract.tenant_id not in self._used_receipt_nonces and len(self._used_receipt_nonces) >= MAX_TRACKED_TENANTS:
                raise SpeculativeDecodingProofError("Maximum tracked tenants reached in specrec1 nonce cache.")
            t_nonces = self._used_receipt_nonces.setdefault(contract.tenant_id, {})
            stale = [n for n, exp in t_nonces.items() if exp < now_ms]
            for n in stale:
                del t_nonces[n]
            if nonce in t_nonces:
                raise SpeculativeDecodingProofError("Replayed specrec1 receipt_nonce rejected.")
            if len(t_nonces) >= MAX_USED_RECEIPT_NONCES_PER_TENANT:
                raise SpeculativeDecodingProofError("Unexpired specrec1 receipt_nonce cache saturated; failing closed.")
            t_nonces[nonce] = now_ms + self._max_receipt_age_ms

    def verify_speculative_decoding_and_mint_proof(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        pair_id: str,
        session_id: str,
        tool_name: str,
        tool_is_mutating: bool,
        proposed_arguments: Mapping[str, object],
        prompt_sha256: str,
        steps: Sequence[SpeculativeVerificationStep],
        signed_speculative_receipt: str,
    ) -> VerifiedSpeculativeDecodingOutcome:
        """Verify `specrec1` hardware receipt, zero-float rejection sampling, padding, and sponge efficiency."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_id(pair_id, "pair_id")
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        if not isinstance(tool_is_mutating, bool):
            raise TypeError("tool_is_mutating must be a bool.")
        _validate_hex64(prompt_sha256, "prompt_sha256")
        if not isinstance(signed_speculative_receipt, str) or not signed_speculative_receipt:
            raise SpeculativeDecodingProofError("signed_speculative_receipt must be a non-empty string.")
        if (
            not isinstance(steps, Sequence)
            or isinstance(steps, (str, bytes))
            or not (1 <= len(steps) <= MAX_SPECULATIVE_STEPS)
        ):
            raise ValueError(f"steps must contain 1..{MAX_SPECULATIVE_STEPS} SpeculativeVerificationStep entries.")
        for s in steps:
            if not isinstance(s, SpeculativeVerificationStep):
                raise TypeError("Each entry in steps must be a SpeculativeVerificationStep.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="speculative_decoding:verify",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=75) as settle:
            settle(75)

        pair_low = pair_id.lower()
        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            tup = self._pairs_by_tenant.get(expected_tenant_id, {}).get(pair_low)
            if tup is None:
                raise SpeculativeDecodingError(f"Unknown speculative decoding pair '{pair_id}'.")
            contract, pin_gen, signer_ids, pinned_by_tok = tup

        if any(self._identity.is_agent_revoked(aid) for aid in signer_ids) or self._policy.is_token_revoked(pinned_by_tok):
            raise SpeculativeDecodingError(
                "Co-signing verifier/redteam agent or admin token backing speculative pair pin has been revoked."
            )
        if tool_is_mutating and not contract.allow_mutating_tools:
            raise SloppyDraftAcceptanceBlockedError(
                f"Speculative pair '{pair_low}' is restricted to read-only tools (allow_mutating_tools=False)."
            )

        args_sha = _canonical_json_sha256(proposed_arguments)
        arg_strs = _collect_arg_strings(proposed_arguments)
        _scan_items(
            (claims.subject, pair_low, session_id, tool_name, *arg_strs),
            registered_secrets=secrets_snap,
            context_label=f"SpeculativeVerify:{pair_low}",
        )

        # Verify contiguous step indices, lookahead bound, constant-K side-channel pad, and exact rejection sampling!
        eff_slack_bps = 0 if tool_is_mutating else contract.max_rejection_slack_bps
        tot_drafted = 0
        tot_accepted = 0
        for expected_idx, st in enumerate(steps):
            if st.step_index != expected_idx:
                raise SpeculativeSideChannelOrSpongeError(
                    f"Non-contiguous speculative step_index {st.step_index} (expected {expected_idx})."
                )
            if st.drafted_count > contract.max_draft_lookahead_k:
                raise SpeculativeSideChannelOrSpongeError(
                    f"Step {expected_idx} drafted_count {st.drafted_count} exceeds pinned max_draft_lookahead_k "
                    f"{contract.max_draft_lookahead_k}."
                )
            if contract.require_constant_k_timing_pad and not st.pad_to_constant_k_applied:
                self._containment.record_tenant_anomaly(expected_tenant_id, f"SpeculativeTimingPadMissing:{pair_low}")
                raise SpeculativeSideChannelOrSpongeError(
                    f"Step {expected_idx} omitted constant-K timing pad (Whispering-Drafts prefix side-channel blocked)!"
                )
            if st.accepted_count > 0:
                # Exact Leviathan-Kalmanovitch-Matias rejection condition in pure zero-float integer arithmetic:
                # u <= (p(x) / q(x)) + slack  <==>  u_bps * q_bps <= p_bps * 10_000 + eff_slack_bps * q_bps
                lhs = st.worst_accepted_rand_bps * st.worst_accepted_draft_prob_bps
                rhs = (st.worst_accepted_target_prob_bps * BPS_DENOMINATOR) + (
                    eff_slack_bps * st.worst_accepted_draft_prob_bps
                )
                if lhs > rhs:
                    self._containment.record_tenant_anomaly(expected_tenant_id, f"SloppyDraftAcceptance:{pair_low}")
                    raise SloppyDraftAcceptanceBlockedError(
                        f"Step {expected_idx} accepted draft token violating zero-float rejection sampling "
                        f"(rand={st.worst_accepted_rand_bps} bps, q={st.worst_accepted_draft_prob_bps} bps, "
                        f"p={st.worst_accepted_target_prob_bps} bps, slack={eff_slack_bps} bps)!"
                    )
            tot_drafted += st.drafted_count
            tot_accepted += st.accepted_count

        # Sponge-loop GPU amplification check (`accepted / drafted >= min_acceptance_efficiency_bps / 10_000`)
        if (tot_accepted * BPS_DENOMINATOR) < (tot_drafted * contract.min_acceptance_efficiency_bps):
            self._containment.record_tenant_anomaly(expected_tenant_id, f"SpeculativeSpongeLoop:{pair_low}")
            raise SpeculativeSideChannelOrSpongeError(
                f"Speculative draft acceptance efficiency ({tot_accepted}/{tot_drafted} tokens) fell below "
                f"{contract.min_acceptance_efficiency_bps} bps floor — blocking sponge rejection-loop GPU amplification!"
            )

        steps_root = compute_rfc6962_merkle_root(tuple(compute_speculative_step_leaf_hash(s) for s in steps))
        self._verify_specrec1_receipt(
            signed_speculative_receipt=signed_speculative_receipt,
            contract=contract,
            expected_prompt_sha256=prompt_sha256,
            expected_tool_name=tool_name,
            expected_args_sha256=args_sha,
            expected_steps_merkle_root=steps_root,
            expected_step_count=len(steps),
            expected_total_drafted=tot_drafted,
            expected_total_accepted=tot_accepted,
        )

        efficiency_bps = (tot_accepted * BPS_DENOMINATOR) // tot_drafted
        max_step_drafted = max(st.drafted_count for st in steps)
        pad_verified = all(st.pad_to_constant_k_applied for st in steps)
        with self._lock:
            now_ms = self._now_ms_locked()
            epoch_snap = self._speculative_epoch
            entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="SPECULATIVE_DECODING_VERIFIED",
                details={
                    "acceptance_efficiency_bps": efficiency_bps,
                    "arguments_sha256": args_sha,
                    "constant_k_pad_verified": pad_verified,
                    "draft_model_id": contract.draft_model_id,
                    "draft_steps_merkle_root": steps_root,
                    "draft_weights_sha256": contract.draft_weights_sha256,
                    "effective_slack_bps": eff_slack_bps,
                    "max_step_drafted_tokens": max_step_drafted,
                    "pair_id": contract.pair_id,
                    "pin_generation": pin_gen,
                    "prompt_sha256": prompt_sha256,
                    "session_id": session_id,
                    "shared_tokenizer_sha256": contract.shared_tokenizer_sha256,
                    "step_count": len(steps),
                    "target_model_id": contract.target_model_id,
                    "target_weights_sha256": contract.target_weights_sha256,
                    "tool_is_mutating": tool_is_mutating,
                    "tool_name": tool_name,
                    "total_accepted_tokens": tot_accepted,
                    "total_drafted_tokens": tot_drafted,
                },
            )
            proof_payload = {
                "acceptance_efficiency_bps": efficiency_bps,
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "arguments_sha256": args_sha,
                "audit_entry_hash": entry.entry_hash,
                "audit_seq": entry.seq,
                "constant_k_pad_verified": pad_verified,
                "draft_model_id": contract.draft_model_id,
                "draft_steps_merkle_root": steps_root,
                "draft_weights_sha256": contract.draft_weights_sha256,
                "effective_slack_bps": eff_slack_bps,
                "issued_at_ms": now_ms,
                "max_step_drafted_tokens": max_step_drafted,
                "pair_id": contract.pair_id,
                "pin_generation": pin_gen,
                "prompt_sha256": prompt_sha256,
                "session_id": session_id,
                "shared_tokenizer_sha256": contract.shared_tokenizer_sha256,
                "speculative_epoch": epoch_snap,
                "step_count": len(steps),
                "target_model_id": contract.target_model_id,
                "target_weights_sha256": contract.target_weights_sha256,
                "tenant_id": expected_tenant_id,
                "tool_is_mutating": tool_is_mutating,
                "tool_name": tool_name,
                "total_accepted_tokens": tot_accepted,
                "total_drafted_tokens": tot_drafted,
            }
            raw_proof = json.dumps(proof_payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            sealed_proof = self._keyring.seal(purpose=SPECULATIVE_DECODING_PROOF_PURPOSE, payload=raw_proof)

        return VerifiedSpeculativeDecodingOutcome(
            tenant_id=expected_tenant_id,
            pair_id=contract.pair_id,
            draft_model_id=contract.draft_model_id,
            target_model_id=contract.target_model_id,
            target_weights_sha256=contract.target_weights_sha256,
            shared_tokenizer_sha256=contract.shared_tokenizer_sha256,
            pin_generation=pin_gen,
            step_count=len(steps),
            total_drafted_tokens=tot_drafted,
            total_accepted_tokens=tot_accepted,
            acceptance_efficiency_bps=efficiency_bps,
            draft_steps_merkle_root=steps_root,
            audit_seq=entry.seq,
            sealed_speculative_decoding_proof=sealed_proof,
        )

    def verify_speculative_decoding_proof(
        self,
        *,
        sealed_speculative_decoding_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        tool_is_mutating: bool = False,
        expected_pair_id: str | None = None,
        expected_target_model_id: str | None = None,
        expected_target_weights_sha256: str | None = None,
        expected_prompt_sha256: str | None = None,
        expected_arguments: Mapping[str, object] | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `guards:speculative-decoding-v1` proof."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if not isinstance(tool_is_mutating, bool):
            raise TypeError("tool_is_mutating must be a bool.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if not isinstance(sealed_speculative_decoding_proof, str) or not sealed_speculative_decoding_proof:
            raise SpeculativeDecodingProofError("sealed_speculative_decoding_proof must be a non-empty string.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_speculative_decoding_proof,
                expected_purpose=SPECULATIVE_DECODING_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SpeculativeDecodingProofError(f"Failed to authenticate speculative decoding proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise SpeculativeDecodingProofError("Decoded speculative decoding proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise SpeculativeDecodingProofError("Speculative decoding proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise SpeculativeDecodingProofError("Speculative decoding proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise SpeculativeDecodingProofError("Speculative decoding proof tool_name mismatch.")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise SpeculativeDecodingProofError("Speculative decoding proof actor_subject mismatch.")

        pair_low = str(doc.get("pair_id", "")).lower()
        target_low = str(doc.get("target_model_id", "")).lower()
        if expected_pair_id is not None and pair_low != expected_pair_id.lower():
            raise SpeculativeDecodingProofError("Speculative decoding proof pair_id mismatch.")
        if expected_target_model_id is not None and target_low != expected_target_model_id.lower():
            raise SpeculativeDecodingProofError("Speculative decoding proof target_model_id mismatch.")
        if expected_target_weights_sha256 is not None and doc.get("target_weights_sha256") != expected_target_weights_sha256:
            raise SpeculativeDecodingProofError("Speculative decoding proof target_weights_sha256 mismatch!")
        if expected_prompt_sha256 is not None and doc.get("prompt_sha256") != expected_prompt_sha256:
            raise SpeculativeDecodingProofError("Speculative decoding proof prompt_sha256 mismatch!")
        if expected_arguments is not None:
            exp_args_sha = _canonical_json_sha256(expected_arguments)
            if doc.get("arguments_sha256") != exp_args_sha:
                raise SpeculativeDecodingProofError("Speculative decoding proof arguments_sha256 mismatch!")

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise SpeculativeDecodingProofError("Actor token backing speculative decoding proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("speculative_epoch")
        pin_gen = doc.get("pin_generation")
        eff_bps = doc.get("acceptance_efficiency_bps")
        slack_v = doc.get("effective_slack_bps")
        max_step_drafted_v = doc.get("max_step_drafted_tokens")
        if not all(
            _is_strict_int(x)
            for x in (audit_seq, issued_ms, proof_epoch, pin_gen, eff_bps, slack_v, max_step_drafted_v)
        ):
            raise SpeculativeDecodingProofError("Corrupt integer fields in speculative decoding proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(pin_gen, int) and isinstance(eff_bps, int) and isinstance(slack_v, int)
        assert isinstance(max_step_drafted_v, int)
        if audit_seq <= 0 or issued_ms < 0 or proof_epoch <= 0 or pin_gen <= 0 or max_step_drafted_v <= 0:
            raise SpeculativeDecodingProofError("Invalid sequence/timestamp/epoch in speculative decoding proof.")
        if tool_is_mutating and (doc.get("tool_is_mutating") is not True or slack_v != 0):
            raise SpeculativeDecodingProofError(
                "Read-only or non-zero-slack speculative decoding proof cannot authorize a mutating tool!"
            )

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise SpeculativeDecodingProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise SpeculativeDecodingProofError("Speculative decoding proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "SPECULATIVE_DECODING_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise SpeculativeDecodingProofError("Speculative decoding proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise SpeculativeDecodingProofError(f"Corrupt ledger details for speculative decoding proof: {exc}") from exc
        for chk_fld in (
            "acceptance_efficiency_bps",
            "arguments_sha256",
            "constant_k_pad_verified",
            "draft_model_id",
            "draft_steps_merkle_root",
            "draft_weights_sha256",
            "effective_slack_bps",
            "max_step_drafted_tokens",
            "pair_id",
            "pin_generation",
            "prompt_sha256",
            "session_id",
            "shared_tokenizer_sha256",
            "step_count",
            "target_model_id",
            "target_weights_sha256",
            "tool_is_mutating",
            "tool_name",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise SpeculativeDecodingProofError(f"Speculative decoding proof '{chk_fld}' mismatch against ledger.")

        with self._lock:
            now_ms = self._now_ms_locked()
            secrets_snap = tuple(self._registered_secrets)
            if not (self._min_valid_speculative_epoch <= proof_epoch <= self._speculative_epoch):
                raise SpeculativeDecodingProofError("Speculative decoding proof invalidated by epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise SpeculativeDecodingProofError("Speculative decoding proof expired or future-dated.")

            live_tup = self._pairs_by_tenant.get(expected_tenant_id, {}).get(pair_low)
            if live_tup is None:
                raise SpeculativeDecodingProofError("Live PinnedSpeculativePairContract missing for proof.")
            live_contract, _, signer_ids, pinned_by_tok = live_tup

        if any(self._identity.is_agent_revoked(aid) for aid in signer_ids) or self._policy.is_token_revoked(pinned_by_tok):
            raise SpeculativeDecodingProofError(
                "Co-signing verifier/redteam agent or admin token backing speculative pair pin has been revoked."
            )
        if (
            live_contract.draft_model_id != doc.get("draft_model_id")
            or live_contract.draft_weights_sha256 != doc.get("draft_weights_sha256")
            or live_contract.target_model_id != target_low
            or live_contract.target_weights_sha256 != doc.get("target_weights_sha256")
            or live_contract.shared_tokenizer_sha256 != doc.get("shared_tokenizer_sha256")
        ):
            raise SpeculativeDecodingProofError("Live speculative pair checkpoint/tokenizer re-pinned since proof issuance.")
        if tool_is_mutating and not live_contract.allow_mutating_tools:
            raise SpeculativeDecodingProofError("Live speculative pair disallows mutating tools.")
        if (
            eff_bps < live_contract.min_acceptance_efficiency_bps
            or slack_v > live_contract.max_rejection_slack_bps
            or max_step_drafted_v > live_contract.max_draft_lookahead_k
        ):
            raise SpeculativeDecodingProofError("Proof metrics breach live tightened speculative pair contract.")
        if live_contract.require_constant_k_timing_pad and doc.get("constant_k_pad_verified") is not True:
            raise SpeculativeDecodingProofError("Live speculative pair tightened require_constant_k_timing_pad=True.")

        try:
            extra_arg_strs = _collect_arg_strings(expected_arguments) if expected_arguments is not None else ()
            _scan_items(
                (expected_actor_subject, pair_low, expected_session_id, expected_tool_name, *extra_arg_strs),
                registered_secrets=secrets_snap,
                context_label=f"SpeculativeProofLive:{pair_low}",
            )
        except SpeculativeDecodingError as exc:
            if isinstance(exc, SpeculativeDecodingProofError):
                raise
            raise SpeculativeDecodingProofError(str(exc)) from exc

        with self._lock:
            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise SpeculativeDecodingProofError(f"Single-use speculative decoding proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise SpeculativeDecodingProofError(f"Single-use speculative decoding proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise SpeculativeDecodingProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise SpeculativeDecodingProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
