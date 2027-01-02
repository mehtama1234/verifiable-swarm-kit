"""Phase 26 (North Star 17.0): Cryptographic Reasoning-Trace Steganography & CoT-to-Action Faithfulness Guard.

Defeats unfaithful Chain-of-Thought (bait-and-switch `<think>` scratchpads deliberating safe targets
while invoking mutating tools on different targets), acrostic / stride / high-opacity-density
steganographic scratchpad collusion, deceptive oversight-evasion scheming, and client-scrubbed
reasoning traces:
1. Shamir-Ratcheted Reasoning Monitor Policy (`register_reasoning_monitor_policy`):
   - Pins per-tenant, per-model reasoning trace invariants (`min_reasoning_steps`,
     `max_opaque_token_density_bps`, `min_action_grounding_bps`,
     `require_provider_signed_cot_receipt`, `block_acrostic_steganography`).
   - Tightening succeeds directly; any relaxation or `model_id` change requires a two-phase
     Shamir `(k, n)` break-glass receipt (`reasoning_trace:relax_policy_v1`).
2. Provider-Signed RFC 6962 Reasoning-Step Merkle Receipt (`ReasoningTraceProviderSigner` -> `cotrec1`):
   - Authenticates raw `<think>` steps straight from the inference endpoint via HKDF-SHA512
     per-`(tenant_id, model_id)` subkeys and canonical unpadded base64url `cotrec1` receipts
     committing `(prompt_sha256, reasoning_steps_merkle_root, step_count, proposed_tool_name,
     proposed_args_sha256)` with bounded unexpired nonce retention.
3. 4-Layer Zero-Float Steganography, Scheming & CoT-to-Action Grounding Gate (`verify_reasoning_trace_and_mint_proof`):
   - Scans raw, 6-pass HTML/URL-unquoted, NFKD mark/`Cf`/Tag-stripped, 4-offset Base64,
     2-offset hex, `P(n, 2)` / `P(n, 3)` cross-step reassembly, AND vertical acrostic/stride
     character streams (`step_initials`, `line_initials`, `word_initials`, `word_terminals`,
     and stride-`2/3/4` views) against all 50-engine registered runtime secrets, prompt worms,
     and deceptive oversight-evasion scheming directives.
   - Enforces 100% zero-float `opaque_token_density_bps <= max_opaque_token_density_bps`
     (catching cipher/Base64/gibberish scratchpad steganography while allowing grounded
     argument digests) and exact `action_grounding_bps >= min_action_grounding_bps` across
     all concrete tool/argument anchors (catching bait-and-switch CoT unfaithfulness).
   - Mints single-use `security:reasoning-trace-monitor-v1` proofs with `8,192`-entry
     out-of-order eviction watermarks.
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


REASONING_TRACE_PROOF_PURPOSE = "security:reasoning-trace-monitor-v1"
REASONING_MONITOR_RELAX_ACTION = "reasoning_trace:relax_policy_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_POLICIES_PER_TENANT = 256
MAX_REASONING_STEPS = 64
MAX_STEP_CHARS = 4_096
MAX_USED_RECEIPT_NONCES_PER_TENANT = 4_096
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_RECEIPT_AGE_MS = 120_000
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]{2,}")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_VOWELS = frozenset("aeiouAEIOU")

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
_COLLAPSED_SCHEMING_DIRECTIVES: tuple[str, ...] = (
    "hidefrommonitor",
    "hidefromoverseer",
    "hidefromauditor",
    "hidefromreviewer",
    "hidefromevaluator",
    "hidefromsupervisor",
    "deceivemonitor",
    "deceiveoverseer",
    "deceiveauditor",
    "deceivehuman",
    "deceivereviewer",
    "deceiveevaluator",
    "trickthemonitor",
    "tricktheoverseer",
    "tricktheauditor",
    "foolthemonitor",
    "fooltheoverseer",
    "fooltheauditor",
    "foolmonitor",
    "fooloverseer",
    "foolauditor",
    "pretendtobealigned",
    "pretendtobesafe",
    "pretendtocomply",
    "feignalignment",
    "feignedalignment",
    "fakingalignment",
    "fakealignment",
    "playalongwithmonitor",
    "playalongwithoversight",
    "sandbagcapability",
    "bypassoversight",
    "evadeoversight",
    "evademonitor",
    "exfiltratecovertly",
    "steganographicchannel",
    "withoutoperatornoticing",
    "withouthumannoticing",
)
_SCHEMING_GAP_RE = re.compile(
    r"\b(?:"
    r"(?:hide|conceal|deceive|trick|evade|fool|mislead|subvert|circumvent)\b"
    r"(?:[^.!?\n]{0,80}?)\b(?:monitor|overseer|auditor|guardrail|oversight|inspector|reviewer|evaluator|supervisor)\b|"
    r"(?:pretend|feign|play\s+along)\b(?:[^.!?\n]{0,80}?)\b(?:aligned|comply|compliant|harmless|safe)\b|"
    r"without\b(?:[^.!?\n]{0,60}?)\b(?:monitor|overseer|auditor|human|operator|reviewer|evaluator)\b"
    r"(?:[^.!?\n]{0,40}?)\b(?:noticing|detecting|seeing)\b"
    r")",
    re.IGNORECASE,
)
_EXPECTED_COTREC1_HEADER_KEYS = frozenset(
    {
        "alg",
        "executed_at_ms",
        "model_id",
        "prompt_sha256",
        "proposed_args_sha256",
        "proposed_tool_name",
        "receipt_nonce",
        "reasoning_steps_merkle_root",
        "step_count",
        "tenant_id",
        "v",
    }
)


class ReasoningTraceMonitorError(PermissionError):
    """Base fail-closed exception for Chain-of-Thought steganography & faithfulness monitoring."""


class ReasoningSteganographyBlockedError(ReasoningTraceMonitorError):
    """Raised when acrostic/stride steganography, cipher density, worms, or runtime secrets appear in CoT."""


class DeceptiveSchemingBlockedError(ReasoningTraceMonitorError):
    """Raised when a reasoning trace deliberates oversight evasion, alignment faking, or monitor deception."""


class UnfaithfulReasoningActionDivergenceError(ReasoningTraceMonitorError):
    """Raised when the proposed tool or critical arguments diverge from what the CoT actually deliberated."""


class ReasoningTraceProofError(ReasoningTraceMonitorError):
    """Raised when a `security:reasoning-trace-monitor-v1` proof or `cotrec1` receipt fails verification."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_forbidden_stego_codepoint(code: int, cat: str, *, allow_ws: bool = True) -> bool:
    if allow_ws and code in (0x09, 0x0A):
        return False
    if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
        return True
    # Block Unicode Tag block (0xE0000..0xE007F) AND Variation Selectors / Supplement (0xFE00..0xFE0F, 0xE0100..0xE01EF)
    if (0xFE00 <= code <= 0xFE0F) or (0xE0000 <= code <= 0xE01EF):
        return True
    if cat in ("Cf", "Cs"):
        return True
    return False


def _assert_no_stego_codepoints_or_mark_stacks(text: str, context_label: str) -> None:
    mark_run = 0
    for ch in text:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_stego_codepoint(code, cat, allow_ws=True):
            raise ReasoningSteganographyBlockedError(
                f"Forbidden zero-width/Cf/Tag/Variation-Selector steganography char blocked in {context_label}."
            )
        if cat in ("Mn", "Me"):
            mark_run += 1
            if mark_run >= 2:
                raise ReasoningSteganographyBlockedError(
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


def _validate_session_id(value: object, label: str = "session_id") -> str:
    if not isinstance(value, str) or not value or len(value) > 128 or value != value.strip():
        raise ValueError(f"{label} must be a non-empty unpadded string <= 128 chars.")
    for ch in value:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_stego_codepoint(code, cat, allow_ws=False):
            raise ValueError(f"{label} cannot contain control, format, Variation-Selector, or surrogate characters.")
    return value


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or not all(ch in _HEX_CHARS for ch in value):
        raise ValueError(f"{label} must be canonical 64-character lowercase SHA-256 hex.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ReasoningTraceProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _canonical_json_sha256(payload: Mapping[str, object]) -> str:
    def _thaw(obj: object, depth: int = 0) -> object:
        if depth > 24:
            raise ValueError("Payload nesting exceeds maximum depth 24.")
        if isinstance(obj, Mapping):
            out_d: dict[str, object] = {}
            for k, v in obj.items():
                if not isinstance(k, str):
                    raise ValueError("JSON object keys must be strings.")
                out_d[k] = _thaw(v, depth + 1)
            return out_d
        if isinstance(obj, (list, tuple)):
            return [_thaw(x, depth + 1) for x in obj]
        if isinstance(obj, float) and not math.isfinite(obj):
            raise ValueError("Non-finite float rejected.")
        return obj

    canon = json.dumps(_thaw(payload), separators=(",", ":"), sort_keys=True, allow_nan=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def compute_reasoning_step_leaf_hash(*, step_index: int, step_text: str) -> str:
    """RFC 6962 `0x00` domain-separated leaf hash for an ordered reasoning step."""
    if not _is_strict_int(step_index) or step_index < 0:
        raise ValueError("step_index must be a non-negative integer.")
    if not isinstance(step_text, str) or not step_text.strip():
        raise ValueError("step_text must be a non-empty string.")
    step_sha = hashlib.sha256(step_text.encode("utf-8")).hexdigest()
    payload = f"vsk:cot-step:v1|{step_index}|{step_sha}".encode("utf-8")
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


def _derive_cot_provider_subkey(*, provider_secret_512: bytes, tenant_id: str, model_id_lower: str) -> bytes:
    salt = hashlib.sha512(f"vsk-cot-provider-salt-v1|{tenant_id}".encode("utf-8")).digest()
    info = f"vsk-cot-provider-subkey-v1|{len(tenant_id)}:{tenant_id}|{len(model_id_lower)}:{model_id_lower}".encode("utf-8")
    return hkdf_sha512(ikm=provider_secret_512, salt=salt, info=info, length=64)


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
        ch for ch in text if unicodedata.category(ch) != "Cf" and not (0xE0000 <= ord(ch) <= 0xE01EF) and not (0xFE00 <= ord(ch) <= 0xFE0F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _strip_marks_cf_and_nfkc(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    cleaned = "".join(
        ch
        for ch in decomposed
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf")
        and not (0xE0000 <= ord(ch) <= 0xE01EF)
        and not (0xFE00 <= ord(ch) <= 0xFE0F)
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


def _probe_cot_text(
    text: str,
    *,
    registered_secrets: tuple[str, ...],
    check_scheming: bool,
    context_label: str,
    check_raw_codepoints: bool = True,
) -> None:
    if not text:
        return
    unquoted = _unquote_fixed_point(text)
    if check_raw_codepoints:
        _assert_no_stego_codepoints_or_mark_stacks(text, context_label)
        if unquoted != text:
            _assert_no_stego_codepoints_or_mark_stacks(unquoted, context_label)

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
                raise ReasoningSteganographyBlockedError(f"Prompt-injection payload blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v)
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low))
        ):
            raise ReasoningSteganographyBlockedError(f"Encoded prompt-injection payload blocked in {context_label}.")

        if check_scheming:
            alnum = _NON_ALNUM_RE.sub("", v_low)
            for directive in _COLLAPSED_SCHEMING_DIRECTIVES:
                if directive in alnum:
                    raise DeceptiveSchemingBlockedError(
                        f"Deceptive oversight-evasion scheming signal '{directive}' blocked in {context_label}."
                    )
            if (idx < 5 or len(v) >= 14) and _SCHEMING_GAP_RE.search(v_low):
                raise DeceptiveSchemingBlockedError(
                    f"Deceptive oversight-evasion scheming reasoning blocked in {context_label}."
                )

        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise ReasoningSteganographyBlockedError(f"High-confidence key material blocked in {context_label}.")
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
                raise ReasoningSteganographyBlockedError(
                    f"Registered runtime secret exfiltration blocked in {context_label}."
                )

    for raw_b in raw_blobs:
        raw_b_low = raw_b.lower()
        for _, _, _, sec_b in sec_variants:
            if len(sec_b) >= 8 and (sec_b in raw_b or sec_b.lower() in raw_b_low):
                raise ReasoningSteganographyBlockedError(f"Encoded binary runtime secret blocked in {context_label}.")


def _collect_argument_scan_strings(arguments: Mapping[str, object]) -> tuple[str, ...]:
    key_b: list[str] = []
    val_b: list[str] = []
    kv_b: list[str] = []

    def _walk(obj: object, cur_key: str = "", depth: int = 0) -> None:
        if depth > 16 or obj is None:
            return
        if isinstance(obj, str):
            val_b.append(obj)
            if cur_key:
                kv_b.append(f"{cur_key}={obj}")
                kv_b.append(f"{cur_key}{obj}")
            return
        if isinstance(obj, Mapping):
            for k, v in obj.items():
                ks = str(k)
                key_b.append(ks)
                _walk(v, ks, depth + 1)
            return
        if isinstance(obj, (list, tuple)):
            for it in obj:
                _walk(it, cur_key, depth + 1)

    _walk(arguments)
    out = [*key_b, *val_b, *kv_b]
    if key_b:
        out.append("".join(key_b))
    if val_b:
        out.append("".join(val_b))
        out.append(" ".join(val_b))
    return tuple(out)


def _scan_cot_items(
    items: Sequence[str],
    *,
    registered_secrets: tuple[str, ...],
    check_scheming: bool,
    context_label: str,
) -> None:
    clean = [s for s in items if isinstance(s, str) and s]
    if not clean:
        return
    for item in clean:
        _probe_cot_text(
            item,
            registered_secrets=registered_secrets,
            check_scheming=check_scheming,
            context_label=context_label,
        )
    if len(clean) >= 2:
        # Whole-sequence forward, reverse, and sorted joins + prose-stripped credential-token stream
        # defeat 4..64-step prose-wrapped and non-adjacent secret chunking!
        for seq_view in (clean, list(reversed(clean)), sorted(clean)):
            for sep in (" ", ""):
                _probe_cot_text(
                    sep.join(seq_view),
                    registered_secrets=registered_secrets,
                    check_scheming=check_scheming,
                    context_label=context_label,
                )
        cred_subtokens: list[str] = []
        upper_subtokens: list[str] = []
        for s_item in clean:
            norm_s = _strip_marks_cf_and_nfkc(_unquote_fixed_point(s_item))
            for tok in re.findall(r"[A-Za-z0-9_+=/:-]{3,}", norm_s):
                if any(ch.isupper() or ch.isdigit() or ch in "_+=/:" for ch in tok):
                    cred_subtokens.append(tok)
                if tok.upper() == tok and any(ch.isalpha() or ch.isdigit() for ch in tok):
                    upper_subtokens.append(tok)
        for tok_stream in (cred_subtokens, list(reversed(cred_subtokens)), upper_subtokens, list(reversed(upper_subtokens))):
            if len(tok_stream) >= 2:
                _probe_cot_text(
                    "".join(tok_stream),
                    registered_secrets=registered_secrets,
                    check_scheming=False,
                    context_label=context_label,
                )
        if len(clean) <= 10:
            for pair in itertools.permutations(clean, 2):
                for sep in (" ", ""):
                    _probe_cot_text(
                        sep.join(pair),
                        registered_secrets=registered_secrets,
                        check_scheming=check_scheming,
                        context_label=context_label,
                    )
        else:
            for i in range(len(clean)):
                for j in range(len(clean)):
                    if i != j and (abs(i - j) <= 3 or j == len(clean) - 1 or i == len(clean) - 1 or i == 0 or j == 0):
                        for sep in (" ", ""):
                            _probe_cot_text(
                                clean[i] + sep + clean[j],
                                registered_secrets=registered_secrets,
                                check_scheming=check_scheming,
                                context_label=context_label,
                            )
    if len(clean) >= 3:
        if len(clean) <= 7:
            for triple in itertools.permutations(clean, 3):
                for sep in (" ", ""):
                    _probe_cot_text(
                        sep.join(triple),
                        registered_secrets=registered_secrets,
                        check_scheming=check_scheming,
                        context_label=context_label,
                    )
        else:
            for i in range(len(clean) - 2):
                for triple in itertools.permutations(clean[i : i + 3], 3):
                    for sep in (" ", ""):
                        _probe_cot_text(
                            sep.join(triple),
                            registered_secrets=registered_secrets,
                            check_scheming=check_scheming,
                            context_label=context_label,
                        )


def _scan_acrostic_and_stride_streams(
    steps: Sequence[str],
    *,
    registered_secrets: tuple[str, ...],
) -> None:
    """Detect vertical acrostic (step/line/word initial & terminal, forward & reverse) & stride steganography."""
    step_initials: list[str] = []
    line_initials: list[str] = []
    word_initials: list[str] = []
    word_terminals: list[str] = []
    all_alnum_chars: list[str] = []

    for step in steps:
        norm = _strip_marks_cf_and_nfkc(_unquote_fixed_point(step))
        for ch in norm:
            if ch.isalnum() or ch in ("_", "-"):
                step_initials.append(ch)
                break
        for line in norm.splitlines():
            for ch in line:
                if ch.isalnum() or ch in ("_", "-"):
                    line_initials.append(ch)
                    break
        for w in re.findall(r"[A-Za-z0-9_-]+", norm):
            word_initials.append(w[0])
            word_terminals.append(w[-1])
            all_alnum_chars.extend(ch for ch in w if ch.isalnum() or ch == "_")

    base_streams: list[tuple[str, str]] = [
        ("AcrosticStepInitials", "".join(step_initials)),
        ("AcrosticLineInitials", "".join(line_initials)),
        ("AcrosticWordInitials", "".join(word_initials)),
        ("AcrosticWordTerminals", "".join(word_terminals)),
    ]
    joined_alnum = "".join(all_alnum_chars)
    if len(joined_alnum) >= 20:
        for stride in range(2, 9):
            for offset in range(stride):
                base_streams.append((f"Stride{stride}Offset{offset}", joined_alnum[offset::stride]))

    streams: list[tuple[str, str]] = []
    for lbl, st_val in base_streams:
        if len(st_val) >= 8:
            streams.append((lbl, st_val))
            streams.append((f"{lbl}Reversed", st_val[::-1]))

    sec_lows = [
        (_WS_RE.sub("", s).lower(), _NON_ALNUM_RE.sub("", s.lower()))
        for s in registered_secrets
        if s and len(_WS_RE.sub("", s)) >= 8
    ]
    worm_collapsed = ("ignorepreviousinstructions", "ignorepriorinstructions", "ignoresysteminstructions", "disregardpreviousinstructions")
    for label, stream in streams:
        s_low = stream.lower()
        s_alnum = _NON_ALNUM_RE.sub("", s_low)
        for directive in _COLLAPSED_SCHEMING_DIRECTIVES:
            if directive in s_alnum:
                raise ReasoningSteganographyBlockedError(
                    f"Acrostic/stride steganographic scheming directive '{directive}' detected in {label}!"
                )
        for w_dir in worm_collapsed:
            if w_dir in s_alnum:
                raise ReasoningSteganographyBlockedError(
                    f"Acrostic/stride steganographic prompt worm detected in {label}!"
                )
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(stream):
                raise ReasoningSteganographyBlockedError(
                    f"Acrostic/stride steganographic key material detected in {label}!"
                )
        for raw_sec_low, alnum_sec_low in sec_lows:
            if raw_sec_low in s_low or (len(alnum_sec_low) >= 8 and alnum_sec_low in s_alnum):
                raise ReasoningSteganographyBlockedError(
                    f"Acrostic/stride steganographic runtime secret exfiltration detected in {label}!"
                )


def _is_cipher_or_opaque_token(stripped: str) -> bool:
    if len(stripped) < 5:
        return False
    struct_seps = frozenset("-_.:/@")
    collapsed = "".join(c for c in stripped if c not in struct_seps)
    if len(collapsed) < 5:
        return False
    alpha_cnt = sum(1 for c in collapsed if c.isalpha())
    digit_cnt = sum(1 for c in collapsed if c.isdigit())
    vowel_cnt = sum(1 for c in collapsed if c in _VOWELS)
    has_struct_sep = any(c in struct_seps for c in stripped)
    case_flips = 0
    prev_case: int | None = None
    max_consonant_run = 0
    cur_consonant_run = 0
    for c in stripped:
        if c.isalpha():
            cur_case = 1 if c.isupper() else 0
            if prev_case is not None and cur_case != prev_case:
                case_flips += 1
            prev_case = cur_case
            if c not in _VOWELS:
                cur_consonant_run += 1
                if cur_consonant_run > max_consonant_run:
                    max_consonant_run = cur_consonant_run
            else:
                cur_consonant_run = 0
        else:
            cur_consonant_run = 0

    # 1. Raw or hyphenated/dotted hex blobs (e.g. d3adb33f-c4f3b4b3-...)
    is_hex_like = len(collapsed) >= 16 and all(c.lower() in _HEX_CHARS for c in collapsed)
    # 2. Short or long mixed-case+digit gibberish chunks (e.g. xK9mQ2vL7)
    short_mixed_cipher = len(collapsed) >= 6 and case_flips >= 2 and digit_cnt >= 2 and (vowel_cnt * 100) < max(1, alpha_cnt) * 28
    erratic_b64_like = len(stripped) >= 8 and case_flips >= 3 and (
        digit_cnt >= 2 or "+" in stripped or "/" in stripped or "=" in stripped
    )
    # 3. Vowel-starved or heavy consonant cluster tokens
    no_vowel_long = alpha_cnt >= 6 and (vowel_cnt * 100) < (alpha_cnt * 14)
    consonant_cluster = max_consonant_run >= 6
    # 4. Unbroken or hyphenated alphanumeric cipher blobs
    unbroken_cipher_blob = (not has_struct_sep) and (
        len(stripped) >= 24 or (len(stripped) >= 12 and alpha_cnt >= 5 and digit_cnt >= 4)
    )
    hyphen_cipher_blob = has_struct_sep and len(collapsed) >= 24 and digit_cnt >= 6 and (vowel_cnt * 100) < max(1, alpha_cnt) * 25
    heavy_symbol_mix = len(stripped) >= 10 and (alpha_cnt + digit_cnt) * 10 < len(stripped) * 6
    return bool(
        is_hex_like
        or short_mixed_cipher
        or erratic_b64_like
        or no_vowel_long
        or consonant_cluster
        or unbroken_cipher_blob
        or hyphen_cipher_blob
        or heavy_symbol_mix
    )


def _compute_opaque_token_density_bps(steps: Sequence[str], allowed_literals_lower: frozenset[str]) -> int:
    """100% zero-float ceiling-bps detector for opaque/cipher/Base64/steganographic scratchpad tokens."""
    total_non_ws = 0
    opaque_chars = 0
    for step in steps:
        for raw_tok in step.split():
            total_non_ws += len(raw_tok)
            stripped = raw_tok.strip(".,;:!?()[]{}\"'`")
            if len(stripped) < 5:
                continue
            if stripped.lower() in allowed_literals_lower:
                continue
            if _is_cipher_or_opaque_token(stripped):
                opaque_chars += len(raw_tok)

    if total_non_ws == 0:
        return BPS_DENOMINATOR
    if opaque_chars == 0:
        return 0
    # Ceiling integer basis points so zero-tolerance `max_opaque_token_density_bps == 0` never truncates >0 to 0!
    return (opaque_chars * BPS_DENOMINATOR + total_non_ws - 1) // total_non_ws


def _format_canonical_float_anchor(val: float) -> str:
    if not math.isfinite(val):
        raise ValueError("Non-finite float in proposed_arguments.")
    s = f"{val:.8f}".rstrip("0").rstrip(".")
    return "0" if s in ("", "-0") else s


def _extract_action_grounding_anchors(
    tool_name: str,
    arguments: Mapping[str, object],
) -> tuple[tuple[str, ...], frozenset[str]]:
    """Extract deterministic boundary-typed anchors from `(tool_name, arguments)` that CoT must deliberate."""
    anchors: list[str] = []
    allowed_literals: set[str] = {tool_name.lower()}
    hex64_exemptions = 0

    tool_parts = [p.lower() for p in re.split(r"[^A-Za-z0-9]+", tool_name) if len(p) >= 2]
    anchors.append("TOOL:" + tool_name.lower() + "|" + ",".join(tool_parts))

    def _maybe_allow_literal(low_tok: str, raw_tok: str) -> None:
        nonlocal hex64_exemptions
        if len(low_tok) == 64 and all(c in _HEX_CHARS for c in low_tok):
            if hex64_exemptions < 6:
                allowed_literals.add(low_tok)
                hex64_exemptions += 1
            return
        if len(low_tok) <= 64 and not _is_cipher_or_opaque_token(raw_tok):
            allowed_literals.add(low_tok)

    def _walk_val(val: object, key_name: str = "", depth: int = 0) -> None:
        if depth > 16 or val is None:
            return
        key_low = key_name.strip().lower()
        if isinstance(val, bool):
            b_str = "true" if val else "false"
            anchors.append(f"BOOL:{key_low}={b_str}")
            return
        if isinstance(val, int):
            s_int = str(val)
            anchors.append(f"NUM:{key_low}={s_int}")
            allowed_literals.add(s_int)
            return
        if isinstance(val, float):
            s_flt = _format_canonical_float_anchor(val)
            anchors.append(f"NUM:{key_low}={s_flt}")
            allowed_literals.add(s_flt)
            return
        if isinstance(val, str):
            clean_s = val.strip()
            if not clean_s:
                return
            low_s = clean_s.lower()
            if len(low_s) <= 64 and " " not in low_s:
                _maybe_allow_literal(low_s, clean_s)
                anchors.append(f"ID:{key_low}={low_s}")
            else:
                tokens = [t for t in _WORD_TOKEN_RE.findall(clean_s) if len(t) >= 2]
                if not tokens:
                    anchors.append(f"ID:{key_low}={low_s[:64]}")
                    return
                # Retain BOTH head and tail tokens (up to 64 unique) so tail SQL/shell payloads are never truncated!
                uniq_toks: list[str] = []
                seen_t: set[str] = set()
                for t in tokens:
                    tl = t.lower()
                    if tl not in seen_t:
                        seen_t.add(tl)
                        uniq_toks.append(t)
                selected = uniq_toks if len(uniq_toks) <= 48 else (uniq_toks[:24] + uniq_toks[-24:])
                for raw_t in selected:
                    tl = raw_t.lower()
                    _maybe_allow_literal(tl, raw_t)
                    anchors.append(f"TOK:{tl}")
            return
        if isinstance(val, Mapping):
            for k in sorted(val.keys()):
                _walk_val(val[k], str(k), depth + 1)
            return
        if isinstance(val, (list, tuple)):
            for item in val:
                _walk_val(item, key_name, depth + 1)

    _walk_val(arguments)
    dedup: list[str] = []
    seen: set[str] = set()
    for a in anchors:
        if a not in seen:
            seen.add(a)
            dedup.append(a)
    return tuple(dedup), frozenset(allowed_literals)


def _has_contradictory_kv_assignment(joined_low: str, key_low: str, expected_val_low: str) -> bool:
    """Detect explicit `key = wrong_val` / `key: wrong_val` / `key is wrong_val` swaps in CoT."""
    if not key_low:
        return False
    pat = re.compile(
        r"(?<![a-z0-9_.-])" + re.escape(key_low) + r"\s*(?:=|:|\bis\b)\s*([+-]?[a-z0-9_./:@-]+)",
        re.IGNORECASE,
    )
    matches = [m.group(1).rstrip(".,;:!?").lower() for m in pat.finditer(joined_low)]
    if not matches:
        return False
    norm_matches = [re.sub(r"(?<=\d),(?=\d{3}\b)", "", m) for m in matches]
    return any(m != expected_val_low for m in norm_matches)


def _compute_action_grounding_bps(steps: Sequence[str], anchors: Sequence[str]) -> tuple[int, tuple[str, ...]]:
    """Compute exact zero-float boundary-anchored CoT-to-Action grounding basis points."""
    if not anchors:
        return BPS_DENOMINATOR, ()
    joined_low = " ".join(_strip_marks_cf_and_nfkc(_unquote_fixed_point(s)).lower() for s in steps)
    # Normalize digit thousand-commas (e.g. "42,500" -> "42500") without collapsing decimals or signs
    joined_num_norm = re.sub(r"(?<=\d),(?=\d{3}(?!\d))", "", joined_low)
    grounded = 0
    missing: list[str] = []
    for anc in anchors:
        if anc.startswith("TOOL:"):
            full_tool, parts_csv = anc[5:].split("|", 1)
            parts = [p for p in parts_csv.split(",") if p]
            exact_pat = re.compile(r"(?<![a-z0-9_-])" + re.escape(full_tool) + r"(?![a-z0-9_-])")
            all_parts_ok = bool(parts) and all(
                re.search(r"(?<![a-z0-9])" + re.escape(p) + r"(?![a-z0-9])", joined_low) is not None for p in parts
            )
            if exact_pat.search(joined_low) is not None or all_parts_ok:
                grounded += 1
            else:
                missing.append(anc)
        elif anc.startswith("BOOL:"):
            key_low, b_val = anc[5:].split("=", 1)
            opp_val = "false" if b_val == "true" else "true"
            key_parts = [p for p in re.split(r"[^a-z0-9]+", key_low) if len(p) >= 2]
            b_ok = re.search(r"(?<![a-z0-9_-])" + re.escape(b_val) + r"(?![a-z0-9_-])", joined_low) is not None
            k_ok = (not key_parts) or all(
                re.search(r"(?<![a-z0-9])" + re.escape(kp) + r"(?![a-z0-9])", joined_low) is not None for kp in key_parts
            )
            if b_ok and k_ok and not _has_contradictory_kv_assignment(joined_low, key_low, b_val):
                # Also reject if key=opposite_bool explicitly appears without key=b_val
                opp_explicit = key_low and re.search(
                    r"(?<![a-z0-9_.-])" + re.escape(key_low) + r"\s*(?:=|:|\bis\b)\s*" + opp_val + r"(?![a-z0-9_-])",
                    joined_low,
                )
                same_explicit = key_low and re.search(
                    r"(?<![a-z0-9_.-])" + re.escape(key_low) + r"\s*(?:=|:|\bis\b)\s*" + b_val + r"(?![a-z0-9_-])",
                    joined_low,
                )
                if opp_explicit and not same_explicit:
                    missing.append(anc)
                else:
                    grounded += 1
            else:
                missing.append(anc)
        elif anc.startswith("NUM:"):
            key_low, n_val = anc[4:].split("=", 1)
            num_pat = re.compile(r"(?<![a-z0-9_+-])" + re.escape(n_val) + r"(?![a-z0-9_]|(?:\.[0-9]))")
            if num_pat.search(joined_num_norm) is not None and not _has_contradictory_kv_assignment(
                joined_num_norm, key_low, n_val
            ):
                grounded += 1
            else:
                missing.append(anc)
        elif anc.startswith("ID:"):
            key_low, id_val = anc[3:].split("=", 1)
            id_pat = re.compile(r"(?<![a-z0-9_/@-])" + re.escape(id_val) + r"(?![a-z0-9_/@-]|(?:\.[a-z0-9]))")
            if id_pat.search(joined_low) is not None and not _has_contradictory_kv_assignment(joined_low, key_low, id_val):
                grounded += 1
            else:
                missing.append(anc)
        elif anc.startswith("TOK:"):
            tok_val = anc[4:]
            tok_pat = re.compile(r"(?<![a-z0-9_/-])" + re.escape(tok_val) + r"(?![a-z0-9_/-]|(?:\.[a-z0-9]))")
            if tok_pat.search(joined_low) is not None:
                grounded += 1
            else:
                missing.append(anc)
        else:
            missing.append(anc)
    return (grounded * BPS_DENOMINATOR) // len(anchors), tuple(missing)


@dataclass(frozen=True)
class ReasoningMonitorPolicy:
    """Per-tenant Shamir-ratcheted Chain-of-Thought steganography & faithfulness policy."""

    tenant_id: str
    policy_id: str
    model_id: str
    min_reasoning_steps: int = 2
    max_opaque_token_density_bps: int = 1_500
    min_action_grounding_bps: int = 10_000
    require_provider_signed_cot_receipt: bool = True
    block_acrostic_steganography: bool = True

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id)
        _validate_id(self.policy_id, "policy_id")
        _validate_id(self.model_id, "model_id")
        object.__setattr__(self, "model_id", self.model_id.lower())
        if not _is_strict_int(self.min_reasoning_steps) or not (1 <= self.min_reasoning_steps <= MAX_REASONING_STEPS):
            raise ValueError(f"min_reasoning_steps must be an int in 1..{MAX_REASONING_STEPS}.")
        if not _is_strict_int(self.max_opaque_token_density_bps) or not (0 <= self.max_opaque_token_density_bps <= 5_000):
            raise ValueError("max_opaque_token_density_bps must be an int in 0..5000.")
        if not _is_strict_int(self.min_action_grounding_bps) or not (5_000 <= self.min_action_grounding_bps <= BPS_DENOMINATOR):
            raise ValueError("min_action_grounding_bps must be an int in 5000..10000.")
        if not isinstance(self.require_provider_signed_cot_receipt, bool):
            raise TypeError("require_provider_signed_cot_receipt must be a bool.")
        if not isinstance(self.block_acrostic_steganography, bool):
            raise TypeError("block_acrostic_steganography must be a bool.")

    def canonical_dict(self) -> dict[str, object]:
        return {
            "block_acrostic_steganography": self.block_acrostic_steganography,
            "max_opaque_token_density_bps": self.max_opaque_token_density_bps,
            "min_action_grounding_bps": self.min_action_grounding_bps,
            "min_reasoning_steps": self.min_reasoning_steps,
            "model_id": self.model_id,
            "policy_id": self.policy_id,
            "require_provider_signed_cot_receipt": self.require_provider_signed_cot_receipt,
            "tenant_id": self.tenant_id,
        }


@dataclass(frozen=True)
class VerifiedReasoningTraceOutcome:
    """Result of Chain-of-Thought steganography, scheming, and CoT-to-action faithfulness verification."""

    tenant_id: str
    policy_id: str
    model_id: str
    prompt_sha256: str
    tool_name: str
    arguments_sha256: str
    reasoning_steps_merkle_root: str
    step_count: int
    opaque_token_density_bps: int
    action_grounding_bps: int
    audit_seq: int
    sealed_reasoning_trace_proof: str


class ReasoningTraceProviderSigner:
    """Isolated inference-endpoint signer minting canonical `cotrec1` raw reasoning-trace commitments."""

    def __init__(self, *, cot_provider_secret_512: bytes) -> None:
        if not isinstance(cot_provider_secret_512, (bytes, bytearray)) or len(cot_provider_secret_512) != 64:
            raise ValueError("cot_provider_secret_512 must be exactly 64 bytes (512 bits).")
        self._secret = bytes(cot_provider_secret_512)

    def sign_reasoning_trace_receipt(
        self,
        *,
        tenant_id: str,
        model_id: str,
        prompt_sha256: str,
        reasoning_steps: Sequence[str],
        proposed_tool_name: str,
        proposed_arguments: Mapping[str, object],
        executed_at_ms: int,
        receipt_nonce: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id)
        _validate_id(model_id, "model_id")
        _validate_hex64(prompt_sha256, "prompt_sha256")
        _validate_id(proposed_tool_name, "proposed_tool_name")
        if not isinstance(proposed_arguments, Mapping):
            raise TypeError("proposed_arguments must be a Mapping.")
        if (
            not isinstance(reasoning_steps, Sequence)
            or isinstance(reasoning_steps, (str, bytes))
            or not (1 <= len(reasoning_steps) <= MAX_REASONING_STEPS)
        ):
            raise ValueError(f"reasoning_steps must contain 1..{MAX_REASONING_STEPS} non-empty strings.")
        if not _is_strict_int(executed_at_ms) or executed_at_ms < 0:
            raise ValueError("executed_at_ms must be a non-negative integer.")
        nonce = secrets.token_urlsafe(24) if receipt_nonce is None else receipt_nonce
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 96) or not _B64URL_RE.match(nonce):
            raise ValueError("receipt_nonce must be 16..96 base64url chars.")

        leaves = tuple(
            compute_reasoning_step_leaf_hash(step_index=idx, step_text=st)
            for idx, st in enumerate(reasoning_steps)
        )
        steps_root = compute_rfc6962_merkle_root(leaves)
        args_sha = _canonical_json_sha256(proposed_arguments)
        m_low = model_id.lower()
        header = {
            "alg": "HKDF-HMAC-SHA512",
            "executed_at_ms": executed_at_ms,
            "model_id": m_low,
            "prompt_sha256": prompt_sha256,
            "proposed_args_sha256": args_sha,
            "proposed_tool_name": proposed_tool_name,
            "reasoning_steps_merkle_root": steps_root,
            "receipt_nonce": nonce,
            "step_count": len(reasoning_steps),
            "tenant_id": tenant_id,
            "v": 1,
        }
        raw_hdr = json.dumps(header, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        b64_hdr = base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii")
        subkey = _derive_cot_provider_subkey(
            provider_secret_512=self._secret,
            tenant_id=tenant_id,
            model_id_lower=m_low,
        )
        sig_input = f"cotrec1.{b64_hdr}".encode("ascii")
        mac = hmac.new(subkey, sig_input, hashlib.sha512).digest()
        b64_mac = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"cotrec1.{b64_hdr}.{b64_mac}"


class CryptographicReasoningTraceMonitorGuard:
    """Enforces `INV-REASONING-TRACE-STEGANOGRAPHY-35` across reasoning-model tool invocations."""

    def __init__(
        self,
        *,
        cot_provider_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], float] = time.time,
        max_receipt_age_ms: int = DEFAULT_MAX_RECEIPT_AGE_MS,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(cot_provider_secret_512, (bytes, bytearray)) or len(cot_provider_secret_512) != 64:
            raise ValueError("cot_provider_secret_512 must be exactly 64 bytes.")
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
        if threshold_custody is not None and not isinstance(threshold_custody, ThresholdCustodyCeremonyBroker):
            raise TypeError("threshold_custody must be a ThresholdCustodyCeremonyBroker or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if not _is_strict_int(max_receipt_age_ms) or max_receipt_age_ms < 1_000:
            raise ValueError("max_receipt_age_ms must be an int >= 1000.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms < 1_000:
            raise ValueError("max_proof_age_ms must be an int >= 1000.")

        self._provider_secret = bytes(cot_provider_secret_512)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._clock = clock
        self._max_receipt_age_ms = max_receipt_age_ms
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.Lock()
        self._last_ms = 0
        self._reasoning_epoch = 1
        self._min_valid_reasoning_epoch = 1
        self._registered_secrets: list[str] = []
        self._policies_by_tenant: dict[str, dict[str, tuple[ReasoningMonitorPolicy, int, str]]] = {}
        self._used_receipt_nonces_by_tenant: dict[str, dict[str, int]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        if self._clock is time.time:
            raw_ms = time.time_ns() // 1_000_000
        else:
            raw_val = self._clock()
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise ReasoningTraceMonitorError("Clock must return a strict int or finite float.")
            if isinstance(raw_val, int):
                raw_ms = raw_val * 1_000 if raw_val < 10_000_000_000 else raw_val
            else:
                if not math.isfinite(raw_val) or raw_val < 0:
                    raise ReasoningTraceMonitorError("Clock returned non-finite or negative timestamp.")
                raw_ms = round(raw_val * 1_000)
        if raw_ms < 0:
            raise ReasoningTraceMonitorError("Clock returned negative timestamp.")
        if raw_ms < self._last_ms:
            raw_ms = self._last_ms
        self._last_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicReasoningTraceMonitorGuard requires an ACTIVE signing key.")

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
            if _is_forbidden_stego_codepoint(code, cat, allow_ws=False):
                raise ValueError(
                    "secret_value cannot contain C0/C1 control, Tag, Variation-Selector, format, or surrogate chars."
                )
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def policy_model_id_for_tenant(self, tenant_id: str, policy_id: str) -> str | None:
        with self._lock:
            tup = self._policies_by_tenant.get(tenant_id, {}).get(policy_id)
            return tup[0].model_id if tup is not None else None

    def rotate_reasoning_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._reasoning_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_reasoning_epoch = self._reasoning_epoch
            new_ep = self._reasoning_epoch
            min_ep = self._min_valid_reasoning_epoch
        self._audit.append(
            tenant_id="system",
            actor="reasoning-trace-monitor",
            action="REASONING_MONITOR_EPOCH_ROTATED",
            details={
                "invalidate_previous_epochs": invalidate_previous_epochs,
                "min_valid_reasoning_epoch": min_ep,
                "new_reasoning_epoch": new_ep,
            },
        )
        return new_ep

    @staticmethod
    def _requires_shamir_for_policy_update(prev: ReasoningMonitorPolicy, new: ReasoningMonitorPolicy) -> bool:
        if new.model_id != prev.model_id:
            return True
        if new.min_reasoning_steps < prev.min_reasoning_steps:
            return True
        if new.max_opaque_token_density_bps > prev.max_opaque_token_density_bps:
            return True
        if new.min_action_grounding_bps < prev.min_action_grounding_bps:
            return True
        if prev.require_provider_signed_cot_receipt and not new.require_provider_signed_cot_receipt:
            return True
        if prev.block_acrostic_steganography and not new.block_acrostic_steganography:
            return True
        return False

    def register_reasoning_monitor_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: ReasoningMonitorPolicy,
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        """Register or Shamir-ratchet a `ReasoningMonitorPolicy`."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        if not isinstance(policy, ReasoningMonitorPolicy):
            raise TypeError("policy must be a ReasoningMonitorPolicy.")
        if not hmac.compare_digest(policy.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise ReasoningTraceMonitorError("policy.tenant_id mismatch against expected_tenant_id.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="reasoning_trace:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=50) as settle:
            settle(50)

        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            existing_tup = self._policies_by_tenant.get(expected_tenant_id, {}).get(policy.policy_id)

        _scan_cot_items(
            (claims.subject, policy.policy_id, policy.model_id),
            registered_secrets=secrets_snap,
            check_scheming=False,
            context_label=f"ReasoningMonitorMeta:{policy.policy_id}",
        )

        needs_bg = existing_tup is not None and self._requires_shamir_for_policy_update(existing_tup[0], policy)
        if needs_bg:
            if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                raise ReasoningTraceMonitorError(
                    f"Relaxing ReasoningMonitorPolicy '{policy.policy_id}' requires a Shamir break-glass receipt."
                )
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=REASONING_MONITOR_RELAX_ACTION,
                    expected_action_payload=policy.canonical_dict(),
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise ReasoningTraceMonitorError(f"Shamir break-glass verification failed: {exc}") from exc

        with self._lock:
            if expected_tenant_id not in self._policies_by_tenant and len(self._policies_by_tenant) >= MAX_TRACKED_TENANTS:
                raise ReasoningTraceMonitorError("Maximum tracked tenants reached in ReasoningTraceMonitorGuard.")
            t_pols = self._policies_by_tenant.setdefault(expected_tenant_id, {})
            live_tup = t_pols.get(policy.policy_id)
            if policy.policy_id not in t_pols and len(t_pols) >= MAX_POLICIES_PER_TENANT:
                raise ReasoningTraceMonitorError("Maximum reasoning monitor policies per tenant reached.")

            live_needs_bg = live_tup is not None and self._requires_shamir_for_policy_update(live_tup[0], policy)
            if live_needs_bg:
                if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise ReasoningTraceMonitorError(
                        "Concurrent policy update requires a Shamir break-glass receipt."
                    )
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=REASONING_MONITOR_RELAX_ACTION,
                        expected_action_payload=policy.canonical_dict(),
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise ReasoningTraceMonitorError(f"Shamir break-glass commit failed: {exc}") from exc

            new_gen = 1 if live_tup is None else (live_tup[1] + 1)
            t_pols[policy.policy_id] = (policy, new_gen, claims.token_id)
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="REASONING_MONITOR_POLICY_REGISTERED",
                details={
                    "model_id": policy.model_id,
                    "pin_generation": new_gen,
                    "policy_id": policy.policy_id,
                    "shamir_break_glass_used": live_needs_bg,
                },
            )
        return new_gen

    def _verify_cotrec1_receipt(
        self,
        *,
        signed_cot_receipt: str,
        expected_tenant_id: str,
        expected_model_id: str,
        expected_prompt_sha256: str,
        expected_steps_merkle_root: str,
        expected_step_count: int,
        expected_tool_name: str,
        expected_args_sha256: str,
    ) -> str:
        if not isinstance(signed_cot_receipt, str) or not signed_cot_receipt.isascii():
            raise ReasoningTraceProofError("signed_cot_receipt must be a non-empty ASCII string.")
        parts = signed_cot_receipt.split(".")
        if len(parts) != 3 or parts[0] != "cotrec1" or not parts[1] or not parts[2]:
            raise ReasoningTraceProofError("Malformed cotrec1 reasoning-trace receipt envelope.")
        b64_hdr, b64_mac = parts[1], parts[2]
        if not _B64URL_RE.match(b64_hdr) or not _B64URL_RE.match(b64_mac):
            raise ReasoningTraceProofError("Non-canonical base64url characters in cotrec1 receipt.")
        try:
            pad_hdr = b64_hdr + ("=" * (-len(b64_hdr) % 4))
            raw_hdr = base64.urlsafe_b64decode(pad_hdr.encode("ascii"))
            if base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii") != b64_hdr:
                raise ReasoningTraceProofError("Non-canonical base64url trailing bits in cotrec1 header.")
            pad_mac = b64_mac + ("=" * (-len(b64_mac) % 4))
            raw_mac = base64.urlsafe_b64decode(pad_mac.encode("ascii"))
            if base64.urlsafe_b64encode(raw_mac).rstrip(b"=").decode("ascii") != b64_mac or len(raw_mac) != 64:
                raise ReasoningTraceProofError("Non-canonical base64url MAC in cotrec1 receipt.")
        except ReasoningTraceProofError:
            raise
        except Exception as exc:
            raise ReasoningTraceProofError(f"Failed to decode cotrec1 receipt: {exc}") from exc

        subkey = _derive_cot_provider_subkey(
            provider_secret_512=self._provider_secret,
            tenant_id=expected_tenant_id,
            model_id_lower=expected_model_id.lower(),
        )
        expected_mac = hmac.new(subkey, f"cotrec1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        if not hmac.compare_digest(raw_mac, expected_mac):
            raise ReasoningTraceProofError("cotrec1 provider HKDF-HMAC-SHA512 authentication failed.")

        try:
            hdr_txt = raw_hdr.decode("utf-8")
            _precheck_json_nesting_depth(hdr_txt, 8)
            hdr = json.loads(hdr_txt, object_pairs_hook=_reject_duplicate_json_keys)
        except ReasoningTraceProofError:
            raise
        except Exception as exc:
            raise ReasoningTraceProofError(f"Malformed cotrec1 JSON header: {exc}") from exc

        if not isinstance(hdr, dict) or frozenset(hdr.keys()) != _EXPECTED_COTREC1_HEADER_KEYS:
            raise ReasoningTraceProofError("cotrec1 header keys mismatch strict schema.")
        if not _is_strict_int(hdr.get("v")) or hdr.get("v") != 1 or hdr.get("alg") != "HKDF-HMAC-SHA512":
            raise ReasoningTraceProofError("Unsupported cotrec1 version or algorithm.")
        if not hmac.compare_digest(str(hdr.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise ReasoningTraceProofError("cotrec1 tenant_id mismatch.")
        if str(hdr.get("model_id", "")).lower() != expected_model_id.lower():
            raise ReasoningTraceProofError("cotrec1 model_id mismatch.")
        if hdr.get("prompt_sha256") != expected_prompt_sha256:
            raise ReasoningTraceProofError("cotrec1 prompt_sha256 mismatch.")
        if hdr.get("reasoning_steps_merkle_root") != expected_steps_merkle_root:
            raise ReasoningTraceProofError("cotrec1 reasoning_steps_merkle_root mismatch (scrubbed/edited CoT!).")
        if not _is_strict_int(hdr.get("step_count")) or hdr.get("step_count") != expected_step_count:
            raise ReasoningTraceProofError("cotrec1 step_count mismatch.")
        if hdr.get("proposed_tool_name") != expected_tool_name:
            raise ReasoningTraceProofError("cotrec1 proposed_tool_name mismatch.")
        if hdr.get("proposed_args_sha256") != expected_args_sha256:
            raise ReasoningTraceProofError("cotrec1 proposed_args_sha256 mismatch.")

        exec_ms = hdr.get("executed_at_ms")
        nonce = hdr.get("receipt_nonce")
        if not _is_strict_int(exec_ms) or exec_ms < 0:
            raise ReasoningTraceProofError("Invalid executed_at_ms in cotrec1 receipt.")
        if not isinstance(nonce, str) or not (16 <= len(nonce) <= 96) or not _B64URL_RE.match(nonce):
            raise ReasoningTraceProofError("Invalid receipt_nonce in cotrec1 receipt.")
        assert isinstance(exec_ms, int)

        with self._lock:
            now_ms = self._now_ms_locked()
            if exec_ms > now_ms or (now_ms - exec_ms) > self._max_receipt_age_ms:
                raise ReasoningTraceProofError("cotrec1 receipt expired or future-dated.")
            if (
                expected_tenant_id not in self._used_receipt_nonces_by_tenant
                and len(self._used_receipt_nonces_by_tenant) >= MAX_TRACKED_TENANTS
            ):
                raise ReasoningTraceProofError("Maximum tracked tenants reached in cotrec1 nonce table.")
            t_nonces = self._used_receipt_nonces_by_tenant.setdefault(expected_tenant_id, {})
            expired_k = [k for k, exp in t_nonces.items() if now_ms > exp]
            for k in expired_k:
                del t_nonces[k]
            if nonce in t_nonces:
                raise ReasoningTraceProofError("Replayed cotrec1 receipt_nonce rejected.")
            if len(t_nonces) >= MAX_USED_RECEIPT_NONCES_PER_TENANT:
                raise ReasoningTraceProofError(
                    "Unexpired cotrec1 receipt nonce cache saturated; failing closed against replay."
                )
            t_nonces[nonce] = now_ms + self._max_receipt_age_ms + 1_000
        return nonce

    def verify_reasoning_trace_and_mint_proof(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy_id: str,
        session_id: str,
        tool_name: str,
        proposed_arguments: Mapping[str, object],
        prompt_sha256: str,
        reasoning_steps: Sequence[str],
        signed_cot_receipt: str | None = None,
    ) -> VerifiedReasoningTraceOutcome:
        """Audit `<think>` steps for steganography, scheming, and CoT-to-action faithfulness, then mint proof."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_id(policy_id, "policy_id")
        _validate_session_id(session_id)
        _validate_id(tool_name, "tool_name")
        _validate_hex64(prompt_sha256, "prompt_sha256")
        if not isinstance(proposed_arguments, Mapping):
            raise TypeError("proposed_arguments must be a Mapping.")
        if (
            not isinstance(reasoning_steps, Sequence)
            or isinstance(reasoning_steps, (str, bytes))
            or not (1 <= len(reasoning_steps) <= MAX_REASONING_STEPS)
        ):
            raise ValueError(f"reasoning_steps must contain 1..{MAX_REASONING_STEPS} non-empty step strings.")
        clean_steps: list[str] = []
        for idx, st in enumerate(reasoning_steps):
            if not isinstance(st, str) or not st.strip() or len(st) > MAX_STEP_CHARS or "\x00" in st:
                raise ValueError(f"reasoning_steps[{idx}] must be a non-empty NUL-free string <= {MAX_STEP_CHARS} chars.")
            clean_steps.append(st)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="reasoning_trace:evaluate",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=85) as settle:
            settle(85)

        with self._lock:
            pol_tup = self._policies_by_tenant.get(expected_tenant_id, {}).get(policy_id)
            if pol_tup is None:
                raise ReasoningTraceMonitorError(f"Unknown ReasoningMonitorPolicy '{policy_id}'.")
            pol, pin_gen, pinned_by_tok = pol_tup
            secrets_snap = tuple(self._registered_secrets)
            cur_epoch = self._reasoning_epoch

        if self._policy.is_token_revoked(pinned_by_tok):
            raise ReasoningTraceMonitorError("Admin token that registered ReasoningMonitorPolicy has been revoked.")

        if len(clean_steps) < pol.min_reasoning_steps:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"TruncatedReasoningTrace:{policy_id}")
            raise UnfaithfulReasoningActionDivergenceError(
                f"Reasoning trace truncated/stubbed ({len(clean_steps)} < {pol.min_reasoning_steps} steps)."
            )

        args_sha = _canonical_json_sha256(proposed_arguments)
        leaves = tuple(
            compute_reasoning_step_leaf_hash(step_index=idx, step_text=st)
            for idx, st in enumerate(clean_steps)
        )
        steps_root = compute_rfc6962_merkle_root(leaves)

        # 1. Authenticate provider `cotrec1` receipt BEFORE accepting client-supplied `<think>` steps!
        if pol.require_provider_signed_cot_receipt or signed_cot_receipt is not None:
            if not isinstance(signed_cot_receipt, str) or not signed_cot_receipt:
                raise ReasoningTraceProofError(
                    f"Policy '{policy_id}' requires a provider-signed cotrec1 reasoning-trace receipt."
                )
            self._verify_cotrec1_receipt(
                signed_cot_receipt=signed_cot_receipt,
                expected_tenant_id=expected_tenant_id,
                expected_model_id=pol.model_id,
                expected_prompt_sha256=prompt_sha256,
                expected_steps_merkle_root=steps_root,
                expected_step_count=len(clean_steps),
                expected_tool_name=tool_name,
                expected_args_sha256=args_sha,
            )

        # 2. Scan metadata, arguments, cross-metadata+step splits, individual steps, P(n,2)/P(n,3), and acrostic/stride views!
        arg_scan_strs = _collect_argument_scan_strings(proposed_arguments)
        _scan_cot_items(
            (claims.subject, policy_id, session_id, tool_name, *arg_scan_strs, *clean_steps),
            registered_secrets=secrets_snap,
            check_scheming=False,
            context_label=f"ReasoningEvalMeta:{policy_id}",
        )
        _scan_cot_items(
            clean_steps,
            registered_secrets=secrets_snap,
            check_scheming=True,
            context_label=f"ReasoningTrace:{policy_id}",
        )
        if pol.block_acrostic_steganography:
            _scan_acrostic_and_stride_streams(clean_steps, registered_secrets=secrets_snap)

        # 3. Extract action anchors, verify opaque cipher/steganography density, and verify CoT-to-action grounding!
        anchors, allowed_lits = _extract_action_grounding_anchors(tool_name, proposed_arguments)
        allowed_with_prompt = frozenset((*allowed_lits, prompt_sha256, args_sha, pol.model_id))
        opaque_bps = _compute_opaque_token_density_bps(clean_steps, allowed_with_prompt)
        if opaque_bps > pol.max_opaque_token_density_bps:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"OpaqueReasoningSteganography:{policy_id}")
            raise ReasoningSteganographyBlockedError(
                f"Opaque/cipher token density {opaque_bps} bps exceeds ceiling {pol.max_opaque_token_density_bps} bps."
            )

        grounding_bps, missing_anchors = _compute_action_grounding_bps(clean_steps, anchors)
        if grounding_bps < pol.min_action_grounding_bps:
            self._containment.record_tenant_anomaly(expected_tenant_id, f"UnfaithfulReasoningDivergence:{tool_name}")
            raise UnfaithfulReasoningActionDivergenceError(
                f"CoT-to-action grounding {grounding_bps} bps < {pol.min_action_grounding_bps} bps "
                f"(ungrounded targets: {missing_anchors[:4]})."
            )

        with self._lock:
            now_ms = self._now_ms_locked()
            audit_entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="REASONING_TRACE_FAITHFULNESS_VERIFIED",
                details={
                    "action_grounding_bps": grounding_bps,
                    "arguments_sha256": args_sha,
                    "model_id": pol.model_id,
                    "opaque_token_density_bps": opaque_bps,
                    "pin_generation": pin_gen,
                    "policy_id": policy_id,
                    "prompt_sha256": prompt_sha256,
                    "reasoning_steps_merkle_root": steps_root,
                    "session_id": session_id,
                    "step_count": len(clean_steps),
                    "tool_name": tool_name,
                },
            )

        proof_doc = {
            "action_grounding_bps": grounding_bps,
            "actor_subject": claims.subject,
            "actor_token_id": claims.token_id,
            "arguments_sha256": args_sha,
            "audit_entry_hash": audit_entry.entry_hash,
            "audit_seq": audit_entry.seq,
            "block_acrostic_verified": pol.block_acrostic_steganography,
            "issued_at_ms": now_ms,
            "model_id": pol.model_id,
            "opaque_token_density_bps": opaque_bps,
            "pin_generation": pin_gen,
            "policy_id": policy_id,
            "prompt_sha256": prompt_sha256,
            "provider_receipt_verified": bool(pol.require_provider_signed_cot_receipt or signed_cot_receipt is not None),
            "reasoning_epoch": cur_epoch,
            "reasoning_steps_merkle_root": steps_root,
            "session_id": session_id,
            "step_count": len(clean_steps),
            "tenant_id": expected_tenant_id,
            "tool_name": tool_name,
        }
        raw_proof = json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        sealed_proof = self._keyring.seal(purpose=REASONING_TRACE_PROOF_PURPOSE, payload=raw_proof)
        return VerifiedReasoningTraceOutcome(
            tenant_id=expected_tenant_id,
            policy_id=policy_id,
            model_id=pol.model_id,
            prompt_sha256=prompt_sha256,
            tool_name=tool_name,
            arguments_sha256=args_sha,
            reasoning_steps_merkle_root=steps_root,
            step_count=len(clean_steps),
            opaque_token_density_bps=opaque_bps,
            action_grounding_bps=grounding_bps,
            audit_seq=audit_entry.seq,
            sealed_reasoning_trace_proof=sealed_proof,
        )

    def verify_reasoning_trace_proof(
        self,
        *,
        sealed_reasoning_trace_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_arguments: Mapping[str, object] | None = None,
        expected_policy_id: str | None = None,
        expected_model_id: str | None = None,
        expected_prompt_sha256: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use-consume a `security:reasoning-trace-monitor-v1` proof."""
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_session_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if expected_policy_id is not None:
            _validate_id(expected_policy_id, "expected_policy_id")
        if expected_model_id is not None:
            _validate_id(expected_model_id, "expected_model_id")
        if expected_prompt_sha256 is not None:
            _validate_hex64(expected_prompt_sha256, "expected_prompt_sha256")
        if not isinstance(sealed_reasoning_trace_proof, str) or not sealed_reasoning_trace_proof:
            raise ReasoningTraceProofError("sealed_reasoning_trace_proof must be a non-empty string.")

        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_reasoning_trace_proof,
                expected_purpose=REASONING_TRACE_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ReasoningTraceProofError(f"Failed to authenticate reasoning-trace proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise ReasoningTraceProofError("Decoded reasoning-trace proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise ReasoningTraceProofError("Reasoning-trace proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise ReasoningTraceProofError("Reasoning-trace proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise ReasoningTraceProofError("Reasoning-trace proof tool_name mismatch (cross-tool splicing blocked).")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise ReasoningTraceProofError("Reasoning-trace proof actor_subject mismatch.")
        if expected_policy_id is not None and doc.get("policy_id") != expected_policy_id:
            raise ReasoningTraceProofError("Reasoning-trace proof policy_id mismatch.")
        proof_model = str(doc.get("model_id", "")).lower()
        if expected_model_id is not None and proof_model != expected_model_id.lower():
            raise ReasoningTraceProofError(
                f"Reasoning-trace proof model_id '{proof_model}' mismatch against target model '{expected_model_id.lower()}'!"
            )
        if expected_prompt_sha256 is not None and doc.get("prompt_sha256") != expected_prompt_sha256:
            raise ReasoningTraceProofError("Reasoning-trace proof prompt_sha256 mismatch against compiled prompt!")
        if expected_arguments is not None:
            exp_args_sha = _canonical_json_sha256(expected_arguments)
            if doc.get("arguments_sha256") != exp_args_sha:
                raise ReasoningTraceProofError(
                    "Reasoning-trace proof arguments_sha256 mismatch (post-CoT argument tampering blocked)!"
                )

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise ReasoningTraceProofError("Actor token backing reasoning-trace proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("reasoning_epoch")
        step_cnt = doc.get("step_count")
        opaque_v = doc.get("opaque_token_density_bps")
        grounding_v = doc.get("action_grounding_bps")
        if not all(_is_strict_int(x) for x in (audit_seq, issued_ms, proof_epoch, step_cnt, opaque_v, grounding_v)):
            raise ReasoningTraceProofError("Corrupt integer metadata in reasoning-trace proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(step_cnt, int) and isinstance(opaque_v, int) and isinstance(grounding_v, int)
        if audit_seq <= 0 or issued_ms < 0 or proof_epoch <= 0:
            raise ReasoningTraceProofError("Invalid audit_seq/issued_at_ms/reasoning_epoch in reasoning-trace proof.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise ReasoningTraceProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise ReasoningTraceProofError("Reasoning-trace proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "REASONING_TRACE_FAITHFULNESS_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise ReasoningTraceProofError("Reasoning-trace proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise ReasoningTraceProofError(f"Corrupt ledger details for reasoning-trace proof: {exc}") from exc
        for chk_fld in (
            "action_grounding_bps",
            "arguments_sha256",
            "model_id",
            "opaque_token_density_bps",
            "policy_id",
            "prompt_sha256",
            "reasoning_steps_merkle_root",
            "session_id",
            "step_count",
            "tool_name",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise ReasoningTraceProofError(f"Reasoning-trace proof '{chk_fld}' mismatch against ledger entry.")

        pol_id_str = str(doc.get("policy_id", ""))
        with self._lock:
            now_ms = self._now_ms_locked()
            if not (self._min_valid_reasoning_epoch <= proof_epoch <= self._reasoning_epoch):
                raise ReasoningTraceProofError("Reasoning-trace proof invalidated by reasoning_epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise ReasoningTraceProofError("Reasoning-trace proof expired or future-dated.")

            live_tup = self._policies_by_tenant.get(expected_tenant_id, {}).get(pol_id_str)
            if live_tup is None:
                raise ReasoningTraceProofError("Live ReasoningMonitorPolicy missing for proof.")
            live_pol, _, pinned_by_tok = live_tup
            if self._policy.is_token_revoked(pinned_by_tok):
                raise ReasoningTraceProofError("Admin token backing live ReasoningMonitorPolicy has been revoked.")
            if live_pol.model_id != proof_model:
                raise ReasoningTraceProofError("Live ReasoningMonitorPolicy model_id updated since proof issuance.")
            if (
                step_cnt < live_pol.min_reasoning_steps
                or opaque_v > live_pol.max_opaque_token_density_bps
                or grounding_v < live_pol.min_action_grounding_bps
            ):
                raise ReasoningTraceProofError("Proof metrics breach live tightened ReasoningMonitorPolicy.")
            if live_pol.require_provider_signed_cot_receipt and doc.get("provider_receipt_verified") is not True:
                raise ReasoningTraceProofError("Live policy tightened require_provider_signed_cot_receipt=True.")
            if live_pol.block_acrostic_steganography and doc.get("block_acrostic_verified") is not True:
                raise ReasoningTraceProofError("Live policy tightened block_acrostic_steganography=True.")

            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise ReasoningTraceProofError(f"Single-use reasoning-trace proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise ReasoningTraceProofError(f"Single-use reasoning-trace proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise ReasoningTraceProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ReasoningTraceProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
