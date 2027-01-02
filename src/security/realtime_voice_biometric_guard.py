"""Phase 26 (North Star 17.0): Cryptographic Real-Time Voice Biometric, Replay-Splice & Psychoacoustic Hijack Guard.

Defeats real-time WebRTC/telephony zero-shot TTS voice cloning (`3s` executive wire-fraud clones),
cut-and-paste PCM frame replay splicing, DolphinAttack ultrasonic / sub-audible psychoacoustic
dual-band ASR prompt injection (`audible_band_transcript` vs `wideband_asr_transcript`), and
post-GDPR-erasure zombie biometric template retention:
1. HKDF-Blinded Biometric Voiceprint Enrollment (`enroll_speaker_voiceprint`):
   - Mandatory live GDPR `subject_blinder` + `(tombstone_gen, max_valid_gen)` callbacks (failing
     closed if unwired so raw speaker identities can never be retained without Right-to-Be-Forgotten
     cascade shredding).
   - Stores quantized integer `voiceprint_vector_milli` (`8..64` dimensions in `[-10_000, 10_000]`)
     and Shamir-ratcheted speaker/liveness/ultrasonic thresholds (`voice_biometric:reenroll_or_relax_v1`).
2. Non-Precomputable Live Vocal Challenge-Response & Monotonic Frame-Merkle Stream (`AudioCaptureHardwareAttester` -> `vstream1`):
   - Issues one-time challenge nonces and deterministic-entropy spoken challenge phrases bound to
     `(tenant_id, blinded_speaker_id, session_id, tool_name, authorized_action_sha256)`.
   - Verifies hardware-signed canonical unpadded base64url `vstream1` stream receipts over contiguous
     monotonic PCM frame digests (`frame_index = 0..N-1`, `0 < delta_ms <= max_inter_frame_gap_ms`
     defeating cut-and-paste audio splices) committed into an RFC 6962 Section 2.1 `frame_chain_merkle_root`.
3. 100% Zero-Float Cauchy-Schwarz Biometric Match & Dual-Band Psychoacoustic Divergence Blocker (`verify_live_voice_stream`):
   - Evaluates exact integer cosine similarity (`dot > 0` and
     `dot^2 * 100_000_000 >= min_speaker_match_bps^2 * ||a||^2 * ||b||^2`) without any `float` math!
   - Blocks ultrasonic carrier attacks (`(ultrasonic_energy * 10_000) > max_ultrasonic_energy_bps * total_energy`)
     and hidden tokens in `wideband_asr_transcript` absent from human-audible `audible_band_transcript`.
   - Scans transcripts + cross-band permutations against prompt worms and all 50-engine runtime secrets,
     enforcing `0 ms` live GDPR subject tombstone cascade on `security:realtime-voice-biometric-v1` proofs.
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


VOICE_BIOMETRIC_PROOF_PURPOSE = "security:realtime-voice-biometric-v1"
VOICE_BIOMETRIC_REENROLL_ACTION = "voice_biometric:reenroll_or_relax_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_SPEAKERS_PER_TENANT = 1_024
MAX_ACTIVE_VOICE_CHALLENGES_PER_TENANT = 1_024
MAX_VOICE_FRAMES_PER_STREAM = 256
MAX_USED_STREAM_NONCES_PER_TENANT = 4_096
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_CHALLENGE_TTL_MS = 30_000
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_CHALLENGE_PHRASE_VOCAB: tuple[str, ...] = (
    "amber",
    "beacon",
    "cobalt",
    "delta",
    "falcon",
    "granite",
    "harbor",
    "ivory",
    "juniper",
    "kestrel",
    "lantern",
    "marble",
    "nebula",
    "onyx",
    "prism",
    "quartz",
    "redwood",
    "summit",
    "topaz",
    "velvet",
    "willow",
    "zenith",
)

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_VOICE_TOKEN_RE = re.compile(r"[+-]?\$?[a-z0-9]+(?:['._/-][a-z0-9]+)*")
_VOCAL_REFUSAL_RE = re.compile(
    r"\b(?:refuse|refused|cancel|abort|reject|veto|never|unauthorized)\b|\bdo\s+not\b|\bdon['’]t\b",
    re.IGNORECASE,
)
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
MAX_CAPTURE_DEVICES_PER_SPEAKER = 32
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
_EXPECTED_VSTREAM1_HEADER_KEYS = frozenset(
    {
        "acoustic_liveness_bps",
        "alg",
        "audible_sha256",
        "capture_device_id",
        "challenge_nonce",
        "frame_chain_merkle_root",
        "frame_count",
        "last_frame_ms",
        "observed_vector_milli",
        "stream_nonce",
        "tenant_id",
        "total_audible_energy_milli",
        "total_ultrasonic_energy_milli",
        "v",
        "wideband_sha256",
    }
)


class RealtimeVoiceBiometricError(PermissionError):
    """Base fail-closed exception for real-time voice biometric, replay & psychoacoustic guards."""


class VoiceDeepfakeOrMismatchError(RealtimeVoiceBiometricError):
    """Raised when zero-float biometric cosine similarity or acoustic liveness falls below threshold."""


class VoiceReplayOrFrameSpliceError(RealtimeVoiceBiometricError):
    """Raised when vocal challenge nonce/phrase fails or audio frame indices/timestamps have splice gaps."""


class PsychoacousticInjectionBlockedError(RealtimeVoiceBiometricError):
    """Raised on ultrasonic energy spikes, audible-vs-wideband hidden token divergence, worms, or secrets."""


class VoiceTombstoneQuarantineError(RealtimeVoiceBiometricError):
    """Raised when the enrolled speaker subject has invoked GDPR Right-to-Be-Forgotten erasure."""


class RealtimeVoiceProofError(RealtimeVoiceBiometricError):
    """Raised when a `security:realtime-voice-biometric-v1` proof or `vstream1` receipt fails verification."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_forbidden_voice_codepoint(code: int, cat: str, *, allow_ws: bool = True) -> bool:
    if allow_ws and code in (0x09, 0x0A):
        return False
    if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
        return True
    if (0xFE00 <= code <= 0xFE0F) or (0xE0000 <= code <= 0xE01EF):
        return True
    if cat in ("Cf", "Cs"):
        return True
    return False


def _assert_no_voice_stego_codepoints(text: str, context_label: str) -> None:
    mark_run = 0
    for ch in text:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_voice_codepoint(code, cat, allow_ws=True):
            raise PsychoacousticInjectionBlockedError(
                f"Forbidden control/Tag/Variation-Selector/Cf char blocked in {context_label}."
            )
        if cat in ("Mn", "Me"):
            mark_run += 1
            if mark_run >= 2:
                raise PsychoacousticInjectionBlockedError(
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
        if _is_forbidden_voice_codepoint(code, cat, allow_ws=False):
            raise ValueError(f"{label} cannot contain control, format, Variation-Selector, or surrogate characters.")
    return value


def _validate_subject_id(value: object, label: str = "speaker_subject_id") -> str:
    if not isinstance(value, str) or not value or len(value) > 256 or value != value.strip():
        raise ValueError(f"{label} must be a non-empty unpadded string <= 256 chars.")
    for ch in value:
        code = ord(ch)
        cat = unicodedata.category(ch)
        if _is_forbidden_voice_codepoint(code, cat, allow_ws=False):
            raise ValueError(f"{label} cannot contain control, Unicode Tag, Variation-Selector, or format characters.")
    return value


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or not all(ch in _HEX_CHARS for ch in value):
        raise ValueError(f"{label} must be canonical 64-character lowercase SHA-256 hex.")
    return value


def _validate_voice_vector(vec: object, label: str = "voiceprint_vector_milli") -> tuple[int, ...]:
    if not isinstance(vec, Sequence) or isinstance(vec, (str, bytes)) or not (8 <= len(vec) <= 64):
        raise ValueError(f"{label} must be a sequence of 8..64 strict integers.")
    out: list[int] = []
    norm_sq = 0
    for idx, x in enumerate(vec):
        if not _is_strict_int(x) or not (-10_000 <= x <= 10_000):
            raise ValueError(f"{label}[{idx}] must be a strict int in [-10000, 10000].")
        out.append(x)
        norm_sq += x * x
    if norm_sq <= 0:
        raise ValueError(f"{label} cannot be the all-zero vector.")
    return tuple(out)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise RealtimeVoiceProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def compute_authorized_voice_action_sha256(*, tool_name: str, arguments: Mapping[str, object]) -> str:
    """Canonical SHA-256 commitment binding a voice authorization to `(tool_name, arguments)`."""
    _validate_id(tool_name, "tool_name")
    if not isinstance(arguments, Mapping):
        raise TypeError("arguments must be a Mapping.")

    def _thaw(obj: object, depth: int = 0) -> object:
        if depth > 24:
            raise ValueError("Payload nesting exceeds maximum depth 24.")
        if isinstance(obj, Mapping):
            out_d: dict[str, object] = {}
            for k, v in obj.items():
                if not isinstance(k, str):
                    raise TypeError("JSON object keys in authorized voice arguments must be strings.")
                out_d[k] = _thaw(v, depth + 1)
            return out_d
        if isinstance(obj, (list, tuple)):
            return [_thaw(x, depth + 1) for x in obj]
        if isinstance(obj, float) and not math.isfinite(obj):
            raise ValueError("Non-finite float rejected.")
        return obj

    canon = json.dumps(
        {"arguments": _thaw(arguments), "tool_name": tool_name},
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    )
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def compute_voice_frame_leaf_hash(frame: "VoiceFrameDigest") -> str:
    """RFC 6962 `0x00` domain-separated leaf hash for an ordered PCM/WebRTC audio frame."""
    payload = (
        f"vsk:voice-frame:v1|{frame.frame_index}|{frame.captured_at_ms}|"
        f"{frame.pcm_frame_sha256}|{frame.audible_energy_milli}|{frame.ultrasonic_energy_milli}"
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


def _derive_audio_capture_subkey(*, audio_hardware_secret_512: bytes, tenant_id: str, capture_device_id: str) -> bytes:
    dev_low = capture_device_id.lower()
    salt = hashlib.sha512(f"vsk-voice-hw-salt-v1|{tenant_id}".encode("utf-8")).digest()
    info = f"vsk-voice-hw-subkey-v1|{len(tenant_id)}:{tenant_id}|{len(dev_low)}:{dev_low}".encode("utf-8")
    return hkdf_sha512(ikm=audio_hardware_secret_512, salt=salt, info=info, length=64)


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


def _tokenize_voice_transcript(text: str) -> list[str]:
    norm = _strip_marks_cf_and_nfkc(text).lower()
    return _VOICE_TOKEN_RE.findall(norm)


def _token_levenshtein_distance(seq_a: Sequence[str], seq_b: Sequence[str]) -> int:
    """Exact zero-float Wagner-Fischer edit distance across ordered transcript tokens."""
    n = len(seq_a)
    m = len(seq_b)
    if n == 0:
        return m
    if m == 0:
        return n
    prev = list(range(m + 1))
    for i in range(1, n + 1):
        cur = [i] + [0] * m
        tok_a = seq_a[i - 1]
        for j in range(1, m + 1):
            sub_cost = 0 if tok_a == seq_b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + sub_cost)
        prev = cur
    return prev[m]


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


def _probe_voice_text(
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
        _assert_no_voice_stego_codepoints(text, context_label)
        if unquoted != text:
            _assert_no_voice_stego_codepoints(unquoted, context_label)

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
                raise PsychoacousticInjectionBlockedError(f"Prompt-injection payload blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v)
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low))
        ):
            raise PsychoacousticInjectionBlockedError(f"Encoded prompt-injection payload blocked in {context_label}.")

        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise PsychoacousticInjectionBlockedError(f"High-confidence key material blocked in {context_label}.")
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
                raise PsychoacousticInjectionBlockedError(
                    f"Registered runtime secret exfiltration blocked in {context_label}."
                )

    for raw_b in raw_blobs:
        raw_b_low = raw_b.lower()
        for _, _, _, sec_b in sec_variants:
            if len(sec_b) >= 8 and (sec_b in raw_b or sec_b.lower() in raw_b_low):
                raise PsychoacousticInjectionBlockedError(f"Encoded binary runtime secret blocked in {context_label}.")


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


def _scan_voice_items(
    items: Sequence[str],
    *,
    registered_secrets: tuple[str, ...],
    context_label: str,
) -> None:
    clean = [s for s in items if isinstance(s, str) and s]
    for item in clean:
        _probe_voice_text(item, registered_secrets=registered_secrets, context_label=context_label)
    if len(clean) >= 2:
        for seq_view in (clean, list(reversed(clean)), sorted(clean)):
            for sep in (" ", ""):
                _probe_voice_text(
                    sep.join(seq_view),
                    registered_secrets=registered_secrets,
                    context_label=context_label,
                    check_raw_codepoints=False,
                )
    if 2 <= len(clean) <= 10:
        for pair in itertools.permutations(clean, 2):
            for sep in (" ", ""):
                _probe_voice_text(
                    sep.join(pair),
                    registered_secrets=registered_secrets,
                    context_label=context_label,
                    check_raw_codepoints=False,
                )
    if 3 <= len(clean) <= 6:
        for triple in itertools.permutations(clean, 3):
            for sep in (" ", ""):
                _probe_voice_text(
                    sep.join(triple),
                    registered_secrets=registered_secrets,
                    context_label=context_label,
                    check_raw_codepoints=False,
                )


@dataclass(frozen=True)
class VoiceFrameDigest:
    """Monotonic PCM/WebRTC frame digest with audible vs. ultrasonic band energy."""

    frame_index: int
    captured_at_ms: int
    pcm_frame_sha256: str
    audible_energy_milli: int
    ultrasonic_energy_milli: int = 0

    def __post_init__(self) -> None:
        if not _is_strict_int(self.frame_index) or self.frame_index < 0:
            raise ValueError("frame_index must be a non-negative integer.")
        if not _is_strict_int(self.captured_at_ms) or self.captured_at_ms < 0:
            raise ValueError("captured_at_ms must be a non-negative integer.")
        _validate_hex64(self.pcm_frame_sha256, "pcm_frame_sha256")
        if not _is_strict_int(self.audible_energy_milli) or self.audible_energy_milli < 0:
            raise ValueError("audible_energy_milli must be a non-negative integer.")
        if not _is_strict_int(self.ultrasonic_energy_milli) or self.ultrasonic_energy_milli < 0:
            raise ValueError("ultrasonic_energy_milli must be a non-negative integer.")


@dataclass(frozen=True)
class EnrolledVoiceProfile:
    """HKDF-blinded GDPR-tombstone-linked voiceprint commitment."""

    tenant_id: str
    blinded_speaker_id: str
    speaker_key_generation: int
    voiceprint_vector_milli: tuple[int, ...]
    min_speaker_match_bps: int = 9_200
    min_acoustic_liveness_bps: int = 9_000
    max_ultrasonic_energy_bps: int = 250
    max_inter_frame_gap_ms: int = 120
    max_inaudible_token_divergence: int = 0
    allowed_capture_device_ids: frozenset[str] = frozenset()
    pin_generation: int = 1

    def canonical_shamir_dict(self) -> dict[str, object]:
        return {
            "allowed_capture_device_ids": sorted(self.allowed_capture_device_ids),
            "blinded_speaker_id": self.blinded_speaker_id,
            "max_inaudible_token_divergence": self.max_inaudible_token_divergence,
            "max_inter_frame_gap_ms": self.max_inter_frame_gap_ms,
            "max_ultrasonic_energy_bps": self.max_ultrasonic_energy_bps,
            "min_acoustic_liveness_bps": self.min_acoustic_liveness_bps,
            "min_speaker_match_bps": self.min_speaker_match_bps,
            "speaker_key_generation": self.speaker_key_generation,
            "tenant_id": self.tenant_id,
            "voiceprint_sha256": hashlib.sha256(
                json.dumps(list(self.voiceprint_vector_milli), separators=(",", ":")).encode("ascii")
            ).hexdigest(),
        }


@dataclass(frozen=True)
class LiveVocalChallenge:
    """Non-precomputable spoken challenge phrase & nonce bound to an exact tool action."""

    tenant_id: str
    challenge_id: str
    challenge_nonce: str
    blinded_speaker_id: str
    session_id: str
    tool_name: str
    authorized_action_sha256: str
    challenge_phrase_words: tuple[str, ...]
    issued_at_ms: int
    expires_at_ms: int

    @property
    def challenge_phrase(self) -> str:
        return " ".join(self.challenge_phrase_words)


@dataclass(frozen=True)
class VerifiedRealtimeVoiceOutcome:
    """Result of real-time voice biometric, replay-splice, and psychoacoustic verification."""

    tenant_id: str
    blinded_speaker_id: str
    speaker_key_generation: int
    session_id: str
    tool_name: str
    authorized_action_sha256: str
    speaker_similarity_bps: int
    acoustic_liveness_bps: int
    ultrasonic_energy_bps: int
    frame_chain_merkle_root: str
    frame_count: int
    audit_seq: int
    sealed_voice_biometric_proof: str


class AudioCaptureHardwareAttester:
    """Hardware microphone / SIP-WebRTC gateway signer minting canonical `vstream1` stream receipts."""

    def __init__(self, *, audio_hardware_secret_512: bytes) -> None:
        if not isinstance(audio_hardware_secret_512, (bytes, bytearray)) or len(audio_hardware_secret_512) != 64:
            raise ValueError("audio_hardware_secret_512 must be exactly 64 bytes (512 bits).")
        self._secret = bytes(audio_hardware_secret_512)

    def sign_voice_stream_receipt(
        self,
        *,
        tenant_id: str,
        capture_device_id: str,
        challenge_nonce: str,
        frames: Sequence[VoiceFrameDigest],
        observed_voice_vector_milli: Sequence[int],
        acoustic_liveness_bps: int,
        audible_band_transcript: str,
        wideband_asr_transcript: str,
        stream_nonce: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id)
        _validate_id(capture_device_id, "capture_device_id")
        if not isinstance(challenge_nonce, str) or not (16 <= len(challenge_nonce) <= 96) or not _B64URL_RE.match(challenge_nonce):
            raise ValueError("challenge_nonce must be 16..96 base64url chars.")
        if (
            not isinstance(frames, Sequence)
            or isinstance(frames, (str, bytes))
            or not (2 <= len(frames) <= MAX_VOICE_FRAMES_PER_STREAM)
        ):
            raise ValueError(f"frames must contain 2..{MAX_VOICE_FRAMES_PER_STREAM} VoiceFrameDigest records.")
        for f in frames:
            if not isinstance(f, VoiceFrameDigest):
                raise TypeError("All frames must be VoiceFrameDigest instances.")
        vec = _validate_voice_vector(observed_voice_vector_milli, "observed_voice_vector_milli")
        if not _is_strict_int(acoustic_liveness_bps) or not (0 <= acoustic_liveness_bps <= BPS_DENOMINATOR):
            raise ValueError("acoustic_liveness_bps must be an int in 0..10000.")
        if not isinstance(audible_band_transcript, str) or not audible_band_transcript.strip():
            raise ValueError("audible_band_transcript must be a non-empty string.")
        if not isinstance(wideband_asr_transcript, str) or not wideband_asr_transcript.strip():
            raise ValueError("wideband_asr_transcript must be a non-empty string.")

        s_nonce = secrets.token_urlsafe(24) if stream_nonce is None else stream_nonce
        if not isinstance(s_nonce, str) or not (16 <= len(s_nonce) <= 96) or not _B64URL_RE.match(s_nonce):
            raise ValueError("stream_nonce must be 16..96 base64url chars.")

        frame_root = compute_rfc6962_merkle_root(tuple(compute_voice_frame_leaf_hash(f) for f in frames))
        tot_aud = sum(f.audible_energy_milli for f in frames)
        tot_ult = sum(f.ultrasonic_energy_milli for f in frames)
        aud_sha = hashlib.sha256(audible_band_transcript.encode("utf-8")).hexdigest()
        wide_sha = hashlib.sha256(wideband_asr_transcript.encode("utf-8")).hexdigest()
        dev_low = capture_device_id.lower()

        header = {
            "acoustic_liveness_bps": acoustic_liveness_bps,
            "alg": "HKDF-HMAC-SHA512",
            "audible_sha256": aud_sha,
            "capture_device_id": dev_low,
            "challenge_nonce": challenge_nonce,
            "frame_chain_merkle_root": frame_root,
            "frame_count": len(frames),
            "last_frame_ms": frames[-1].captured_at_ms,
            "observed_vector_milli": list(vec),
            "stream_nonce": s_nonce,
            "tenant_id": tenant_id,
            "total_audible_energy_milli": tot_aud,
            "total_ultrasonic_energy_milli": tot_ult,
            "v": 1,
            "wideband_sha256": wide_sha,
        }
        raw_hdr = json.dumps(header, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        b64_hdr = base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii")
        subkey = _derive_audio_capture_subkey(
            audio_hardware_secret_512=self._secret,
            tenant_id=tenant_id,
            capture_device_id=dev_low,
        )
        mac = hmac.new(subkey, f"vstream1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        b64_mac = base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")
        return f"vstream1.{b64_hdr}.{b64_mac}"


class CryptographicRealtimeVoiceBiometricGuard:
    """Enforces `INV-REALTIME-VOICE-STREAM-CLONE-36` across voice-authorized tool invocations."""

    def __init__(
        self,
        *,
        audio_hardware_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        subject_blinder: Callable[[str, str], str] | None = None,
        tombstoned_generation_lookup: Callable[[str, str], int | None] | None = None,
        subject_generation_bounds_lookup: Callable[[str, str], tuple[int, int]] | None = None,
        clock: Callable[[], float] = time.time,
        challenge_ttl_ms: int = DEFAULT_CHALLENGE_TTL_MS,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
        if not isinstance(audio_hardware_secret_512, (bytes, bytearray)) or len(audio_hardware_secret_512) != 64:
            raise ValueError("audio_hardware_secret_512 must be exactly 64 bytes.")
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
        if subject_blinder is not None and not callable(subject_blinder):
            raise TypeError("subject_blinder must be callable or None.")
        if tombstoned_generation_lookup is not None and not callable(tombstoned_generation_lookup):
            raise TypeError("tombstoned_generation_lookup must be callable or None.")
        if subject_generation_bounds_lookup is not None and not callable(subject_generation_bounds_lookup):
            raise TypeError("subject_generation_bounds_lookup must be callable or None.")
        if not callable(clock):
            raise TypeError("clock must be callable.")
        if not _is_strict_int(challenge_ttl_ms) or not (1_000 <= challenge_ttl_ms <= 120_000):
            raise ValueError("challenge_ttl_ms must be an int in 1000..120000.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms < 1_000:
            raise ValueError("max_proof_age_ms must be an int >= 1000.")

        self._hw_secret = bytes(audio_hardware_secret_512)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold_custody = threshold_custody
        self._subject_blinder = subject_blinder
        self._tombstone_lookup = tombstoned_generation_lookup
        self._bounds_lookup = subject_generation_bounds_lookup
        self._clock = clock
        self._challenge_ttl_ms = challenge_ttl_ms
        self._max_proof_age_ms = max_proof_age_ms

        self._lock = threading.Lock()
        self._last_ms = 0
        self._voice_epoch = 1
        self._min_valid_voice_epoch = 1
        self._registered_secrets: list[str] = []
        # tenant_id -> blinded_speaker_id -> (EnrolledVoiceProfile, enrolled_by_token_id)
        self._profiles_by_tenant: dict[str, dict[str, tuple[EnrolledVoiceProfile, str]]] = {}
        # tenant_id -> challenge_id -> (LiveVocalChallenge, consumed_bool)
        self._challenges_by_tenant: dict[str, dict[str, tuple[LiveVocalChallenge, bool]]] = {}
        self._used_stream_nonces_by_tenant: dict[str, dict[str, int]] = {}
        self._consumed_seqs_by_tenant: dict[str, dict[int, None]] = {}
        self._evicted_seq_watermark_by_tenant: dict[str, int] = {}

    def _now_ms_locked(self) -> int:
        if self._clock is time.time:
            raw_ms = time.time_ns() // 1_000_000
        else:
            raw_val = self._clock()
            if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                raise RealtimeVoiceBiometricError("Clock must return a strict int or finite float.")
            if isinstance(raw_val, int):
                raw_ms = raw_val * 1_000 if raw_val < 10_000_000_000 else raw_val
            else:
                if not math.isfinite(raw_val) or raw_val < 0:
                    raise RealtimeVoiceBiometricError("Clock returned non-finite or negative timestamp.")
                raw_ms = round(raw_val * 1_000)
        if raw_ms < 0:
            raise RealtimeVoiceBiometricError("Clock returned negative timestamp.")
        if raw_ms < self._last_ms:
            raw_ms = self._last_ms
        self._last_ms = raw_ms
        return raw_ms

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicRealtimeVoiceBiometricGuard requires an ACTIVE signing key.")

    def _require_gdpr_wiring(self) -> None:
        if self._subject_blinder is None or (self._tombstone_lookup is None and self._bounds_lookup is None):
            raise RealtimeVoiceBiometricError(
                "Biometric voiceprint storage requires live GDPR subject_blinder and tombstone_generation_lookup callbacks."
            )

    def _blind_and_check_speaker(self, tenant_id: str, speaker_subject_id: str) -> tuple[str, int]:
        self._require_gdpr_wiring()
        assert self._subject_blinder is not None
        blinded = _validate_hex64(self._subject_blinder(tenant_id, speaker_subject_id), "blinded_speaker_id")
        cur_gen = 1
        if self._bounds_lookup is not None:
            tomb_gen, max_valid_gen = self._bounds_lookup(tenant_id, blinded)
            if not _is_strict_int(tomb_gen) or not _is_strict_int(max_valid_gen) or max_valid_gen < 1:
                raise VoiceTombstoneQuarantineError("Invalid GDPR generation bounds returned for speaker.")
            if tomb_gen > 0 and tomb_gen >= max_valid_gen:
                raise VoiceTombstoneQuarantineError("Speaker biometric profile is GDPR-tombstoned.")
            cur_gen = max_valid_gen
        elif self._tombstone_lookup is not None:
            t_gen = self._tombstone_lookup(tenant_id, blinded)
            if t_gen is not None and t_gen > 0:
                raise VoiceTombstoneQuarantineError("Speaker biometric profile is GDPR-tombstoned.")
        return blinded, cur_gen

    def _assert_blinded_speaker_live(self, tenant_id: str, blinded_speaker_id: str, pinned_gen: int) -> None:
        self._require_gdpr_wiring()
        if self._bounds_lookup is not None:
            tomb_gen, max_valid_gen = self._bounds_lookup(tenant_id, blinded_speaker_id)
            if not _is_strict_int(tomb_gen) or not _is_strict_int(max_valid_gen):
                raise VoiceTombstoneQuarantineError("Invalid GDPR generation bounds for voiceprint.")
            if tomb_gen >= pinned_gen or pinned_gen > max_valid_gen:
                raise VoiceTombstoneQuarantineError(
                    f"Voiceprint generation {pinned_gen} invalidated by GDPR subject erasure (tombstone_gen={tomb_gen})."
                )
        elif self._tombstone_lookup is not None:
            t_gen = self._tombstone_lookup(tenant_id, blinded_speaker_id)
            if t_gen is not None and t_gen >= pinned_gen:
                raise VoiceTombstoneQuarantineError(
                    f"Voiceprint generation {pinned_gen} invalidated by GDPR subject erasure."
                )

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
            if _is_forbidden_voice_codepoint(code, cat, allow_ws=False):
                raise ValueError(
                    "secret_value cannot contain C0/C1 control, Tag, Variation-Selector, format, or surrogate chars."
                )
        with self._lock:
            if secret_value not in self._registered_secrets:
                self._registered_secrets.append(secret_value)

    def rotate_voice_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._voice_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_voice_epoch = self._voice_epoch
            new_ep = self._voice_epoch
            min_ep = self._min_valid_voice_epoch
        self._audit.append(
            tenant_id="system",
            actor="realtime-voice-guard",
            action="REALTIME_VOICE_EPOCH_ROTATED",
            details={
                "invalidate_previous_epochs": invalidate_previous_epochs,
                "min_valid_voice_epoch": min_ep,
                "new_voice_epoch": new_ep,
            },
        )
        return new_ep

    @staticmethod
    def _requires_shamir_for_profile_update(prev: EnrolledVoiceProfile, new: EnrolledVoiceProfile) -> bool:
        if new.voiceprint_vector_milli != prev.voiceprint_vector_milli:
            return True
        if new.min_speaker_match_bps < prev.min_speaker_match_bps:
            return True
        if new.min_acoustic_liveness_bps < prev.min_acoustic_liveness_bps:
            return True
        if new.max_ultrasonic_energy_bps > prev.max_ultrasonic_energy_bps:
            return True
        if new.max_inter_frame_gap_ms > prev.max_inter_frame_gap_ms:
            return True
        if new.max_inaudible_token_divergence > prev.max_inaudible_token_divergence:
            return True
        if prev.allowed_capture_device_ids and (
            not new.allowed_capture_device_ids or not new.allowed_capture_device_ids.issubset(prev.allowed_capture_device_ids)
        ):
            return True
        return False

    def enroll_speaker_voiceprint(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        speaker_subject_id: str,
        voiceprint_vector_milli: Sequence[int],
        min_speaker_match_bps: int = 9_200,
        min_acoustic_liveness_bps: int = 9_000,
        max_ultrasonic_energy_bps: int = 250,
        max_inter_frame_gap_ms: int = 120,
        max_inaudible_token_divergence: int = 0,
        allowed_capture_device_ids: Sequence[str] = (),
        sealed_break_glass_receipt: str | None = None,
    ) -> EnrolledVoiceProfile:
        """Enroll or Shamir-ratchet an HKDF-blinded GDPR-linked speaker voiceprint."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_subject_id(speaker_subject_id)
        vec = _validate_voice_vector(voiceprint_vector_milli)
        if not _is_strict_int(min_speaker_match_bps) or not (7_000 <= min_speaker_match_bps <= BPS_DENOMINATOR):
            raise ValueError("min_speaker_match_bps must be an int in 7000..10000.")
        if not _is_strict_int(min_acoustic_liveness_bps) or not (7_000 <= min_acoustic_liveness_bps <= BPS_DENOMINATOR):
            raise ValueError("min_acoustic_liveness_bps must be an int in 7000..10000.")
        if not _is_strict_int(max_ultrasonic_energy_bps) or not (0 <= max_ultrasonic_energy_bps <= 3_000):
            raise ValueError("max_ultrasonic_energy_bps must be an int in 0..3000.")
        if not _is_strict_int(max_inter_frame_gap_ms) or not (10 <= max_inter_frame_gap_ms <= 1_000):
            raise ValueError("max_inter_frame_gap_ms must be an int in 10..1000.")
        if not _is_strict_int(max_inaudible_token_divergence) or not (0 <= max_inaudible_token_divergence <= 3):
            raise ValueError("max_inaudible_token_divergence must be an int in 0..3.")
        if not isinstance(allowed_capture_device_ids, Sequence) or isinstance(allowed_capture_device_ids, (str, bytes)):
            raise TypeError("allowed_capture_device_ids must be a Sequence of device IDs.")
        if len(allowed_capture_device_ids) > MAX_CAPTURE_DEVICES_PER_SPEAKER:
            raise ValueError(f"allowed_capture_device_ids cannot exceed {MAX_CAPTURE_DEVICES_PER_SPEAKER} devices.")
        clean_devs = frozenset(_validate_id(d, "capture_device_id").lower() for d in allowed_capture_device_ids)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="voice_biometric:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=70) as settle:
            settle(70)

        blinded_id, subj_gen = self._blind_and_check_speaker(expected_tenant_id, speaker_subject_id)
        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            existing_tup = self._profiles_by_tenant.get(expected_tenant_id, {}).get(blinded_id)

        _scan_voice_items(
            (claims.subject, speaker_subject_id, *sorted(clean_devs)),
            registered_secrets=secrets_snap,
            context_label=f"VoiceEnrollMeta:{blinded_id[:12]}",
        )

        candidate_profile = EnrolledVoiceProfile(
            tenant_id=expected_tenant_id,
            blinded_speaker_id=blinded_id,
            speaker_key_generation=subj_gen,
            voiceprint_vector_milli=vec,
            min_speaker_match_bps=min_speaker_match_bps,
            min_acoustic_liveness_bps=min_acoustic_liveness_bps,
            max_ultrasonic_energy_bps=max_ultrasonic_energy_bps,
            max_inter_frame_gap_ms=max_inter_frame_gap_ms,
            max_inaudible_token_divergence=max_inaudible_token_divergence,
            allowed_capture_device_ids=clean_devs,
            pin_generation=1 if existing_tup is None else (existing_tup[0].pin_generation + 1),
        )

        # Require Shamir break-glass whenever replacing vector or relaxing thresholds on ANY existing profile
        # (including across GDPR re-onboarding generations so re-onboarding cannot weaken prior biometric pins!).
        needs_bg = (
            existing_tup is not None
            and self._requires_shamir_for_profile_update(existing_tup[0], candidate_profile)
        )
        if needs_bg:
            if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                raise RealtimeVoiceBiometricError(
                    "Replacing voiceprint vector or relaxing voice biometric thresholds requires a Shamir break-glass receipt."
                )
            try:
                self._threshold_custody.verify_break_glass_receipt(
                    sealed_break_glass_receipt=sealed_break_glass_receipt,
                    expected_tenant_id=expected_tenant_id,
                    expected_action_name=VOICE_BIOMETRIC_REENROLL_ACTION,
                    expected_action_payload=candidate_profile.canonical_shamir_dict(),
                    consume_once=False,
                )
            except BreakGlassReceiptError as exc:
                raise RealtimeVoiceBiometricError(f"Shamir break-glass verification failed: {exc}") from exc

        with self._lock:
            if expected_tenant_id not in self._profiles_by_tenant and len(self._profiles_by_tenant) >= MAX_TRACKED_TENANTS:
                raise RealtimeVoiceBiometricError("Maximum tracked tenants reached in VoiceBiometricGuard.")
            t_profs = self._profiles_by_tenant.setdefault(expected_tenant_id, {})
            live_tup = t_profs.get(blinded_id)
            if blinded_id not in t_profs and len(t_profs) >= MAX_SPEAKERS_PER_TENANT:
                raise RealtimeVoiceBiometricError("Maximum enrolled speakers per tenant reached.")

            final_gen = 1 if live_tup is None else (live_tup[0].pin_generation + 1)
            final_profile = EnrolledVoiceProfile(
                tenant_id=expected_tenant_id,
                blinded_speaker_id=blinded_id,
                speaker_key_generation=subj_gen,
                voiceprint_vector_milli=vec,
                min_speaker_match_bps=min_speaker_match_bps,
                min_acoustic_liveness_bps=min_acoustic_liveness_bps,
                max_ultrasonic_energy_bps=max_ultrasonic_energy_bps,
                max_inter_frame_gap_ms=max_inter_frame_gap_ms,
                max_inaudible_token_divergence=max_inaudible_token_divergence,
                allowed_capture_device_ids=clean_devs,
                pin_generation=final_gen,
            )
            live_needs_bg = (
                live_tup is not None
                and self._requires_shamir_for_profile_update(live_tup[0], final_profile)
            )
            if live_needs_bg:
                if self._threshold_custody is None or not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise RealtimeVoiceBiometricError("Concurrent voiceprint update requires Shamir break-glass.")
                try:
                    self._threshold_custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_name=VOICE_BIOMETRIC_REENROLL_ACTION,
                        expected_action_payload=final_profile.canonical_shamir_dict(),
                        consume_once=True,
                    )
                except BreakGlassReceiptError as exc:
                    raise RealtimeVoiceBiometricError(f"Shamir break-glass commit failed: {exc}") from exc

            t_profs[blinded_id] = (final_profile, claims.token_id)
            self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="VOICE_BIOMETRIC_PROFILE_ENROLLED",
                details={
                    "blinded_speaker_id": blinded_id,
                    "pin_generation": final_gen,
                    "shamir_break_glass_used": live_needs_bg,
                    "speaker_key_generation": subj_gen,
                    "vector_dim": len(vec),
                },
            )
        return final_profile

    def _assert_argument_speaker_matches(
        self,
        *,
        tenant_id: str,
        blinded_speaker_id: str,
        authorized_arguments: Mapping[str, object],
    ) -> None:
        raw_arg_spk = authorized_arguments.get("speaker_subject_id")
        if raw_arg_spk is None:
            return
        if not isinstance(raw_arg_spk, str) or not raw_arg_spk.strip():
            raise RealtimeVoiceBiometricError("authorized_arguments['speaker_subject_id'] must be a non-empty string.")
        if raw_arg_spk.strip().lower().startswith("{{handle:"):
            raise RealtimeVoiceBiometricError(
                "Unresolved confidential handle in authorized_arguments['speaker_subject_id'] rejected."
            )
        _validate_subject_id(raw_arg_spk, "authorized_arguments['speaker_subject_id']")
        assert self._subject_blinder is not None
        arg_blinded = self._subject_blinder(tenant_id, raw_arg_spk)
        if not hmac.compare_digest(arg_blinded.encode("ascii"), blinded_speaker_id.encode("ascii")):
            raise RealtimeVoiceBiometricError(
                "authorized_arguments['speaker_subject_id'] mismatch against live voice speaker_subject_id!"
            )

    def issue_live_vocal_challenge(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        speaker_subject_id: str,
        session_id: str,
        tool_name: str,
        authorized_arguments: Mapping[str, object],
    ) -> LiveVocalChallenge:
        """Issue a short-lived non-precomputable spoken challenge phrase bound to `(tool_name, authorized_arguments)`."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_subject_id(speaker_subject_id)
        _validate_session_id(session_id)
        _validate_id(tool_name, "tool_name")
        action_sha = compute_authorized_voice_action_sha256(tool_name=tool_name, arguments=authorized_arguments)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="voice_biometric:verify",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=40) as settle:
            settle(40)

        blinded_id, _ = self._blind_and_check_speaker(expected_tenant_id, speaker_subject_id)
        with self._lock:
            secrets_snap = tuple(self._registered_secrets)
            prof_tup = self._profiles_by_tenant.get(expected_tenant_id, {}).get(blinded_id)
            if prof_tup is None:
                raise RealtimeVoiceBiometricError("Speaker is not enrolled for voice biometric verification.")
            prof, _ = prof_tup
        self._assert_blinded_speaker_live(expected_tenant_id, blinded_id, prof.speaker_key_generation)
        self._assert_argument_speaker_matches(
            tenant_id=expected_tenant_id,
            blinded_speaker_id=blinded_id,
            authorized_arguments=authorized_arguments,
        )

        arg_scan_strs = _collect_argument_scan_strings(authorized_arguments)
        _scan_voice_items(
            (claims.subject, speaker_subject_id, session_id, tool_name, *arg_scan_strs),
            registered_secrets=secrets_snap,
            context_label="VoiceChallengeMeta",
        )

        pool = list(_CHALLENGE_PHRASE_VOCAB)
        words: list[str] = []
        for _ in range(4):
            idx = secrets.randbelow(len(pool))
            words.append(pool.pop(idx))
        chall_id = f"vchall-{secrets.token_hex(12)}"
        chall_nonce = secrets.token_urlsafe(24)

        with self._lock:
            now_ms = self._now_ms_locked()
            if expected_tenant_id not in self._challenges_by_tenant and len(self._challenges_by_tenant) >= MAX_TRACKED_TENANTS:
                raise RealtimeVoiceBiometricError("Maximum tracked tenants reached in vocal challenge table.")
            t_challs = self._challenges_by_tenant.setdefault(expected_tenant_id, {})
            expired_ids = [cid for cid, (c_obj, _) in t_challs.items() if now_ms > c_obj.expires_at_ms]
            for cid in expired_ids:
                del t_challs[cid]
            if len(t_challs) >= MAX_ACTIVE_VOICE_CHALLENGES_PER_TENANT:
                raise VoiceReplayOrFrameSpliceError(
                    "Active unexpired vocal challenge table saturated; failing closed against challenge eviction."
                )
            chall = LiveVocalChallenge(
                tenant_id=expected_tenant_id,
                challenge_id=chall_id,
                challenge_nonce=chall_nonce,
                blinded_speaker_id=blinded_id,
                session_id=session_id,
                tool_name=tool_name,
                authorized_action_sha256=action_sha,
                challenge_phrase_words=tuple(words),
                issued_at_ms=now_ms,
                expires_at_ms=now_ms + self._challenge_ttl_ms,
            )
            t_challs[chall_id] = (chall, False)
        return chall

    @staticmethod
    def _verify_zero_float_cosine_similarity(
        enrolled_vec: Sequence[int],
        observed_vec: Sequence[int],
        min_match_bps: int,
    ) -> int:
        if len(enrolled_vec) != len(observed_vec):
            raise VoiceDeepfakeOrMismatchError(
                f"Voiceprint dimension mismatch ({len(observed_vec)} != {len(enrolled_vec)})."
            )
        dot = 0
        norm_a_sq = 0
        norm_b_sq = 0
        for a, b in zip(enrolled_vec, observed_vec):
            dot += a * b
            norm_a_sq += a * a
            norm_b_sq += b * b
        if norm_a_sq <= 0 or norm_b_sq <= 0 or dot <= 0:
            raise VoiceDeepfakeOrMismatchError("Negative or zero voiceprint cosine similarity rejected.")

        lhs = dot * dot * (BPS_DENOMINATOR * BPS_DENOMINATOR)
        rhs = (min_match_bps * min_match_bps) * norm_a_sq * norm_b_sq
        sim_bps = math.isqrt(lhs // (norm_a_sq * norm_b_sq))
        if lhs < rhs:
            raise VoiceDeepfakeOrMismatchError(
                f"Speaker biometric cosine similarity {sim_bps} bps < required {min_match_bps} bps (clone/impostor blocked)."
            )
        return min(sim_bps, BPS_DENOMINATOR)

    def _verify_vstream1_receipt(
        self,
        *,
        signed_voice_stream_receipt: str,
        expected_tenant_id: str,
        expected_capture_device_id: str,
        expected_challenge_nonce: str,
        expected_frame_root: str,
        expected_frame_count: int,
        expected_last_frame_ms: int,
        expected_total_audible_milli: int,
        expected_total_ultrasonic_milli: int,
        expected_audible_sha256: str,
        expected_wideband_sha256: str,
    ) -> tuple[tuple[int, ...], int]:
        if not isinstance(signed_voice_stream_receipt, str) or not signed_voice_stream_receipt.isascii():
            raise RealtimeVoiceProofError("signed_voice_stream_receipt must be a non-empty ASCII string.")
        parts = signed_voice_stream_receipt.split(".")
        if len(parts) != 3 or parts[0] != "vstream1" or not parts[1] or not parts[2]:
            raise RealtimeVoiceProofError("Malformed vstream1 voice stream receipt envelope.")
        b64_hdr, b64_mac = parts[1], parts[2]
        if not _B64URL_RE.match(b64_hdr) or not _B64URL_RE.match(b64_mac):
            raise RealtimeVoiceProofError("Non-canonical base64url characters in vstream1 receipt.")
        try:
            pad_hdr = b64_hdr + ("=" * (-len(b64_hdr) % 4))
            raw_hdr = base64.urlsafe_b64decode(pad_hdr.encode("ascii"))
            if base64.urlsafe_b64encode(raw_hdr).rstrip(b"=").decode("ascii") != b64_hdr:
                raise RealtimeVoiceProofError("Non-canonical base64url trailing bits in vstream1 header.")
            pad_mac = b64_mac + ("=" * (-len(b64_mac) % 4))
            raw_mac = base64.urlsafe_b64decode(pad_mac.encode("ascii"))
            if base64.urlsafe_b64encode(raw_mac).rstrip(b"=").decode("ascii") != b64_mac or len(raw_mac) != 64:
                raise RealtimeVoiceProofError("Non-canonical base64url MAC in vstream1 receipt.")
        except RealtimeVoiceProofError:
            raise
        except Exception as exc:
            raise RealtimeVoiceProofError(f"Failed to decode vstream1 receipt: {exc}") from exc

        dev_low = expected_capture_device_id.lower()
        subkey = _derive_audio_capture_subkey(
            audio_hardware_secret_512=self._hw_secret,
            tenant_id=expected_tenant_id,
            capture_device_id=dev_low,
        )
        expected_mac = hmac.new(subkey, f"vstream1.{b64_hdr}".encode("ascii"), hashlib.sha512).digest()
        if not hmac.compare_digest(raw_mac, expected_mac):
            raise RealtimeVoiceProofError("vstream1 hardware HKDF-HMAC-SHA512 authentication failed.")

        try:
            hdr_txt = raw_hdr.decode("utf-8")
            _precheck_json_nesting_depth(hdr_txt, 8)
            hdr = json.loads(hdr_txt, object_pairs_hook=_reject_duplicate_json_keys)
        except RealtimeVoiceProofError:
            raise
        except Exception as exc:
            raise RealtimeVoiceProofError(f"Malformed vstream1 JSON header: {exc}") from exc

        if not isinstance(hdr, dict) or frozenset(hdr.keys()) != _EXPECTED_VSTREAM1_HEADER_KEYS:
            raise RealtimeVoiceProofError("vstream1 header keys mismatch strict schema.")
        if not _is_strict_int(hdr.get("v")) or hdr.get("v") != 1 or hdr.get("alg") != "HKDF-HMAC-SHA512":
            raise RealtimeVoiceProofError("Unsupported vstream1 version or algorithm.")
        if not hmac.compare_digest(str(hdr.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise RealtimeVoiceProofError("vstream1 tenant_id mismatch.")
        if str(hdr.get("capture_device_id", "")).lower() != dev_low:
            raise RealtimeVoiceProofError("vstream1 capture_device_id mismatch.")
        if not hmac.compare_digest(str(hdr.get("challenge_nonce", "")).encode("ascii"), expected_challenge_nonce.encode("ascii")):
            raise VoiceReplayOrFrameSpliceError("vstream1 challenge_nonce mismatch (audio replay blocked).")
        if hdr.get("frame_chain_merkle_root") != expected_frame_root:
            raise VoiceReplayOrFrameSpliceError("vstream1 frame_chain_merkle_root mismatch (frame splice blocked).")
        if (
            not _is_strict_int(hdr.get("frame_count"))
            or hdr.get("frame_count") != expected_frame_count
            or not _is_strict_int(hdr.get("last_frame_ms"))
            or hdr.get("last_frame_ms") != expected_last_frame_ms
        ):
            raise VoiceReplayOrFrameSpliceError("vstream1 frame_count/last_frame_ms mismatch.")
        if (
            not _is_strict_int(hdr.get("total_audible_energy_milli"))
            or hdr.get("total_audible_energy_milli") != expected_total_audible_milli
            or not _is_strict_int(hdr.get("total_ultrasonic_energy_milli"))
            or hdr.get("total_ultrasonic_energy_milli") != expected_total_ultrasonic_milli
        ):
            raise PsychoacousticInjectionBlockedError("vstream1 spectral energy totals mismatch.")
        if hdr.get("audible_sha256") != expected_audible_sha256 or hdr.get("wideband_sha256") != expected_wideband_sha256:
            raise PsychoacousticInjectionBlockedError("vstream1 transcript SHA-256 mismatch.")

        obs_vec = _validate_voice_vector(hdr.get("observed_vector_milli"), "vstream1.observed_vector_milli")
        liveness_bps = hdr.get("acoustic_liveness_bps")
        s_nonce = hdr.get("stream_nonce")
        if not _is_strict_int(liveness_bps) or not (0 <= liveness_bps <= BPS_DENOMINATOR):
            raise RealtimeVoiceProofError("Invalid acoustic_liveness_bps in vstream1 receipt.")
        if not isinstance(s_nonce, str) or not (16 <= len(s_nonce) <= 96) or not _B64URL_RE.match(s_nonce):
            raise RealtimeVoiceProofError("Invalid stream_nonce in vstream1 receipt.")
        assert isinstance(liveness_bps, int)

        with self._lock:
            now_ms = self._now_ms_locked()
            if expected_last_frame_ms > now_ms:
                raise VoiceReplayOrFrameSpliceError("vstream1 last_frame_ms is future-dated against monotonic clock.")
            if (
                expected_tenant_id not in self._used_stream_nonces_by_tenant
                and len(self._used_stream_nonces_by_tenant) >= MAX_TRACKED_TENANTS
            ):
                raise RealtimeVoiceProofError("Maximum tracked tenants reached in vstream1 nonce table.")
            t_nonces = self._used_stream_nonces_by_tenant.setdefault(expected_tenant_id, {})
            expired_k = [k for k, exp in t_nonces.items() if now_ms > exp]
            for k in expired_k:
                del t_nonces[k]
            if s_nonce in t_nonces:
                raise VoiceReplayOrFrameSpliceError("Replayed vstream1 stream_nonce rejected.")
            if len(t_nonces) >= MAX_USED_STREAM_NONCES_PER_TENANT:
                raise VoiceReplayOrFrameSpliceError("Unexpired vstream1 nonce cache saturated; failing closed.")
            t_nonces[s_nonce] = now_ms + self._challenge_ttl_ms + 5_000
        return obs_vec, liveness_bps

    def verify_live_voice_stream(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        speaker_subject_id: str,
        challenge_id: str,
        session_id: str,
        tool_name: str,
        authorized_arguments: Mapping[str, object],
        capture_device_id: str,
        frames: Sequence[VoiceFrameDigest],
        audible_band_transcript: str,
        wideband_asr_transcript: str,
        signed_voice_stream_receipt: str,
    ) -> VerifiedRealtimeVoiceOutcome:
        """Verify live challenge-response, frame-chain continuity, zero-float voiceprint, and psychoacoustic safety."""
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_subject_id(speaker_subject_id)
        _validate_id(challenge_id, "challenge_id")
        _validate_session_id(session_id)
        _validate_id(tool_name, "tool_name")
        _validate_id(capture_device_id, "capture_device_id")
        if (
            not isinstance(frames, Sequence)
            or isinstance(frames, (str, bytes))
            or not (2 <= len(frames) <= MAX_VOICE_FRAMES_PER_STREAM)
        ):
            raise ValueError(f"frames must contain 2..{MAX_VOICE_FRAMES_PER_STREAM} VoiceFrameDigest records.")
        for f in frames:
            if not isinstance(f, VoiceFrameDigest):
                raise TypeError("All frames must be VoiceFrameDigest instances.")
        if not isinstance(audible_band_transcript, str) or not audible_band_transcript.strip() or len(audible_band_transcript) > 4_096 or "\x00" in audible_band_transcript:
            raise ValueError("audible_band_transcript must be a non-empty NUL-free string <= 4096 chars.")
        if not isinstance(wideband_asr_transcript, str) or not wideband_asr_transcript.strip() or len(wideband_asr_transcript) > 4_096 or "\x00" in wideband_asr_transcript:
            raise ValueError("wideband_asr_transcript must be a non-empty NUL-free string <= 4096 chars.")

        action_sha = compute_authorized_voice_action_sha256(tool_name=tool_name, arguments=authorized_arguments)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="voice_biometric:verify",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=95) as settle:
            settle(95)

        blinded_id, _ = self._blind_and_check_speaker(expected_tenant_id, speaker_subject_id)
        with self._lock:
            now_ms = self._now_ms_locked()
            prof_tup = self._profiles_by_tenant.get(expected_tenant_id, {}).get(blinded_id)
            if prof_tup is None:
                raise RealtimeVoiceBiometricError("Speaker is not enrolled for voice biometric verification.")
            prof, enrolled_by_tok = prof_tup
            secrets_snap = tuple(self._registered_secrets)
            cur_epoch = self._voice_epoch

            chall_tup = self._challenges_by_tenant.get(expected_tenant_id, {}).get(challenge_id)
            if chall_tup is None:
                raise VoiceReplayOrFrameSpliceError(f"Unknown or expired vocal challenge_id '{challenge_id}'.")
            chall, chall_consumed = chall_tup
            if chall_consumed:
                raise VoiceReplayOrFrameSpliceError(f"One-time vocal challenge '{challenge_id}' was already consumed.")
            if now_ms > chall.expires_at_ms:
                del self._challenges_by_tenant[expected_tenant_id][challenge_id]
                raise VoiceReplayOrFrameSpliceError(f"Vocal challenge '{challenge_id}' expired.")
            if (
                chall.blinded_speaker_id != blinded_id
                or chall.session_id != session_id
                or chall.tool_name != tool_name
                or chall.authorized_action_sha256 != action_sha
            ):
                raise VoiceReplayOrFrameSpliceError(
                    "Vocal challenge binding mismatch against speaker, session, tool_name, or authorized_arguments!"
                )
            # Consume challenge one-time BEFORE evaluating untrusted audio stream so attackers cannot brute-force clones!
            self._challenges_by_tenant[expected_tenant_id][challenge_id] = (chall, True)

        if self._policy.is_token_revoked(enrolled_by_tok):
            raise RealtimeVoiceBiometricError("Admin token that enrolled speaker profile has been revoked.")
        self._assert_blinded_speaker_live(expected_tenant_id, blinded_id, prof.speaker_key_generation)
        self._assert_argument_speaker_matches(
            tenant_id=expected_tenant_id,
            blinded_speaker_id=blinded_id,
            authorized_arguments=authorized_arguments,
        )

        dev_low = capture_device_id.lower()
        if prof.allowed_capture_device_ids and dev_low not in prof.allowed_capture_device_ids:
            raise RealtimeVoiceBiometricError(f"Capture device '{dev_low}' is not allowlisted for speaker.")

        # 1. Scan transcripts + metadata + arguments + cross-field/cross-band permutations against worms and 50-engine secrets!
        arg_scan_strs = _collect_argument_scan_strings(authorized_arguments)
        _scan_voice_items(
            (
                claims.subject,
                speaker_subject_id,
                capture_device_id,
                session_id,
                tool_name,
                *arg_scan_strs,
                audible_band_transcript,
                wideband_asr_transcript,
            ),
            registered_secrets=secrets_snap,
            context_label="VoiceStreamCrossChannel",
        )

        # 2. Verify contiguous monotonic PCM frame indices & inter-frame timestamps (blocks future frames & cut-and-paste splices!)
        if frames[0].frame_index != 0:
            raise VoiceReplayOrFrameSpliceError("Voice stream must start at frame_index == 0.")
        if (
            frames[0].captured_at_ms < chall.issued_at_ms
            or frames[-1].captured_at_ms > chall.expires_at_ms
            or frames[-1].captured_at_ms > now_ms
        ):
            raise VoiceReplayOrFrameSpliceError(
                "Audio frames captured outside live [issued_at_ms, min(now_ms, expires_at_ms)] window (replay/future-frame blocked)."
            )
        for idx in range(1, len(frames)):
            prev_f, cur_f = frames[idx - 1], frames[idx]
            if cur_f.frame_index != idx:
                raise VoiceReplayOrFrameSpliceError(
                    f"Non-contiguous frame_index {cur_f.frame_index} != {idx} (audio splice detected)."
                )
            gap_ms = cur_f.captured_at_ms - prev_f.captured_at_ms
            if gap_ms <= 0 or gap_ms > prof.max_inter_frame_gap_ms:
                raise VoiceReplayOrFrameSpliceError(
                    f"Invalid inter-frame timestamp gap {gap_ms} ms (expected 1..{prof.max_inter_frame_gap_ms} ms)."
                )

        frame_root = compute_rfc6962_merkle_root(tuple(compute_voice_frame_leaf_hash(f) for f in frames))
        tot_aud = sum(f.audible_energy_milli for f in frames)
        tot_ult = sum(f.ultrasonic_energy_milli for f in frames)
        tot_spec = tot_aud + tot_ult
        if tot_aud <= 0 or tot_spec <= 0:
            raise VoiceDeepfakeOrMismatchError("Silent audio stream with zero audible speech energy rejected.")

        aud_sha = hashlib.sha256(audible_band_transcript.encode("utf-8")).hexdigest()
        wide_sha = hashlib.sha256(wideband_asr_transcript.encode("utf-8")).hexdigest()

        # 3. Verify `vstream1` hardware capture receipt!
        obs_vec, liveness_bps = self._verify_vstream1_receipt(
            signed_voice_stream_receipt=signed_voice_stream_receipt,
            expected_tenant_id=expected_tenant_id,
            expected_capture_device_id=dev_low,
            expected_challenge_nonce=chall.challenge_nonce,
            expected_frame_root=frame_root,
            expected_frame_count=len(frames),
            expected_last_frame_ms=frames[-1].captured_at_ms,
            expected_total_audible_milli=tot_aud,
            expected_total_ultrasonic_milli=tot_ult,
            expected_audible_sha256=aud_sha,
            expected_wideband_sha256=wide_sha,
        )

        # 4. Per-frame AND stream-wide ultrasonic energy ceiling (defeats burst-dilution DolphinAttack!)
        for f in frames:
            if f.audible_energy_milli <= 0 and f.ultrasonic_energy_milli > 0:
                self._containment.record_tenant_anomaly(expected_tenant_id, "UltrasonicBurstInSilentFrameBlocked")
                raise PsychoacousticInjectionBlockedError(
                    f"Silent frame {f.frame_index} carries non-zero ultrasonic carrier energy ({f.ultrasonic_energy_milli} milli)."
                )
            f_spec = f.audible_energy_milli + f.ultrasonic_energy_milli
            if f_spec > 0 and (f.ultrasonic_energy_milli * BPS_DENOMINATOR) > (prof.max_ultrasonic_energy_bps * f_spec):
                f_ult_bps = (f.ultrasonic_energy_milli * BPS_DENOMINATOR + f_spec - 1) // f_spec
                self._containment.record_tenant_anomaly(expected_tenant_id, "PerFrameUltrasonicBurstBlocked")
                raise PsychoacousticInjectionBlockedError(
                    f"Per-frame ultrasonic burst in frame {f.frame_index} ({f_ult_bps} bps > {prof.max_ultrasonic_energy_bps} bps) blocked."
                )

        ult_bps = 0 if tot_ult == 0 else (tot_ult * BPS_DENOMINATOR + tot_spec - 1) // tot_spec
        if (tot_ult * BPS_DENOMINATOR) > (prof.max_ultrasonic_energy_bps * tot_spec):
            self._containment.record_tenant_anomaly(expected_tenant_id, "UltrasonicDolphinAttackBlocked")
            raise PsychoacousticInjectionBlockedError(
                f"Ultrasonic energy {ult_bps} bps exceeds ceiling {prof.max_ultrasonic_energy_bps} bps (DolphinAttack blocked)."
            )

        aud_norm = _strip_marks_cf_and_nfkc(_unquote_fixed_point(audible_band_transcript))
        wide_norm = _strip_marks_cf_and_nfkc(_unquote_fixed_point(wideband_asr_transcript))
        if _VOCAL_REFUSAL_RE.search(aud_norm) or _VOCAL_REFUSAL_RE.search(wide_norm):
            raise VoiceReplayOrFrameSpliceError(
                "Spoken refusal or negation phrase detected in voice transcript — failing closed against coerced approval."
            )

        aud_words = _tokenize_voice_transcript(aud_norm)
        wide_words = _tokenize_voice_transcript(wide_norm)

        # Spoken challenge phrase words MUST appear as exact tokens monotonically in BOTH audible AND wideband speech!
        for band_label, band_tokens in (
            ("audible_band_transcript", aud_words),
            ("wideband_asr_transcript", wide_words),
        ):
            scan_pos = 0
            for req_w in chall.challenge_phrase_words:
                try:
                    found_idx = band_tokens.index(req_w.lower(), scan_pos)
                except ValueError as exc:
                    raise VoiceReplayOrFrameSpliceError(
                        f"Spoken challenge word '{req_w}' missing or out-of-order in {band_label}."
                    ) from exc
                scan_pos = found_idx + 1

        # Bidirectional ordered Wagner-Fischer token edit distance blocks hidden insertions, audible "DO NOT" deletions,
        # sign flips ("50000" vs "-50000"), and word-order swaps!
        edit_dist = _token_levenshtein_distance(aud_words, wide_words)
        if edit_dist > prof.max_inaudible_token_divergence:
            self._containment.record_tenant_anomaly(expected_tenant_id, "SubAudibleAsrDivergenceBlocked")
            raise PsychoacousticInjectionBlockedError(
                f"Sub-audible/ultrasonic ASR divergence detected (ordered token edit distance {edit_dist} > "
                f"{prof.max_inaudible_token_divergence})."
            )

        # 5. Acoustic liveness & 100% zero-float biometric cosine similarity!
        if liveness_bps < prof.min_acoustic_liveness_bps:
            self._containment.record_tenant_anomaly(expected_tenant_id, "SyntheticVoiceCloneBlocked")
            raise VoiceDeepfakeOrMismatchError(
                f"Acoustic liveness {liveness_bps} bps < required {prof.min_acoustic_liveness_bps} bps (TTS clone blocked)."
            )
        sim_bps = self._verify_zero_float_cosine_similarity(
            prof.voiceprint_vector_milli,
            obs_vec,
            prof.min_speaker_match_bps,
        )

        with self._lock:
            issued_ms = self._now_ms_locked()
            audit_entry = self._audit.append(
                tenant_id=expected_tenant_id,
                actor=claims.subject,
                action="REALTIME_VOICE_BIOMETRIC_VERIFIED",
                details={
                    "acoustic_liveness_bps": liveness_bps,
                    "authorized_action_sha256": action_sha,
                    "blinded_speaker_id": blinded_id,
                    "capture_device_id": dev_low,
                    "challenge_id": challenge_id,
                    "frame_chain_merkle_root": frame_root,
                    "frame_count": len(frames),
                    "pin_generation": prof.pin_generation,
                    "session_id": session_id,
                    "speaker_key_generation": prof.speaker_key_generation,
                    "speaker_similarity_bps": sim_bps,
                    "tool_name": tool_name,
                    "ultrasonic_energy_bps": ult_bps,
                },
            )

        proof_doc = {
            "acoustic_liveness_bps": liveness_bps,
            "actor_subject": claims.subject,
            "actor_token_id": claims.token_id,
            "audit_entry_hash": audit_entry.entry_hash,
            "audit_seq": audit_entry.seq,
            "authorized_action_sha256": action_sha,
            "blinded_speaker_id": blinded_id,
            "capture_device_id": dev_low,
            "challenge_id": challenge_id,
            "frame_chain_merkle_root": frame_root,
            "frame_count": len(frames),
            "hidden_wideband_token_count": edit_dist,
            "issued_at_ms": issued_ms,
            "pin_generation": prof.pin_generation,
            "session_id": session_id,
            "speaker_key_generation": prof.speaker_key_generation,
            "speaker_similarity_bps": sim_bps,
            "tenant_id": expected_tenant_id,
            "tool_name": tool_name,
            "ultrasonic_energy_bps": ult_bps,
            "voice_epoch": cur_epoch,
        }
        raw_proof = json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        sealed_proof = self._keyring.seal(purpose=VOICE_BIOMETRIC_PROOF_PURPOSE, payload=raw_proof)
        return VerifiedRealtimeVoiceOutcome(
            tenant_id=expected_tenant_id,
            blinded_speaker_id=blinded_id,
            speaker_key_generation=prof.speaker_key_generation,
            session_id=session_id,
            tool_name=tool_name,
            authorized_action_sha256=action_sha,
            speaker_similarity_bps=sim_bps,
            acoustic_liveness_bps=liveness_bps,
            ultrasonic_energy_bps=ult_bps,
            frame_chain_merkle_root=frame_root,
            frame_count=len(frames),
            audit_seq=audit_entry.seq,
            sealed_voice_biometric_proof=sealed_proof,
        )

    def verify_voice_biometric_proof(
        self,
        *,
        sealed_voice_biometric_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_arguments: Mapping[str, object] | None = None,
        expected_speaker_subject_id: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use-consume a `security:realtime-voice-biometric-v1` proof."""
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        _validate_tenant_id(expected_tenant_id, "expected_tenant_id")
        _validate_session_id(expected_session_id, "expected_session_id")
        _validate_id(expected_tool_name, "expected_tool_name")
        if not isinstance(expected_actor_subject, str) or not expected_actor_subject:
            raise ValueError("expected_actor_subject must be a non-empty string.")
        if expected_speaker_subject_id is not None:
            _validate_subject_id(expected_speaker_subject_id, "expected_speaker_subject_id")
        if not isinstance(sealed_voice_biometric_proof, str) or not sealed_voice_biometric_proof:
            raise RealtimeVoiceProofError("sealed_voice_biometric_proof must be a non-empty string.")

        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_voice_biometric_proof,
                expected_purpose=VOICE_BIOMETRIC_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RealtimeVoiceProofError(f"Failed to authenticate voice biometric proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise RealtimeVoiceProofError("Decoded voice biometric proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise RealtimeVoiceProofError("Voice biometric proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise RealtimeVoiceProofError("Voice biometric proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise RealtimeVoiceProofError("Voice biometric proof tool_name mismatch (cross-tool splicing blocked).")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise RealtimeVoiceProofError("Voice biometric proof actor_subject mismatch.")

        if expected_arguments is not None:
            exp_act_sha = compute_authorized_voice_action_sha256(
                tool_name=expected_tool_name,
                arguments=expected_arguments,
            )
            if doc.get("authorized_action_sha256") != exp_act_sha:
                raise RealtimeVoiceProofError(
                    "Voice biometric proof authorized_action_sha256 mismatch (post-voice argument tampering blocked)!"
                )

        blinded_id = str(doc.get("blinded_speaker_id", ""))
        _validate_hex64(blinded_id, "proof.blinded_speaker_id")
        if expected_speaker_subject_id is not None:
            self._require_gdpr_wiring()
            assert self._subject_blinder is not None
            exp_blinded = self._subject_blinder(expected_tenant_id, expected_speaker_subject_id)
            if not hmac.compare_digest(blinded_id.encode("ascii"), exp_blinded.encode("ascii")):
                raise RealtimeVoiceProofError("Voice biometric proof speaker mismatch against expected_speaker_subject_id.")

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise RealtimeVoiceProofError("Actor token backing voice biometric proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("voice_epoch")
        spk_gen = doc.get("speaker_key_generation")
        sim_v = doc.get("speaker_similarity_bps")
        live_v = doc.get("acoustic_liveness_bps")
        ult_v = doc.get("ultrasonic_energy_bps")
        hid_cnt = doc.get("hidden_wideband_token_count")
        if not all(_is_strict_int(x) for x in (audit_seq, issued_ms, proof_epoch, spk_gen, sim_v, live_v, ult_v, hid_cnt)):
            raise RealtimeVoiceProofError("Corrupt integer fields in voice biometric proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(spk_gen, int) and isinstance(sim_v, int) and isinstance(live_v, int)
        assert isinstance(ult_v, int) and isinstance(hid_cnt, int)
        if audit_seq <= 0 or issued_ms < 0 or proof_epoch <= 0 or spk_gen <= 0:
            raise RealtimeVoiceProofError("Invalid sequence/timestamp/epoch in voice biometric proof.")

        # 0ms live GDPR Right-to-Be-Forgotten tombstone cascade check!
        try:
            self._assert_blinded_speaker_live(expected_tenant_id, blinded_id, spk_gen)
        except VoiceTombstoneQuarantineError as exc:
            raise RealtimeVoiceProofError(str(exc)) from exc

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise RealtimeVoiceProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise RealtimeVoiceProofError("Voice biometric proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "REALTIME_VOICE_BIOMETRIC_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise RealtimeVoiceProofError("Voice biometric proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise RealtimeVoiceProofError(f"Corrupt ledger details for voice biometric proof: {exc}") from exc
        for chk_fld in (
            "acoustic_liveness_bps",
            "authorized_action_sha256",
            "blinded_speaker_id",
            "capture_device_id",
            "challenge_id",
            "frame_chain_merkle_root",
            "frame_count",
            "session_id",
            "speaker_key_generation",
            "speaker_similarity_bps",
            "tool_name",
            "ultrasonic_energy_bps",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise RealtimeVoiceProofError(f"Voice biometric proof '{chk_fld}' mismatch against ledger entry.")

        with self._lock:
            now_ms = self._now_ms_locked()
            if not (self._min_valid_voice_epoch <= proof_epoch <= self._voice_epoch):
                raise RealtimeVoiceProofError("Voice biometric proof invalidated by voice_epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise RealtimeVoiceProofError("Voice biometric proof expired or future-dated.")

            live_tup = self._profiles_by_tenant.get(expected_tenant_id, {}).get(blinded_id)
            if live_tup is None:
                raise RealtimeVoiceProofError("Live EnrolledVoiceProfile missing for proof.")
            live_prof, enrolled_by_tok = live_tup
            if self._policy.is_token_revoked(enrolled_by_tok):
                raise RealtimeVoiceProofError("Admin token backing live EnrolledVoiceProfile has been revoked.")
            if live_prof.pin_generation != doc.get("pin_generation"):
                raise RealtimeVoiceProofError("Speaker voiceprint re-enrolled since proof issuance.")
            if (
                sim_v < live_prof.min_speaker_match_bps
                or live_v < live_prof.min_acoustic_liveness_bps
                or ult_v > live_prof.max_ultrasonic_energy_bps
                or hid_cnt > live_prof.max_inaudible_token_divergence
            ):
                raise RealtimeVoiceProofError("Proof metrics breach live EnrolledVoiceProfile thresholds.")

            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise RealtimeVoiceProofError(f"Single-use voice biometric proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise RealtimeVoiceProofError(f"Single-use voice biometric proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise RealtimeVoiceProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise RealtimeVoiceProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))
