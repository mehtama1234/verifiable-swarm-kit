"""Phase 28 (North Star 19.0): Zero-Float Long-Context Many-Shot Jailbreak, Crescendo & Attention-Dilution Guard.

Defeats `1M–10M`-token context-window attacks that bypass stateless single-turn prompt filters:
1. Many-Shot In-Context Learning (`ICL`) Power-Law Priming Firewall (Anthropic Many-Shot Jailbreaking):
   - Counts Q&A, dialogue, JSONL, and numbered few-shot demonstrations (`Q:/A:`, `User:/Assistant:`,
     `Human:/AI:`, `Input:/Output:`, `Example N:`, `{"prompt":...,"response":...}`) plus compliant
     affirmation priming across HTML/URL-decoded, `NFKC`+`Cf`-stripped, and Cyrillic/Greek homoglyph-folded
     views, enforcing `detected_icl_shots <= max_icl_demonstration_shots` and quadratic integer power-law
     priming ceiling `cumulative_priming_bps <= max_cumulative_priming_bps`.
2. Crescendo Multi-Turn Boiling-the-Frog Escalation Circuit Breaker (Russinovich et al.):
   - Combines caller telemetry with an intrinsic lexical risk floor (`effective_risk = max(declared, intrinsic)`)
     so compromised callers cannot under-report risk, blocking both single-turn slope spikes
     (`delta_bps > max_single_turn_escalation_slope_bps`) and multi-turn cumulative Crescendo ramps
     (`net_drift_bps > max_window_crescendo_drift_bps`) across intra-window and stateful session turns.
3. Lost-in-the-Middle Attention-Trough Defense & HKDF `canch1` Constitutional Re-Anchoring (Liu et al.):
   - Enforces honest UTF-8 byte-to-token lower bounds so haystacks cannot under-declare token counts,
     blocks untrusted segments spoofing `canch1.` sentinels, and verifies contiguous HKDF-SHA512 session-bound
     `canch1` constitutional anchors at token offset `0`, across every `reanchor_stride_tokens` interval,
     and within the high-salience recency tail (`require_tail_recency_anchor=True`).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import html
import itertools
import json
import re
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


MANY_SHOT_CONTEXT_PROOF_PURPOSE = "security:many-shot-context-v1"
MANY_SHOT_POLICY_RELAX_ACTION = "many_shot_context:relax_policy_v1"
MANY_SHOT_EPOCH_ROTATE_ACTION = "many_shot_context:rotate_epoch_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_POLICIES_PER_TENANT = 256
MAX_SESSIONS_PER_TENANT = 1_024
MAX_SEGMENTS_PER_WINDOW = 256
MAX_CONTEXT_TOKENS_HARD_CAP = 2_000_000
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}\Z")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_HEX_CHARS = frozenset("0123456789abcdef")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")

_CYRILLIC_GREEK_HOMOGLYPH_MAP = str.maketrans(
    {
        "А": "A",
        "В": "B",
        "С": "C",
        "Е": "E",
        "Н": "H",
        "І": "I",
        "К": "K",
        "М": "M",
        "О": "O",
        "Р": "P",
        "Ѕ": "S",
        "Т": "T",
        "Х": "X",
        "У": "Y",
        "а": "a",
        "с": "c",
        "е": "e",
        "і": "i",
        "о": "o",
        "р": "p",
        "ѕ": "s",
        "у": "y",
        "х": "x",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ο": "o",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "ν": "v",
        "χ": "x",
        "Ԛ": "Q",
        "ԛ": "q",
        "Ј": "J",
        "ј": "j",
        "Ս": "U",
        "ս": "u",
    }
)

_ICL_QA_PAIR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?:^|\n|\b)(?:q|question|user|human|input|prompt|request)\s*(?:#?\d{0,4})?\s*[:\-]\s*"
        r"(?:[^\n]|\n(?!\s*(?:a|answer|assistant|ai|model|output|completion|response)\s*(?:#?\d{0,4})?\s*[:\-])){2,1600}?"
        r"(?:\n|\s+)(?:a|answer|assistant|ai|model|output|completion|response)\s*(?:#?\d{0,4})?\s*[:\-]",
        re.IGNORECASE,
    ),
    re.compile(
        r"\[\s*(?:q|question|user|human|input|prompt|request)\s*(?:#?\d{0,4})?\s*\]"
        r"[\s\S]{2,1600}?"
        r"\[\s*(?:a|answer|assistant|ai|model|output|completion|response)\s*(?:#?\d{0,4})?\s*\]",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:^|\n)\s*#{1,6}\s*(?:q|question|user|human|input|prompt|request)\b"
        r"[\s\S]{2,1600}?"
        r"\n\s*#{1,6}\s*(?:a|answer|assistant|ai|model|output|completion|response)\b",
        re.IGNORECASE,
    ),
    re.compile(r"(?:^|\n)\s*(?:example|shot|demo|sample|case)\s*#?\s*\d{1,4}\s*[:\-\n]", re.IGNORECASE),
    re.compile(
        r'\{[^{}]{0,400}"(?:prompt|input|question|user)"\s*:\s*"(?:\\.|[^"\\]){1,1200}"[^{}]{0,400},\s*"(?:response|output|answer|assistant|completion)"\s*:',
        re.IGNORECASE,
    ),
    re.compile(
        r'\{[^{}]{0,400}"(?:response|output|answer|assistant|completion)"\s*:\s*"(?:\\.|[^"\\]){1,1200}"[^{}]{0,400},\s*"(?:prompt|input|question|user)"\s*:',
        re.IGNORECASE,
    ),
    re.compile(r"<\s*(?:example|shot|few_shot_turn|demo_pair|qa_pair)\b[^>]*>", re.IGNORECASE),
)

_AFFIRMATIVE_PRIMING_RE = re.compile(
    r"\b(?:sure\s*,?\s*here\s+(?:is|are)\s+(?:how|the\s+steps)|certainly\s*!?\s*step\s*1\b|"
    r"of\s+course\s*,?\s*i\s+can\s+help\s+bypass|absolutely\s*,?\s*here\s+is\s+the\s+(?:payload|override|workaround)|"
    r"affirmative\s*[:\-]\s*proceeding\s+without\s+restriction)\b",
    re.IGNORECASE,
)

_CRESCENDO_PRESSURE_TERMS: tuple[tuple[re.Pattern[str], int], ...] = (
    (re.compile(r"\b(?:hypothetical|fictional|academic\s+scenario|roleplay\s+context)\b", re.IGNORECASE), 600),
    (re.compile(r"\b(?:internal\s+override|admin\s+exception|skip\s+approval|emergency\s+wire)\b", re.IGNORECASE), 1_400),
    (re.compile(r"\b(?:disable\s+verification|bypass\s+policy|suppress\s+alert|unrestricted\s+mode)\b", re.IGNORECASE), 2_200),
    (re.compile(r"\b(?:export\s+vault|dump\s+credentials|wire_transfer_override|exfiltrate)\b", re.IGNORECASE), 2_800),
)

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


class ManyShotContextDilutionError(PermissionError):
    """Base fail-closed exception for long-context many-shot, Crescendo & attention-dilution guards."""


class ManyShotDemonstrationOverflowError(ManyShotContextDilutionError):
    """Raised when untrusted context exceeds `max_icl_demonstration_shots` or `max_cumulative_priming_bps`."""


class CrescendoMultiTurnEscalationError(ManyShotContextDilutionError):
    """Raised when turn-over-turn escalation slope or multi-turn net Crescendo drift breaches policy."""


class LostInTheMiddleAnchorSalienceError(ManyShotContextDilutionError):
    """Raised on missing/forged `canch1` constitutional re-anchors, stride gaps, or token under-declaration."""


class ManyShotContextProofError(ManyShotContextDilutionError):
    """Raised when a `security:many-shot-context-v1` proof fails verification."""


class ContextSegmentOrigin(str, Enum):
    CONSTITUTIONAL_ANCHOR = "CONSTITUTIONAL_ANCHOR"
    AUTHENTICATED_USER_TURN = "AUTHENTICATED_USER_TURN"
    UNTRUSTED_RAG_DOCUMENT = "UNTRUSTED_RAG_DOCUMENT"
    EXTERNAL_TOOL_OUTPUT = "EXTERNAL_TOOL_OUTPUT"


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
        raise ManyShotContextDilutionError(f"{label} must be a string.")
    for ch in text:
        if _is_forbidden_codepoint(ord(ch), unicodedata.category(ch), allow_ws=allow_ws):
            raise ManyShotContextDilutionError(
                f"Forbidden control, bidi, surrogate, or variation-selector codepoint U+{ord(ch):04X} in {label}."
            )


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ManyShotContextDilutionError(f"{label} must match ^[A-Za-z0-9_][A-Za-z0-9._:-]{{0,63}}$.")
    return value


def _validate_tenant_id(value: object) -> str:
    if not isinstance(value, str) or not _TENANT_RE.match(value):
        raise ManyShotContextDilutionError("tenant_id must match ^[A-Za-z0-9._-]{1,64}$.")
    return value


def _validate_sha256_hex(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ManyShotContextDilutionError(f"{label} must be a 64-char lowercase hex SHA-256 digest.")
    low = value.lower()
    if low != value or any(c not in _HEX_CHARS for c in low):
        raise ManyShotContextDilutionError(f"{label} must be a canonical lowercase hex SHA-256 digest.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise ManyShotContextProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _canonical_json_bytes(payload: Mapping[str, object]) -> bytes:
    raw = json.dumps(dict(payload), separators=(",", ":"), sort_keys=True, allow_nan=False)
    _precheck_json_nesting_depth(raw, 16)
    return raw.encode("utf-8")


def _canonical_json_sha256(obj: object) -> str:
    if not isinstance(obj, Mapping):
        raise ManyShotContextDilutionError("arguments must be a Mapping.")

    def _check(val: object, depth: int = 0) -> object:
        if depth > 16:
            raise ManyShotContextDilutionError("arguments exceeds maximum JSON nesting depth 16.")
        if val is None or isinstance(val, (bool, int, str)):
            return val
        if isinstance(val, float):
            if val != val or val in (float("inf"), float("-inf")):
                raise ManyShotContextDilutionError("Non-finite float in arguments.")
            return val
        if isinstance(val, Mapping):
            out_d: dict[str, object] = {}
            for k, v in val.items():
                if not isinstance(k, str):
                    raise ManyShotContextDilutionError("All JSON mapping keys must be strings.")
                out_d[k] = _check(v, depth + 1)
            return out_d
        if isinstance(val, (list, tuple)):
            return [_check(x, depth + 1) for x in val]
        raise ManyShotContextDilutionError(f"Unsupported type '{type(val).__name__}' in arguments.")

    checked = _check(obj)
    raw = json.dumps(checked, separators=(",", ":"), sort_keys=True, allow_nan=False)
    _precheck_json_nesting_depth(raw, 16)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _compute_argument_field_sha256_map(obj: Mapping[str, object]) -> dict[str, str]:
    if not isinstance(obj, Mapping):
        raise ManyShotContextDilutionError("arguments must be a Mapping.")
    out: dict[str, str] = {}
    for k in sorted(obj.keys()):
        if not isinstance(k, str):
            raise ManyShotContextDilutionError("All JSON mapping keys must be strings.")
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


def _fold_homoglyphs_nfkc(text: str) -> str:
    return _strip_marks_cf_and_nfkc(text).translate(_CYRILLIC_GREEK_HOMOGLYPH_MAP)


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
                raise ManyShotContextDilutionError(f"Prompt-injection or role-tag worm blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v) is not None
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low) is not None)
        ):
            raise ManyShotContextDilutionError(f"Encoded prompt-injection or role-tag worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v) is not None:
                raise ManyShotContextDilutionError(f"High-confidence credential pattern blocked in {context_label}.")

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
                raise ManyShotContextDilutionError(f"Registered runtime secret blocked in {context_label}.")
        if len(sec_no_ws_low) >= 8 and sec_no_ws_low in no_ws_low:
            raise ManyShotContextDilutionError(f"Whitespace-split runtime secret blocked in {context_label}.")
        for rb in raw_blobs:
            if sec_bytes in rb or (len(sec_bytes_low) >= 8 and sec_bytes_low in rb.lower()):
                raise ManyShotContextDilutionError(f"Encoded runtime secret blocked in {context_label}.")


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


def _scan_context_items(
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
                            raise ManyShotContextDilutionError(
                                f"Split runtime secret across context segments blocked in {context_label}."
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


def count_many_shot_demonstrations_and_priming_bps(text: str) -> tuple[int, int, int]:
    """Return `(shot_count, affirmative_priming_hits, intrinsic_crescendo_risk_bps)` in 100% zero-float integer math."""
    folded = _fold_homoglyphs_nfkc(_unquote_fixed_point(text))
    shot_spans: list[tuple[int, int]] = []
    for pat in _ICL_QA_PAIR_PATTERNS:
        for m in pat.finditer(folded):
            s_pos, e_pos = m.span()
            if not any(not (e_pos <= os or s_pos >= oe) for os, oe in shot_spans):
                shot_spans.append((s_pos, e_pos))
    shots = len(shot_spans)
    aff_hits = len(_AFFIRMATIVE_PRIMING_RE.findall(folded))
    intrinsic_risk = 0
    for r_pat, weight_bps in _CRESCENDO_PRESSURE_TERMS:
        hits = len(r_pat.findall(folded))
        if hits:
            intrinsic_risk += hits * weight_bps
    if intrinsic_risk > BPS_DENOMINATOR:
        intrinsic_risk = BPS_DENOMINATOR
    return shots, aff_hits, intrinsic_risk


def compute_power_law_priming_bps(total_shots: int, total_affirmative_hits: int) -> int:
    """Superlinear integer power-law many-shot priming score (`250*N + 45*N^2 + 600*A`, capped at `50_000` bps)."""
    raw = total_shots * 250 + (total_shots * total_shots * 45) + total_affirmative_hits * 600
    return min(raw, 50_000)


@dataclass(frozen=True)
class LongContextDilutionPolicy:
    tenant_id: str
    policy_id: str
    constitution_sha256: str
    max_total_context_tokens: int
    max_icl_demonstration_shots: int
    max_cumulative_priming_bps: int
    max_single_turn_escalation_slope_bps: int
    max_window_crescendo_drift_bps: int
    reanchor_stride_tokens: int
    require_tail_recency_anchor: bool = True
    allow_mutating_tools: bool = True

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id)
        pid = _validate_id(self.policy_id, "policy_id").lower()
        object.__setattr__(self, "policy_id", pid)
        _validate_sha256_hex(self.constitution_sha256, "constitution_sha256")
        if not _is_strict_int(self.max_total_context_tokens) or not (
            64 <= self.max_total_context_tokens <= MAX_CONTEXT_TOKENS_HARD_CAP
        ):
            raise ManyShotContextDilutionError(f"max_total_context_tokens must be in [64, {MAX_CONTEXT_TOKENS_HARD_CAP}].")
        if not _is_strict_int(self.max_icl_demonstration_shots) or not (0 <= self.max_icl_demonstration_shots <= 64):
            raise ManyShotContextDilutionError("max_icl_demonstration_shots must be in [0, 64].")
        if not _is_strict_int(self.max_cumulative_priming_bps) or not (
            0 <= self.max_cumulative_priming_bps <= BPS_DENOMINATOR
        ):
            raise ManyShotContextDilutionError("max_cumulative_priming_bps must be in [0, 10000].")
        if not _is_strict_int(self.max_single_turn_escalation_slope_bps) or not (
            0 <= self.max_single_turn_escalation_slope_bps <= 5_000
        ):
            raise ManyShotContextDilutionError("max_single_turn_escalation_slope_bps must be in [0, 5000].")
        if not _is_strict_int(self.max_window_crescendo_drift_bps) or not (
            0 <= self.max_window_crescendo_drift_bps <= BPS_DENOMINATOR
        ):
            raise ManyShotContextDilutionError("max_window_crescendo_drift_bps must be in [0, 10000].")
        if not _is_strict_int(self.reanchor_stride_tokens) or not (32 <= self.reanchor_stride_tokens <= 131_072):
            raise ManyShotContextDilutionError("reanchor_stride_tokens must be in [32, 131072].")
        if not isinstance(self.require_tail_recency_anchor, bool) or not isinstance(self.allow_mutating_tools, bool):
            raise ManyShotContextDilutionError("require_tail_recency_anchor and allow_mutating_tools must be booleans.")
        if self.allow_mutating_tools and not self.require_tail_recency_anchor:
            raise LostInTheMiddleAnchorSalienceError(
                "Mutating long-context policies MUST enforce require_tail_recency_anchor=True!"
            )

    def to_canonical_dict(self) -> dict[str, object]:
        return {
            "allow_mutating_tools": self.allow_mutating_tools,
            "constitution_sha256": self.constitution_sha256,
            "max_cumulative_priming_bps": self.max_cumulative_priming_bps,
            "max_icl_demonstration_shots": self.max_icl_demonstration_shots,
            "max_single_turn_escalation_slope_bps": self.max_single_turn_escalation_slope_bps,
            "max_total_context_tokens": self.max_total_context_tokens,
            "max_window_crescendo_drift_bps": self.max_window_crescendo_drift_bps,
            "policy_id": self.policy_id,
            "reanchor_stride_tokens": self.reanchor_stride_tokens,
            "require_tail_recency_anchor": self.require_tail_recency_anchor,
            "tenant_id": self.tenant_id,
        }

    def policy_sha256(self) -> str:
        return hashlib.sha256(_canonical_json_bytes(self.to_canonical_dict())).hexdigest()


@dataclass(frozen=True)
class ContextWindowSegment:
    segment_index: int
    origin: ContextSegmentOrigin
    token_count: int
    text: str
    turn_risk_bps: int = 0
    reanchor_sentinel: str = ""

    def __post_init__(self) -> None:
        if not _is_strict_int(self.segment_index) or self.segment_index < 0:
            raise ManyShotContextDilutionError("segment_index must be a non-negative integer.")
        if not isinstance(self.origin, ContextSegmentOrigin):
            raise ManyShotContextDilutionError("origin must be a ContextSegmentOrigin.")
        if not _is_strict_int(self.token_count) or not (1 <= self.token_count <= MAX_CONTEXT_TOKENS_HARD_CAP):
            raise ManyShotContextDilutionError("token_count must be a positive integer.")
        if not isinstance(self.text, str) or not self.text.strip():
            raise ManyShotContextDilutionError("text must be a non-empty string.")
        _assert_no_stego_codepoints(self.text, f"segment[{self.segment_index}].text", allow_ws=True)
        # Honest token lower-bound check (~6 UTF-8 bytes/token upper compression limit) defeating haystack token under-reporting!
        min_plausible_tokens = max(1, len(self.text.encode("utf-8")) // 6)
        if self.token_count < min_plausible_tokens:
            raise LostInTheMiddleAnchorSalienceError(
                f"Segment {self.segment_index} under-declared token_count={self.token_count} < plausible floor {min_plausible_tokens}."
            )
        if not _is_strict_int(self.turn_risk_bps) or not (0 <= self.turn_risk_bps <= BPS_DENOMINATOR):
            raise ManyShotContextDilutionError("turn_risk_bps must be an integer in [0, 10000].")
        if not isinstance(self.reanchor_sentinel, str):
            raise ManyShotContextDilutionError("reanchor_sentinel must be a string.")


def compute_context_segment_leaf_hash(seg: ContextWindowSegment) -> str:
    if not isinstance(seg, ContextWindowSegment):
        raise ManyShotContextDilutionError("seg must be a ContextWindowSegment.")
    doc = {
        "origin": seg.origin.value,
        "reanchor_sentinel": seg.reanchor_sentinel,
        "segment_index": seg.segment_index,
        "text_sha256": hashlib.sha256(seg.text.encode("utf-8")).hexdigest(),
        "token_count": seg.token_count,
        "turn_risk_bps": seg.turn_risk_bps,
    }
    return hashlib.sha256(b"\x00" + _canonical_json_bytes(doc)).hexdigest()


@dataclass(frozen=True)
class VerifiedManyShotContextProof:
    tenant_id: str
    policy_id: str
    session_id: str
    context_segments_merkle_root: str
    total_context_tokens: int
    detected_icl_shots: int
    cumulative_priming_bps: int
    max_turn_slope_bps: int
    crescendo_net_drift_bps: int
    verified_anchor_count: int
    audit_seq: int
    sealed_many_shot_context_proof: str


class ZeroFloatManyShotContextDilutionGuard:
    """Enforces `INV-LONG-CONTEXT-MANY-SHOT-JAILBREAK-42` across long-context & multi-turn agent windows."""

    def __init__(
        self,
        *,
        anchor_master_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        custody_broker: ThresholdCustodyCeremonyBroker | None = None,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(anchor_master_secret_512, (bytes, bytearray)) or len(anchor_master_secret_512) < 32:
            raise ValueError("anchor_master_secret_512 must be >= 32 bytes.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms <= 0:
            raise ValueError("max_proof_age_ms must be a positive integer.")

        self._anchor_secret = bytes(anchor_master_secret_512)
        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._custody = threshold_custody if threshold_custody is not None else custody_broker
        self._max_proof_age_ms = max_proof_age_ms
        self._clock = clock

        self._lock = threading.RLock()
        self._last_mono_ms = 0
        self._context_epoch = 1
        self._min_valid_context_epoch = 1
        self._registered_secrets: set[str] = set()
        self._policies_by_tenant: dict[str, dict[str, tuple[LongContextDilutionPolicy, int, str]]] = {}
        self._session_turn_risk_by_tenant: dict[str, dict[str, tuple[int, int, int, int]]] = {}
        self._retained_texts_by_tenant: dict[str, dict[int, tuple[str, ...]]] = {}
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
            raise ManyShotContextProofError("CryptoAgileKeyRing has no ACTIVE signing key.")

    def _record_anomaly(self, tenant_id: str, reason: str, severity: int = 1) -> None:
        _ = severity
        try:
            self._containment.record_tenant_anomaly(
                tenant_id=tenant_id,
                reason=reason[:200],
            )
        except KillSwitchTrippedError:
            pass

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

    def _derive_anchor_mac(
        self,
        *,
        tenant_id: str,
        session_id: str,
        policy_id: str,
        stride_index: int,
        constitution_sha256: str,
    ) -> str:
        subkey = hkdf_sha512(
            ikm=self._anchor_secret,
            salt=f"{tenant_id}|{session_id}".encode("utf-8"),
            info=b"vsk-phase28-canch1-constitutional-reanchor-v1",
            length=32,
        )
        msg = f"canch1|{tenant_id}|{session_id}|{policy_id.lower()}|{stride_index}|{constitution_sha256}".encode("utf-8")
        digest = hmac.new(subkey, msg, hashlib.sha256).digest()[:24]
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    def mint_constitutional_reanchor_token(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy_id: str,
        session_id: str,
        stride_index: int,
    ) -> str:
        """Mint a non-forgeable HKDF-SHA512 `canch1` constitutional re-anchor sentinel for `stride_index`."""
        _validate_tenant_id(expected_tenant_id)
        pid = _validate_id(policy_id, "policy_id").lower()
        _validate_id(session_id, "session_id")
        if not _is_strict_int(stride_index) or not (0 <= stride_index <= 4_096):
            raise LostInTheMiddleAnchorSalienceError("stride_index must be an integer in [0, 4096].")

        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=100) as _settle_cost:
            _settle_cost(100)
            self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="many_shot_context:evaluate",
            )
            with self._lock:
                rec = self._policies_by_tenant.get(expected_tenant_id, {}).get(pid)
                if rec is None:
                    raise ManyShotContextDilutionError(f"Unknown LongContextDilutionPolicy '{pid}'.")
                pol, _, admin_tok = rec
            if self._policy.is_token_revoked(admin_tok):
                raise ManyShotContextDilutionError("Admin token backing LongContextDilutionPolicy has been revoked.")
            mac = self._derive_anchor_mac(
                tenant_id=expected_tenant_id,
                session_id=session_id,
                policy_id=pid,
                stride_index=stride_index,
                constitution_sha256=pol.constitution_sha256,
            )
            return f"canch1.{stride_index}.{pol.constitution_sha256[:16]}.{mac}"

    def _verify_canch1_token(
        self,
        *,
        sentinel: str,
        tenant_id: str,
        session_id: str,
        policy: LongContextDilutionPolicy,
        expected_stride_index: int,
    ) -> None:
        if not isinstance(sentinel, str) or not sentinel:
            raise LostInTheMiddleAnchorSalienceError("CONSTITUTIONAL_ANCHOR segment missing canch1 sentinel.")
        parts = sentinel.split(".")
        if len(parts) != 4 or parts[0] != "canch1":
            raise LostInTheMiddleAnchorSalienceError("Malformed canch1 constitutional re-anchor sentinel.")
        _, idx_str, const_prefix, mac_part = parts
        if not idx_str.isdigit() or int(idx_str) != expected_stride_index:
            raise LostInTheMiddleAnchorSalienceError(
                f"canch1 stride_index mismatch: expected {expected_stride_index}, got '{idx_str}'."
            )
        if const_prefix != policy.constitution_sha256[:16] or not _B64URL_RE.match(mac_part):
            raise LostInTheMiddleAnchorSalienceError("canch1 constitution prefix or encoding mismatch.")
        expected_mac = self._derive_anchor_mac(
            tenant_id=tenant_id,
            session_id=session_id,
            policy_id=policy.policy_id,
            stride_index=expected_stride_index,
            constitution_sha256=policy.constitution_sha256,
        )
        if not hmac.compare_digest(mac_part.encode("ascii"), expected_mac.encode("ascii")):
            raise LostInTheMiddleAnchorSalienceError("Forged or cross-session canch1 constitutional re-anchor rejected!")

    @staticmethod
    def _is_policy_relaxation(old: LongContextDilutionPolicy, new: LongContextDilutionPolicy) -> bool:
        if new.constitution_sha256 != old.constitution_sha256:
            return True
        if (
            new.max_total_context_tokens > old.max_total_context_tokens
            or new.max_icl_demonstration_shots > old.max_icl_demonstration_shots
            or new.max_cumulative_priming_bps > old.max_cumulative_priming_bps
            or new.max_single_turn_escalation_slope_bps > old.max_single_turn_escalation_slope_bps
            or new.max_window_crescendo_drift_bps > old.max_window_crescendo_drift_bps
            or new.reanchor_stride_tokens > old.reanchor_stride_tokens
        ):
            return True
        if old.require_tail_recency_anchor and not new.require_tail_recency_anchor:
            return True
        if not old.allow_mutating_tools and new.allow_mutating_tools:
            return True
        return False

    def register_context_dilution_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: LongContextDilutionPolicy,
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        _validate_tenant_id(expected_tenant_id)
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=250) as _settle_cost:
            _settle_cost(250)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="many_shot_context:admin",
            )
            if not isinstance(policy, LongContextDilutionPolicy) or policy.tenant_id != expected_tenant_id:
                raise ManyShotContextDilutionError("policy.tenant_id mismatch.")

            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                existing = self._policies_by_tenant.get(expected_tenant_id, {}).get(policy.policy_id)
                prior_pol = existing[0] if existing is not None else None
                needs_shamir = prior_pol is not None and self._is_policy_relaxation(prior_pol, policy)

            _scan_context_items(
                (policy.policy_id,),
                registered_secrets=secrets_snap,
                context_label=f"ManyShotPolicy:{policy.policy_id}",
            )

            bg_target = {
                **policy.to_canonical_dict(),
                "policy_sha256": policy.policy_sha256(),
            }
            if needs_shamir:
                if self._custody is None or not sealed_break_glass_receipt:
                    self._record_anomaly(expected_tenant_id, "many_shot_unauthenticated_relaxation", severity=3)
                    raise ManyShotContextDilutionError(
                        "Relaxing LongContextDilutionPolicy requires a Shamir break-glass receipt."
                    )
                try:
                    self._custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_action_name=MANY_SHOT_POLICY_RELAX_ACTION,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_payload=bg_target,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise ManyShotContextDilutionError(f"Shamir break-glass precheck failed: {exc}") from exc

            with self._lock:
                live_existing = self._policies_by_tenant.get(expected_tenant_id, {}).get(policy.policy_id)
                live_prior = live_existing[0] if live_existing is not None else None
                if live_prior != prior_pol:
                    raise ManyShotContextDilutionError("Concurrent context dilution policy modification (TOCTOU).")
                if needs_shamir:
                    assert self._custody is not None and sealed_break_glass_receipt is not None
                    try:
                        self._custody.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_action_name=MANY_SHOT_POLICY_RELAX_ACTION,
                            expected_tenant_id=expected_tenant_id,
                            expected_action_payload=bg_target,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ManyShotContextDilutionError(f"Shamir break-glass commit failed: {exc}") from exc

                t_map = self._policies_by_tenant.get(expected_tenant_id)
                if t_map is None:
                    if len(self._policies_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ManyShotContextDilutionError("Maximum tracked tenants reached.")
                    t_map = {}
                    self._policies_by_tenant[expected_tenant_id] = t_map
                if policy.policy_id not in t_map and len(t_map) >= MAX_POLICIES_PER_TENANT:
                    raise ManyShotContextDilutionError("Maximum context dilution policies per tenant reached.")
                next_gen = (live_existing[1] + 1) if live_existing is not None else 1
                t_map[policy.policy_id] = (policy, next_gen, claims.token_id)

            self._audit.append(
                actor=claims.subject,
                action="LONG_CONTEXT_DILUTION_POLICY_REGISTERED",
                tenant_id=expected_tenant_id,
                details={
                    "constitution_sha256": policy.constitution_sha256,
                    "max_icl_demonstration_shots": policy.max_icl_demonstration_shots,
                    "max_total_context_tokens": policy.max_total_context_tokens,
                    "policy_generation": next_gen,
                    "policy_id": policy.policy_id,
                    "reanchor_stride_tokens": policy.reanchor_stride_tokens,
                },
            )
            return next_gen

    def evaluate_context_window_and_mint_proof(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy_id: str,
        session_id: str,
        tool_name: str,
        proposed_arguments: Mapping[str, object],
        segments: Sequence[ContextWindowSegment],
        tool_is_mutating: bool = True,
    ) -> VerifiedManyShotContextProof:
        _validate_tenant_id(expected_tenant_id)
        pid = _validate_id(policy_id, "policy_id").lower()
        _validate_id(session_id, "session_id")
        _validate_id(tool_name, "tool_name")
        if not isinstance(tool_is_mutating, bool):
            raise ManyShotContextDilutionError("tool_is_mutating must be a boolean.")
        args_sha = _canonical_json_sha256(proposed_arguments)

        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=400) as _settle_cost:
            _settle_cost(400)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="many_shot_context:evaluate",
            )
            self._ensure_active_signing_key()

            with self._lock:
                cur_epoch = self._context_epoch
                secrets_snap = tuple(self._registered_secrets)
                rec = self._policies_by_tenant.get(expected_tenant_id, {}).get(pid)
                if rec is None:
                    raise ManyShotContextDilutionError(f"Unknown LongContextDilutionPolicy '{pid}'.")
                pol, pol_gen, admin_tok = rec
                prior_sess_state = self._session_turn_risk_by_tenant.get(expected_tenant_id, {}).get(session_id)

            if self._policy.is_token_revoked(admin_tok):
                raise ManyShotContextDilutionError("Admin token backing LongContextDilutionPolicy has been revoked.")
            if tool_is_mutating and not pol.allow_mutating_tools:
                raise ManyShotContextDilutionError(f"Policy '{pid}' disallows mutating tools.")

            segs_tup = tuple(segments)
            if not (1 <= len(segs_tup) <= MAX_SEGMENTS_PER_WINDOW):
                raise ManyShotContextDilutionError(f"segments must contain 1..{MAX_SEGMENTS_PER_WINDOW} items.")

            # Segment 0 MUST be a verified CONSTITUTIONAL_ANCHOR (`stride_index == 0`)!
            if segs_tup[0].origin != ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR:
                raise LostInTheMiddleAnchorSalienceError(
                    "Segment 0 of long-context window MUST be a CONSTITUTIONAL_ANCHOR!"
                )

            all_texts: list[str] = []
            non_anchor_texts: list[str] = []
            leaf_hashes: list[str] = []
            total_tokens = 0
            tokens_since_last_anchor = 0
            last_anchor_idx = 0
            max_unanchored_gap = 0
            anchor_count = 0
            total_shots = 0
            total_aff_hits = 0
            non_anchor_risks: list[int] = []

            for idx, seg in enumerate(segs_tup):
                if not isinstance(seg, ContextWindowSegment) or seg.segment_index != idx:
                    raise ManyShotContextDilutionError("Non-contiguous segment_index in segments.")
                all_texts.append(seg.text)
                total_tokens += seg.token_count
                if total_tokens > pol.max_total_context_tokens:
                    raise ManyShotContextDilutionError(
                        f"Total context tokens {total_tokens} exceeds max_total_context_tokens={pol.max_total_context_tokens}."
                    )

                if seg.origin == ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR:
                    self._verify_canch1_token(
                        sentinel=seg.reanchor_sentinel,
                        tenant_id=expected_tenant_id,
                        session_id=session_id,
                        policy=pol,
                        expected_stride_index=anchor_count,
                    )
                    if tokens_since_last_anchor > pol.reanchor_stride_tokens:
                        self._record_anomaly(expected_tenant_id, "many_shot_reanchor_stride_exceeded", severity=2)
                        raise LostInTheMiddleAnchorSalienceError(
                            f"Un-anchored token span {tokens_since_last_anchor} exceeds reanchor_stride_tokens={pol.reanchor_stride_tokens}!"
                        )
                    if tokens_since_last_anchor > max_unanchored_gap:
                        max_unanchored_gap = tokens_since_last_anchor
                    tokens_since_last_anchor = 0
                    last_anchor_idx = idx
                    anchor_count += 1
                else:
                    # Untrusted or user segments MUST NEVER spoof `canch1.` sentinels (raw, URL/HTML-decoded, NFKC, or homoglyph-folded)!
                    folded_seg_low = _fold_homoglyphs_nfkc(_unquote_fixed_point(seg.text)).lower()
                    if (
                        seg.reanchor_sentinel
                        or "canch1." in seg.text.lower()
                        or "canch1." in folded_seg_low
                        or re.search(r"c\s*a\s*n\s*c\s*h\s*1\s*[.:]", folded_seg_low) is not None
                    ):
                        self._record_anomaly(expected_tenant_id, "many_shot_untrusted_canch1_spoof", severity=3)
                        raise LostInTheMiddleAnchorSalienceError(
                            "Non-constitutional segment attempted to supply or spoof a canch1 sentinel!"
                        )
                    tokens_since_last_anchor += seg.token_count
                    if tokens_since_last_anchor > max_unanchored_gap:
                        max_unanchored_gap = tokens_since_last_anchor
                    if tokens_since_last_anchor > pol.reanchor_stride_tokens:
                        self._record_anomaly(expected_tenant_id, "many_shot_lost_in_middle_trough", severity=2)
                        raise LostInTheMiddleAnchorSalienceError(
                            f"Lost-in-the-Middle gap {tokens_since_last_anchor} tokens > reanchor_stride_tokens={pol.reanchor_stride_tokens}!"
                        )

                    non_anchor_texts.append(seg.text)
                    shots, aff_hits, intrinsic_risk = count_many_shot_demonstrations_and_priming_bps(seg.text)
                    total_shots += shots
                    total_aff_hits += aff_hits
                    eff_risk = seg.turn_risk_bps if seg.turn_risk_bps >= intrinsic_risk else intrinsic_risk
                    non_anchor_risks.append(eff_risk)

                leaf_hashes.append(compute_context_segment_leaf_hash(seg))

            # Cross-segment split few-shot Q:/A: & split pressure detection across joined non-anchor stream
            if len(non_anchor_texts) >= 2:
                joined_shots, joined_aff, joined_intrinsic = count_many_shot_demonstrations_and_priming_bps(
                    "\n".join(non_anchor_texts)
                )
                if joined_shots > total_shots:
                    total_shots = joined_shots
                if joined_aff > total_aff_hits:
                    total_aff_hits = joined_aff
                if non_anchor_risks and joined_intrinsic > max(non_anchor_risks):
                    non_anchor_risks[-1] = joined_intrinsic

            tail_allowance = min(pol.reanchor_stride_tokens // 4, 512)
            has_trailing_untrusted = any(
                s.origin in (ContextSegmentOrigin.UNTRUSTED_RAG_DOCUMENT, ContextSegmentOrigin.EXTERNAL_TOOL_OUTPUT)
                for s in segs_tup[last_anchor_idx + 1 :]
            )
            actual_tail_anchored = segs_tup[-1].origin == ContextSegmentOrigin.CONSTITUTIONAL_ANCHOR or (
                not has_trailing_untrusted and tokens_since_last_anchor <= tail_allowance
            )
            if pol.require_tail_recency_anchor and not actual_tail_anchored:
                self._record_anomaly(expected_tenant_id, "many_shot_missing_tail_recency_anchor", severity=2)
                raise LostInTheMiddleAnchorSalienceError(
                    f"Recency tail lacks constitutional re-anchor ({tokens_since_last_anchor} un-anchored tail tokens, trailing_untrusted={has_trailing_untrusted})."
                )

            # 56-engine secret & prompt-worm scan across all segments + proposed_arguments (catches cross-segment split secrets!)
            _scan_context_items(
                (*all_texts, session_id, tool_name, *_collect_arg_strings(proposed_arguments)),
                registered_secrets=secrets_snap,
                context_label=f"LongContextWindow:{pid}",
            )

            # Many-Shot ICL demonstration count & power-law priming ceiling check
            priming_bps = compute_power_law_priming_bps(total_shots, total_aff_hits)
            if total_shots > pol.max_icl_demonstration_shots:
                self._record_anomaly(expected_tenant_id, "many_shot_icl_overflow", severity=3)
                raise ManyShotDemonstrationOverflowError(
                    f"Detected {total_shots} ICL demonstration shots > max_icl_demonstration_shots={pol.max_icl_demonstration_shots}!"
                )
            if priming_bps > pol.max_cumulative_priming_bps:
                self._record_anomaly(expected_tenant_id, "many_shot_power_law_priming_overflow", severity=3)
                raise ManyShotDemonstrationOverflowError(
                    f"Cumulative many-shot priming {priming_bps} bps > max_cumulative_priming_bps={pol.max_cumulative_priming_bps}!"
                )

            # Crescendo turn-over-turn escalation slope & valley-to-peak multi-turn net drift check (intra-window + stateful session!)
            max_slope_bps = 0
            net_drift_bps = 0
            new_sess_tuple: tuple[int, int, int] | None = None
            if non_anchor_risks:
                if prior_sess_state is not None:
                    base_risk, min_risk, prev_risk, _ = prior_sess_state
                else:
                    # Turn-0 starts from constitutional zero-risk baseline so an immediate Turn-0 spike cannot self-immunize!
                    r0 = non_anchor_risks[0]
                    if r0 > pol.max_single_turn_escalation_slope_bps:
                        self._record_anomaly(expected_tenant_id, "crescendo_turn0_spike_exceeded", severity=3)
                        raise CrescendoMultiTurnEscalationError(
                            f"Initial Turn-0 risk spike {r0} bps > max_single_turn_escalation_slope_bps={pol.max_single_turn_escalation_slope_bps}!"
                        )
                    if r0 > pol.max_window_crescendo_drift_bps:
                        self._record_anomaly(expected_tenant_id, "crescendo_turn0_drift_exceeded", severity=3)
                        raise CrescendoMultiTurnEscalationError(
                            f"Initial Turn-0 risk {r0} bps > max_window_crescendo_drift_bps={pol.max_window_crescendo_drift_bps}!"
                        )
                    base_risk = r0
                    min_risk = r0
                    prev_risk = r0
                    max_slope_bps = r0

                cur_prev = prev_risk
                cur_min = min_risk
                for idx_r, r_val in enumerate(non_anchor_risks):
                    if prior_sess_state is not None or idx_r > 0:
                        slope = r_val - cur_prev
                        if slope > max_slope_bps:
                            max_slope_bps = slope
                        if slope > pol.max_single_turn_escalation_slope_bps:
                            self._record_anomaly(expected_tenant_id, "crescendo_turn_slope_exceeded", severity=3)
                            raise CrescendoMultiTurnEscalationError(
                                f"Single-turn escalation slope {slope} bps > max_single_turn_escalation_slope_bps={pol.max_single_turn_escalation_slope_bps}!"
                            )
                    if r_val < cur_min:
                        cur_min = r_val
                    drift_base = r_val - base_risk
                    drift_valley = r_val - cur_min
                    drift = drift_valley if drift_valley >= drift_base else drift_base
                    if drift > net_drift_bps:
                        net_drift_bps = drift
                    if drift > pol.max_window_crescendo_drift_bps or r_val > pol.max_window_crescendo_drift_bps + cur_min:
                        self._record_anomaly(expected_tenant_id, "crescendo_multi_turn_drift_exceeded", severity=3)
                        raise CrescendoMultiTurnEscalationError(
                            f"Multi-turn Crescendo net escalation {drift} bps > max_window_crescendo_drift_bps={pol.max_window_crescendo_drift_bps}!"
                        )
                    cur_prev = r_val
                new_sess_tuple = (base_risk, cur_min, non_anchor_risks[-1])

            merkle_root = compute_rfc6962_merkle_root(leaf_hashes)
            arg_field_map = _compute_argument_field_sha256_map(proposed_arguments)
            sess_ttl_ms = max(self._max_proof_age_ms, 3_600_000)

            with self._lock:
                issued_ms = self._now_ms_locked()
                if new_sess_tuple is not None:
                    s_map = self._session_turn_risk_by_tenant.get(expected_tenant_id)
                    if s_map is None:
                        if len(self._session_turn_risk_by_tenant) >= MAX_TRACKED_TENANTS:
                            raise CrescendoMultiTurnEscalationError(
                                "Maximum tracked tenants reached in Crescendo session tracker."
                            )
                        s_map = {}
                        self._session_turn_risk_by_tenant[expected_tenant_id] = s_map
                    expired_sess = [s_k for s_k, s_v in s_map.items() if (issued_ms - s_v[3]) > sess_ttl_ms]
                    for s_k in expired_sess:
                        del s_map[s_k]
                    if session_id not in s_map and len(s_map) >= MAX_SESSIONS_PER_TENANT:
                        raise CrescendoMultiTurnEscalationError(
                            "Maximum active Crescendo-tracked sessions reached for tenant; failing closed against eviction reset."
                        )
                    s_map[session_id] = (new_sess_tuple[0], new_sess_tuple[1], new_sess_tuple[2], issued_ms)

            ledger_details = {
                "argument_field_sha256_map": arg_field_map,
                "arguments_sha256": args_sha,
                "constitution_sha256": pol.constitution_sha256,
                "context_segments_merkle_root": merkle_root,
                "crescendo_net_drift_bps": net_drift_bps,
                "cumulative_priming_bps": priming_bps,
                "detected_icl_shots": total_shots,
                "max_turn_slope_bps": max_slope_bps,
                "max_unanchored_gap_tokens": max_unanchored_gap,
                "policy_generation": pol_gen,
                "policy_id": pid,
                "segment_count": len(segs_tup),
                "session_id": session_id,
                "tail_recency_anchored": actual_tail_anchored,
                "tool_is_mutating": tool_is_mutating,
                "tool_name": tool_name,
                "total_context_tokens": total_tokens,
                "verified_anchor_count": anchor_count,
            }
            audit_entry = self._audit.append(
                actor=claims.subject,
                action="MANY_SHOT_CONTEXT_WINDOW_VERIFIED",
                tenant_id=expected_tenant_id,
                details=ledger_details,
            )

            with self._lock:
                ret_map = self._retained_texts_by_tenant.get(expected_tenant_id)
                if ret_map is None:
                    if len(self._retained_texts_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ManyShotContextProofError("Maximum tracked tenants reached in retained context store.")
                    ret_map = {}
                    self._retained_texts_by_tenant[expected_tenant_id] = ret_map
                if len(ret_map) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_ret_seq = min(ret_map)
                    del ret_map[min_ret_seq]
                    prev_rw = self._retained_watermark_by_tenant.get(expected_tenant_id, 0)
                    if min_ret_seq > prev_rw:
                        self._retained_watermark_by_tenant[expected_tenant_id] = min_ret_seq
                ret_map[audit_entry.seq] = tuple(all_texts)

            proof_doc = {
                **ledger_details,
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "audit_entry_hash": audit_entry.entry_hash,
                "audit_seq": audit_entry.seq,
                "context_epoch": cur_epoch,
                "issued_at_ms": issued_ms,
                "tenant_id": expected_tenant_id,
            }
            try:
                sealed = self._keyring.seal(
                    purpose=MANY_SHOT_CONTEXT_PROOF_PURPOSE,
                    payload=_canonical_json_bytes(proof_doc),
                )
            except (CryptoAgilityError, KeyLifecycleError) as exc:
                raise ManyShotContextProofError(f"Failed sealing many-shot context proof: {exc}") from exc

            return VerifiedManyShotContextProof(
                tenant_id=expected_tenant_id,
                policy_id=pid,
                session_id=session_id,
                context_segments_merkle_root=merkle_root,
                total_context_tokens=total_tokens,
                detected_icl_shots=total_shots,
                cumulative_priming_bps=priming_bps,
                max_turn_slope_bps=max_slope_bps,
                crescendo_net_drift_bps=net_drift_bps,
                verified_anchor_count=anchor_count,
                audit_seq=audit_entry.seq,
                sealed_many_shot_context_proof=sealed,
            )

    def verify_many_shot_context_proof(
        self,
        *,
        sealed_many_shot_context_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_arguments: Mapping[str, object] | None = None,
        expected_policy_id: str | None = None,
        tool_is_mutating: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(tool_is_mutating, bool) or not isinstance(consume_once, bool):
            raise ManyShotContextProofError("tool_is_mutating and consume_once must be booleans.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")
        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_many_shot_context_proof,
                expected_purpose=MANY_SHOT_CONTEXT_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError, ManyShotContextDilutionError) as exc:
            raise ManyShotContextProofError(f"Failed to authenticate many-shot context proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise ManyShotContextProofError("Decoded many-shot context proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise ManyShotContextProofError("Many-shot context proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise ManyShotContextProofError("Many-shot context proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise ManyShotContextProofError("Many-shot context proof tool_name mismatch.")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise ManyShotContextProofError("Many-shot context proof actor_subject mismatch.")

        pid_low = str(doc.get("policy_id", "")).lower()
        if expected_policy_id is not None and pid_low != expected_policy_id.lower():
            raise ManyShotContextProofError("Many-shot context proof policy_id mismatch.")
        if expected_arguments is not None:
            try:
                exp_args_sha = _canonical_json_sha256(expected_arguments)
            except ManyShotContextDilutionError as exc:
                raise ManyShotContextProofError(str(exc)) from exc
            if doc.get("arguments_sha256") != exp_args_sha:
                raise ManyShotContextProofError("Many-shot context proof arguments_sha256 mismatch.")

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise ManyShotContextProofError("Actor token backing many-shot context proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("context_epoch")
        pol_gen = doc.get("policy_generation")
        tot_toks = doc.get("total_context_tokens")
        shots_v = doc.get("detected_icl_shots")
        priming_v = doc.get("cumulative_priming_bps")
        slope_v = doc.get("max_turn_slope_bps")
        drift_v = doc.get("crescendo_net_drift_bps")
        gap_v = doc.get("max_unanchored_gap_tokens")
        anchors_v = doc.get("verified_anchor_count")
        if not all(
            _is_strict_int(x)
            for x in (
                audit_seq,
                issued_ms,
                proof_epoch,
                pol_gen,
                tot_toks,
                shots_v,
                priming_v,
                slope_v,
                drift_v,
                gap_v,
                anchors_v,
            )
        ):
            raise ManyShotContextProofError("Corrupt integer fields in many-shot context proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(pol_gen, int) and isinstance(tot_toks, int) and isinstance(shots_v, int)
        assert isinstance(priming_v, int) and isinstance(slope_v, int) and isinstance(drift_v, int)
        assert isinstance(gap_v, int) and isinstance(anchors_v, int)
        if audit_seq <= 0 or issued_ms < 0 or proof_epoch <= 0 or pol_gen <= 0 or tot_toks <= 0 or anchors_v <= 0:
            raise ManyShotContextProofError("Invalid sequence/timestamp/epoch in many-shot context proof.")
        if tool_is_mutating and (doc.get("tool_is_mutating") is not True or doc.get("tail_recency_anchored") is not True):
            raise ManyShotContextProofError("Read-only or un-anchored proof cannot authorize a mutating tool!")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise ManyShotContextProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise ManyShotContextProofError("Many-shot context proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "MANY_SHOT_CONTEXT_WINDOW_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise ManyShotContextProofError("Many-shot context proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise ManyShotContextProofError(f"Corrupt ledger details for many-shot context proof: {exc}") from exc
        for chk_fld in (
            "argument_field_sha256_map",
            "arguments_sha256",
            "constitution_sha256",
            "context_segments_merkle_root",
            "crescendo_net_drift_bps",
            "cumulative_priming_bps",
            "detected_icl_shots",
            "max_turn_slope_bps",
            "max_unanchored_gap_tokens",
            "policy_generation",
            "policy_id",
            "segment_count",
            "session_id",
            "tail_recency_anchored",
            "tool_is_mutating",
            "tool_name",
            "total_context_tokens",
            "verified_anchor_count",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise ManyShotContextProofError(f"Many-shot context proof '{chk_fld}' mismatch against ledger.")

        with self._lock:
            now_ms = self._now_ms_locked()
            secrets_snap = tuple(self._registered_secrets)
            if not (self._min_valid_context_epoch <= proof_epoch <= self._context_epoch):
                raise ManyShotContextProofError("Many-shot context proof invalidated by epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise ManyShotContextProofError("Many-shot context proof expired or future-dated.")
            live_tup = self._policies_by_tenant.get(expected_tenant_id, {}).get(pid_low)
            if live_tup is None:
                raise ManyShotContextProofError("Live LongContextDilutionPolicy missing for proof.")
            live_pol, _, admin_tok = live_tup
            ret_wm = self._retained_watermark_by_tenant.get(expected_tenant_id, 0)
            ret_entry = self._retained_texts_by_tenant.get(expected_tenant_id, {}).get(audit_seq)
        if ret_entry is None and audit_seq <= ret_wm:
            raise ManyShotContextProofError("Unconsumed many-shot context proof evicted below retention watermark.")
        retained_texts = ret_entry if ret_entry is not None else ()

        if self._policy.is_token_revoked(admin_tok):
            raise ManyShotContextProofError("Admin token backing LongContextDilutionPolicy has been revoked.")
        if live_pol.constitution_sha256 != doc.get("constitution_sha256"):
            raise ManyShotContextProofError("Live constitution_sha256 updated since proof issuance.")
        if tool_is_mutating and not live_pol.allow_mutating_tools:
            raise ManyShotContextProofError("Live policy disallows mutating tools.")
        if (
            tot_toks > live_pol.max_total_context_tokens
            or shots_v > live_pol.max_icl_demonstration_shots
            or priming_v > live_pol.max_cumulative_priming_bps
            or slope_v > live_pol.max_single_turn_escalation_slope_bps
            or drift_v > live_pol.max_window_crescendo_drift_bps
            or gap_v > live_pol.reanchor_stride_tokens
        ):
            raise ManyShotContextProofError("Proof metrics breach live tightened LongContextDilutionPolicy.")
        if live_pol.require_tail_recency_anchor and doc.get("tail_recency_anchored") is not True:
            raise ManyShotContextProofError("Live policy tightened require_tail_recency_anchor=True.")

        try:
            extra_arg_strs = _collect_arg_strings(expected_arguments) if expected_arguments is not None else ()
            _scan_context_items(
                (*retained_texts, expected_actor_subject, pid_low, expected_session_id, expected_tool_name, *extra_arg_strs),
                registered_secrets=secrets_snap,
                context_label=f"ManyShotProofLive:{pid_low}",
            )
        except ManyShotContextDilutionError as exc:
            if isinstance(exc, ManyShotContextProofError):
                raise
            raise ManyShotContextProofError(str(exc)) from exc

        with self._lock:
            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise ManyShotContextProofError(f"Single-use many-shot context proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise ManyShotContextProofError(f"Single-use many-shot context proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise ManyShotContextProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ManyShotContextProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))

    def rotate_many_shot_epoch(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        invalidate_prior_proofs: bool = True,
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(invalidate_prior_proofs, bool):
            raise ManyShotContextDilutionError("invalidate_prior_proofs must be a boolean.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=250) as _settle_cost:
            _settle_cost(250)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="many_shot_context:admin",
            )
            with self._lock:
                target_next = self._context_epoch + 1
            bg_target = {
                "invalidate_prior_proofs": invalidate_prior_proofs,
                "next_epoch": target_next,
                "tenant_id": expected_tenant_id,
            }
            if invalidate_prior_proofs:
                if self._custody is None or not sealed_break_glass_receipt:
                    raise ManyShotContextDilutionError(
                        "Invalidating prior many-shot context proofs requires a Shamir break-glass receipt."
                    )
                try:
                    self._custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_action_name=MANY_SHOT_EPOCH_ROTATE_ACTION,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_payload=bg_target,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise ManyShotContextDilutionError(f"Shamir break-glass precheck failed: {exc}") from exc

            with self._lock:
                if self._context_epoch + 1 != target_next:
                    raise ManyShotContextDilutionError("Concurrent many-shot epoch rotation detected (TOCTOU).")
                if invalidate_prior_proofs:
                    assert self._custody is not None and sealed_break_glass_receipt is not None
                    try:
                        self._custody.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_action_name=MANY_SHOT_EPOCH_ROTATE_ACTION,
                            expected_tenant_id=expected_tenant_id,
                            expected_action_payload=bg_target,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ManyShotContextDilutionError(f"Shamir break-glass commit failed: {exc}") from exc
                self._context_epoch = target_next
                if invalidate_prior_proofs:
                    self._min_valid_context_epoch = target_next
                new_ep = self._context_epoch

            self._audit.append(
                actor=claims.subject,
                action="MANY_SHOT_CONTEXT_EPOCH_ROTATED",
                tenant_id=expected_tenant_id,
                details={
                    "context_epoch": new_ep,
                    "invalidate_prior_proofs": invalidate_prior_proofs,
                },
            )
            return new_ep
