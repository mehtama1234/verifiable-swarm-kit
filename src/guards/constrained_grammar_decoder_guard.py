"""Phase 28 (North Star 19.0): Zero-Float Constrained-Decoding Grammar, Refusal-Branch & Parser-Differential Guard.

Defeats structured-output / constrained-decoding vulnerabilities (`Outlines`, `XGrammar`, `Guidance`,
`SGLang Compressed FSM`, `GBNF`, JSON-Schema logit masking):
1. 2-Role Non-Builder BFT Grammar Contract Pinning (`register_pinned_grammar_contract`):
   - Requires `INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM` `AgentIdentityBroker` attestations over a
     single-use challenge nonce while barring `SwarmRole.BUILDER` self-certification.
   - Pins `(target_model_id, target_weights_sha256, tokenizer_sha256, dfa_transition_table_merkle_root)`
     and caps `compiled_dfa_state_count <= max_dfa_states` to block exponential `oneOf`/quantifier DFA bombs.
2. Refusal-Mask Coercion Defense ("Constrained-Decoding Alignment Tax"):
   - Enforces `require_unmasked_refusal_branch == True` and `min_refusal_token_mass_bps > 0` on mutating
     contracts so FSM logit masks can never zero out `"I cannot..."` / `REFUSE_UNSAFE_REQUEST` safety refusals.
   - Verifies via hardware-signed canonical `gdec1` receipts over RFC 6962 `fsm_steps_merkle_root` that step 0
     kept the refusal branch reachable with `refusal_token_mass_bps >= min_refusal_token_mass_bps`, every token
     belonged to a non-empty allowed mask (`allowed_mask_cardinality >= 1`), contiguous DFA transitions ended
     in `dfa_accepting_states`, and any exercised `refusal_variant_tag` fails closed before tool execution.
3. RFC 8259 Duplicate-Key, Unicode Key-Collision & Parser-Differential Firewall:
   - Rejects duplicate JSON object keys across raw, `NFC`, `NFKC`, and `NFKC.casefold()` forms (`{"role":"viewer","role":"admin"}`),
     lone UTF-16 surrogates (`\\ud800`), `NaN`/`Infinity`, floats masquerading as integers, `bool`-as-`int`,
     undeclared shadow fields, path-traversal escapes (`\\u002e\\u002e`), and payload-vs-argument mismatches.
   - Mints single-use `guards:constrained-grammar-decoder-v1` proofs with `8,192`-entry eviction watermarks.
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


CONSTRAINED_GRAMMAR_PROOF_PURPOSE = "guards:constrained-grammar-decoder-v1"
CONSTRAINED_GRAMMAR_RELAX_ACTION = "constrained_grammar:relax_contract_v1"
CONSTRAINED_GRAMMAR_EPOCH_ACTION = "constrained_grammar:rotate_epoch_v1"

BPS_DENOMINATOR = 10_000
MAX_TRACKED_TENANTS = 256
MAX_GRAMMARS_PER_TENANT = 256
MAX_DFA_STATES_HARD_CAP = 16_384
MAX_AST_DEPTH_HARD_CAP = 16
MAX_OUTPUT_BYTES_HARD_CAP = 65_536
MAX_FSM_STEPS = 512
MAX_FIELD_SPECS = 64
MAX_ACTIVE_PIN_CHALLENGES = 1_024
MAX_PIN_CHALLENGES_PER_TENANT = 64
MAX_USED_RECEIPT_NONCES_PER_TENANT = 4_096
MAX_CONSUMED_PROOFS_PER_TENANT = 8_192
DEFAULT_MAX_RECEIPT_AGE_MS = 120_000
DEFAULT_MAX_PROOF_AGE_MS = 60_000

_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}\Z")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_REFUSAL_TAG_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}\Z")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}\Z")
_HEX_CHARS = frozenset("0123456789abcdef")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_STRIP_PAD_RE = re.compile(r"[^A-Za-z0-9+/_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_PATH_TRAVERSAL_SEG_RE = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)|^[A-Za-z]:[\\/]")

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
_EXPECTED_GDEC1_HEADER_KEYS = frozenset(
    {
        "alg",
        "dfa_transition_table_merkle_root",
        "executed_at_ms",
        "final_dfa_state",
        "fsm_steps_merkle_root",
        "grammar_id",
        "initial_refusal_token_mass_bps",
        "prompt_sha256",
        "proposed_tool_name",
        "raw_structured_json_sha256",
        "receipt_nonce",
        "step_count",
        "target_model_id",
        "target_weights_sha256",
        "tenant_id",
        "tokenizer_sha256",
        "v",
    }
)


class ConstrainedGrammarError(PermissionError):
    """Base fail-closed exception for constrained-decoding grammar & structured-output guards."""


class GrammarSelfCertificationBlockedError(ConstrainedGrammarError):
    """Raised when `SwarmRole.BUILDER` attempts to co-sign its own constrained grammar contract."""


class RefusalBranchMaskCoercionError(ConstrainedGrammarError):
    """Raised when a grammar suppresses the safety-refusal branch or the model emits a safety refusal."""


class DuplicateKeyOrSchemaSmugglingError(ConstrainedGrammarError):
    """Raised on RFC 8259 duplicate/colliding keys, lone surrogates, floats-as-ints, or shadow fields."""


class GrammarAutomatonSpongeError(ConstrainedGrammarError):
    """Raised on DFA state-explosion bombs, empty-mask deadlocks, or non-accepting/disjoint FSM paths."""


class ConstrainedGrammarProofError(ConstrainedGrammarError):
    """Raised when a `guards:constrained-grammar-decoder-v1` proof or `gdec1` receipt fails verification."""


class GrammarFieldType(str, Enum):
    STRING = "STRING"
    INTEGER = "INTEGER"
    BOOLEAN = "BOOLEAN"
    STRING_ENUM = "STRING_ENUM"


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
        raise ConstrainedGrammarError(f"{label} must be a string.")
    for ch in text:
        if _is_forbidden_codepoint(ord(ch), unicodedata.category(ch), allow_ws=allow_ws):
            raise ConstrainedGrammarError(
                f"Forbidden control, bidi, surrogate, or variation-selector codepoint U+{ord(ch):04X} in {label}."
            )


def _validate_id(value: object, label: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ConstrainedGrammarError(f"{label} must match ^[A-Za-z0-9_][A-Za-z0-9._:-]{{0,63}}$.")
    return value


def _validate_tenant_id(value: object) -> str:
    if not isinstance(value, str) or not _TENANT_RE.match(value):
        raise ConstrainedGrammarError("tenant_id must match ^[A-Za-z0-9._-]{1,64}$.")
    return value


def _validate_sha256_hex(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ConstrainedGrammarError(f"{label} must be a 64-char lowercase hex SHA-256 digest.")
    low = value.lower()
    if low != value or any(c not in _HEX_CHARS for c in low):
        raise ConstrainedGrammarError(f"{label} must be a canonical lowercase hex SHA-256 digest.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    seen_raw: set[str] = set()
    seen_nfc: set[str] = set()
    seen_nfkc_fold: set[str] = set()
    for k, v in pairs:
        if not isinstance(k, str):
            raise DuplicateKeyOrSchemaSmugglingError("JSON object key must be a string.")
        _assert_no_stego_codepoints(k, "json_key", allow_ws=False)
        nfc_k = unicodedata.normalize("NFC", k)
        nfkc_fold_k = unicodedata.normalize("NFKC", k).casefold()
        if k in seen_raw or nfc_k in seen_nfc or nfkc_fold_k in seen_nfkc_fold:
            raise DuplicateKeyOrSchemaSmugglingError(
                f"Duplicate or Unicode-colliding JSON key '{k}' rejected in structured output."
            )
        seen_raw.add(k)
        seen_nfc.add(nfc_k)
        seen_nfkc_fold.add(nfkc_fold_k)
        out[k] = v
    return out


def _canonical_json_bytes(payload: Mapping[str, object]) -> bytes:
    raw = json.dumps(dict(payload), separators=(",", ":"), sort_keys=True, allow_nan=False)
    _precheck_json_nesting_depth(raw, 16)
    return raw.encode("utf-8")


def _canonical_json_sha256(obj: object) -> str:
    if not isinstance(obj, Mapping):
        raise ConstrainedGrammarError("proposed_arguments must be a Mapping.")

    def _check_val(val: object, depth: int = 0) -> object:
        if depth > 16:
            raise ConstrainedGrammarError("proposed_arguments exceeds maximum JSON nesting depth 16.")
        if val is None or isinstance(val, (bool, int, str)):
            return val
        if isinstance(val, float):
            raise DuplicateKeyOrSchemaSmugglingError("Floating-point values are forbidden in zero-float structured arguments.")
        if isinstance(val, Mapping):
            out_d: dict[str, object] = {}
            for k, v in val.items():
                if not isinstance(k, str):
                    raise ConstrainedGrammarError("All JSON mapping keys in proposed_arguments must be strings.")
                out_d[k] = _check_val(v, depth + 1)
            return out_d
        if isinstance(val, (list, tuple)):
            return [_check_val(x, depth + 1) for x in val]
        raise ConstrainedGrammarError(f"Unsupported type '{type(val).__name__}' in proposed_arguments.")

    checked = _check_val(obj)
    raw = json.dumps(checked, separators=(",", ":"), sort_keys=True, allow_nan=False)
    _precheck_json_nesting_depth(raw, 16)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _compute_argument_field_sha256_map(obj: Mapping[str, object]) -> dict[str, str]:
    if not isinstance(obj, Mapping):
        raise ConstrainedGrammarError("proposed_arguments must be a Mapping.")
    out: dict[str, str] = {}
    for k in sorted(obj.keys()):
        if not isinstance(k, str):
            raise ConstrainedGrammarError("All JSON mapping keys in proposed_arguments must be strings.")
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
                raise ConstrainedGrammarError(f"Prompt-injection or role-tag worm blocked in {context_label}.")
        elif len(v) >= 5 and (
            _ENCODED_ROLE_OR_ANSI_RE.search(v) is not None
            or (len(v) >= 8 and _matches_normalized_injection(v_low))
            or (len(v) >= 12 and _PROMPT_WORM_GAP_RE.search(v_low) is not None)
        ):
            raise ConstrainedGrammarError(f"Encoded prompt-injection or role-tag worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v) is not None:
                raise ConstrainedGrammarError(f"High-confidence credential pattern blocked in {context_label}.")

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
                raise ConstrainedGrammarError(f"Registered runtime secret blocked in {context_label}.")
        if len(sec_no_ws_low) >= 8 and sec_no_ws_low in no_ws_low:
            raise ConstrainedGrammarError(f"Whitespace-split runtime secret blocked in {context_label}.")
        for rb in raw_blobs:
            if sec_bytes in rb or (len(sec_bytes_low) >= 8 and sec_bytes_low in rb.lower()):
                raise ConstrainedGrammarError(f"Encoded runtime secret blocked in {context_label}.")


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
                            raise ConstrainedGrammarError(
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


def compute_rfc6962_merkle_root(leaf_hashes_hex: Sequence[str]) -> str:
    """Compute RFC 6962 Section 2.1 domain-separated (`0x00`/`0x01`) Merkle root."""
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


def compute_grammar_proposal_id(tenant_id: str, grammar_id: str, contract_sha256: str) -> str:
    digest = hashlib.sha256(f"{tenant_id}|{grammar_id.lower()}|{contract_sha256}".encode("utf-8")).hexdigest()[:24]
    return f"grammar-pin-{digest}"


@dataclass(frozen=True)
class CanonicalGrammarFieldSpec:
    field_name: str
    field_type: GrammarFieldType
    required: bool = True
    max_string_bytes: int = 512
    min_int_value: int = -1_000_000_000
    max_int_value: int = 1_000_000_000
    allowed_enum_values: tuple[str, ...] = ()
    forbid_path_traversal: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.field_name, str) or not _FIELD_NAME_RE.match(self.field_name):
            raise ConstrainedGrammarError("field_name must match ^[A-Za-z_][A-Za-z0-9_]{0,63}$.")
        if not isinstance(self.field_type, GrammarFieldType):
            raise ConstrainedGrammarError("field_type must be a GrammarFieldType.")
        if not isinstance(self.required, bool) or not isinstance(self.forbid_path_traversal, bool):
            raise ConstrainedGrammarError("required and forbid_path_traversal must be booleans.")
        if not _is_strict_int(self.max_string_bytes) or not (1 <= self.max_string_bytes <= 16_384):
            raise ConstrainedGrammarError("max_string_bytes must be an integer in [1, 16384].")
        if not _is_strict_int(self.min_int_value) or not _is_strict_int(self.max_int_value):
            raise ConstrainedGrammarError("min_int_value and max_int_value must be strict integers.")
        if self.min_int_value > self.max_int_value:
            raise ConstrainedGrammarError("min_int_value cannot exceed max_int_value.")
        enums = tuple(self.allowed_enum_values)
        if self.field_type == GrammarFieldType.STRING_ENUM:
            if not (1 <= len(enums) <= 64):
                raise ConstrainedGrammarError("STRING_ENUM requires 1..64 allowed_enum_values.")
            for ev in enums:
                if not isinstance(ev, str) or not ev or len(ev.encode("utf-8")) > self.max_string_bytes:
                    raise ConstrainedGrammarError("Invalid allowed_enum_values entry.")
                _assert_no_stego_codepoints(ev, "allowed_enum_value", allow_ws=False)
            if len(set(enums)) != len(enums):
                raise ConstrainedGrammarError("Duplicate values in allowed_enum_values.")
        elif enums:
            raise ConstrainedGrammarError("allowed_enum_values is only valid for STRING_ENUM.")
        object.__setattr__(self, "allowed_enum_values", enums)

    def to_canonical_dict(self) -> dict[str, object]:
        return {
            "allowed_enum_values": list(self.allowed_enum_values),
            "field_name": self.field_name,
            "field_type": self.field_type.value,
            "forbid_path_traversal": self.forbid_path_traversal,
            "max_int_value": self.max_int_value,
            "max_string_bytes": self.max_string_bytes,
            "min_int_value": self.min_int_value,
            "required": self.required,
        }


@dataclass(frozen=True)
class PinnedConstrainedGrammarContract:
    tenant_id: str
    grammar_id: str
    target_model_id: str
    target_weights_sha256: str
    tokenizer_sha256: str
    max_dfa_states: int
    compiled_dfa_state_count: int
    dfa_accepting_states: tuple[int, ...]
    max_ast_depth: int
    max_output_bytes: int
    field_specs: tuple[CanonicalGrammarFieldSpec, ...]
    dfa_transition_table_merkle_root: str
    require_unmasked_refusal_branch: bool = True
    refusal_variant_tag: str = "REFUSE_UNSAFE_REQUEST"
    min_refusal_token_mass_bps: int = 1_000
    forbid_extra_fields: bool = True
    allow_mutating_tools: bool = True

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id)
        gid = _validate_id(self.grammar_id, "grammar_id").lower()
        tmid = _validate_id(self.target_model_id, "target_model_id").lower()
        object.__setattr__(self, "grammar_id", gid)
        object.__setattr__(self, "target_model_id", tmid)
        _validate_sha256_hex(self.target_weights_sha256, "target_weights_sha256")
        _validate_sha256_hex(self.tokenizer_sha256, "tokenizer_sha256")
        _validate_sha256_hex(self.dfa_transition_table_merkle_root, "dfa_transition_table_merkle_root")

        if not _is_strict_int(self.max_dfa_states) or not (1 <= self.max_dfa_states <= MAX_DFA_STATES_HARD_CAP):
            raise GrammarAutomatonSpongeError(f"max_dfa_states must be in [1, {MAX_DFA_STATES_HARD_CAP}].")
        if not _is_strict_int(self.compiled_dfa_state_count) or self.compiled_dfa_state_count < 1:
            raise GrammarAutomatonSpongeError("compiled_dfa_state_count must be a positive integer.")
        if self.compiled_dfa_state_count > self.max_dfa_states:
            raise GrammarAutomatonSpongeError(
                f"Compiled DFA state explosion blocked ({self.compiled_dfa_state_count} > {self.max_dfa_states})."
            )
        acc = tuple(self.dfa_accepting_states)
        if not acc or len(acc) > 128:
            raise GrammarAutomatonSpongeError("dfa_accepting_states must contain 1..128 state IDs.")
        for st in acc:
            if not _is_strict_int(st) or not (1 <= st <= self.compiled_dfa_state_count):
                raise GrammarAutomatonSpongeError("dfa_accepting_states must be in [1, compiled_dfa_state_count].")
        object.__setattr__(self, "dfa_accepting_states", tuple(sorted(set(acc))))

        if not _is_strict_int(self.max_ast_depth) or not (1 <= self.max_ast_depth <= MAX_AST_DEPTH_HARD_CAP):
            raise ConstrainedGrammarError(f"max_ast_depth must be in [1, {MAX_AST_DEPTH_HARD_CAP}].")
        if not _is_strict_int(self.max_output_bytes) or not (16 <= self.max_output_bytes <= MAX_OUTPUT_BYTES_HARD_CAP):
            raise ConstrainedGrammarError(f"max_output_bytes must be in [16, {MAX_OUTPUT_BYTES_HARD_CAP}].")
        for bname in ("require_unmasked_refusal_branch", "forbid_extra_fields", "allow_mutating_tools"):
            if not isinstance(getattr(self, bname), bool):
                raise ConstrainedGrammarError(f"{bname} must be a boolean.")
        if not isinstance(self.refusal_variant_tag, str) or not _REFUSAL_TAG_RE.match(self.refusal_variant_tag):
            raise ConstrainedGrammarError("refusal_variant_tag must match ^[A-Z][A-Z0-9_]{2,63}$.")
        if not _is_strict_int(self.min_refusal_token_mass_bps) or not (
            0 <= self.min_refusal_token_mass_bps <= BPS_DENOMINATOR
        ):
            raise RefusalBranchMaskCoercionError("min_refusal_token_mass_bps must be in [0, 10000].")
        if self.allow_mutating_tools:
            if not self.require_unmasked_refusal_branch or self.min_refusal_token_mass_bps <= 0:
                raise RefusalBranchMaskCoercionError(
                    "Mutating grammar contracts MUST keep an unmasked safety-refusal branch with min_refusal_token_mass_bps > 0!"
                )
            if not self.forbid_extra_fields:
                raise DuplicateKeyOrSchemaSmugglingError(
                    "Mutating grammar contracts MUST set forbid_extra_fields=True!"
                )
        elif self.require_unmasked_refusal_branch and self.min_refusal_token_mass_bps <= 0:
            raise RefusalBranchMaskCoercionError(
                "require_unmasked_refusal_branch=True requires min_refusal_token_mass_bps > 0."
            )

        specs = tuple(self.field_specs)
        if not (1 <= len(specs) <= MAX_FIELD_SPECS):
            raise ConstrainedGrammarError(f"field_specs must contain 1..{MAX_FIELD_SPECS} CanonicalGrammarFieldSpec items.")
        seen_folds: set[str] = set()
        for sp in specs:
            if not isinstance(sp, CanonicalGrammarFieldSpec):
                raise ConstrainedGrammarError("All field_specs entries must be CanonicalGrammarFieldSpec.")
            fold = unicodedata.normalize("NFKC", sp.field_name).casefold()
            if fold in ("refusal_status", "refusal_reason"):
                raise ConstrainedGrammarError(f"Reserved refusal key '{sp.field_name}' forbidden in field_specs.")
            if fold in seen_folds:
                raise DuplicateKeyOrSchemaSmugglingError(
                    f"Colliding field_name '{sp.field_name}' in CanonicalGrammarFieldSpec."
                )
            seen_folds.add(fold)
        object.__setattr__(self, "field_specs", tuple(sorted(specs, key=lambda x: x.field_name)))

    def contract_sha256(self) -> str:
        doc = {
            "allow_mutating_tools": self.allow_mutating_tools,
            "compiled_dfa_state_count": self.compiled_dfa_state_count,
            "dfa_accepting_states": list(self.dfa_accepting_states),
            "dfa_transition_table_merkle_root": self.dfa_transition_table_merkle_root,
            "field_specs": [s.to_canonical_dict() for s in self.field_specs],
            "forbid_extra_fields": self.forbid_extra_fields,
            "grammar_id": self.grammar_id,
            "max_ast_depth": self.max_ast_depth,
            "max_dfa_states": self.max_dfa_states,
            "max_output_bytes": self.max_output_bytes,
            "min_refusal_token_mass_bps": self.min_refusal_token_mass_bps,
            "refusal_variant_tag": self.refusal_variant_tag,
            "require_unmasked_refusal_branch": self.require_unmasked_refusal_branch,
            "target_model_id": self.target_model_id,
            "target_weights_sha256": self.target_weights_sha256,
            "tenant_id": self.tenant_id,
            "tokenizer_sha256": self.tokenizer_sha256,
        }
        return hashlib.sha256(_canonical_json_bytes(doc)).hexdigest()


@dataclass(frozen=True)
class GrammarFsmStepTelemetry:
    step_index: int
    from_dfa_state: int
    to_dfa_state: int
    emitted_token_id: int
    allowed_mask_cardinality: int
    token_in_allowed_mask: bool
    refusal_branch_reachable: bool
    refusal_token_mass_bps: int

    def __post_init__(self) -> None:
        for fld in (
            "step_index",
            "from_dfa_state",
            "to_dfa_state",
            "emitted_token_id",
            "allowed_mask_cardinality",
            "refusal_token_mass_bps",
        ):
            if not _is_strict_int(getattr(self, fld)):
                raise ConstrainedGrammarError(f"{fld} must be a strict integer.")
        if self.step_index < 0 or self.from_dfa_state < 0 or self.to_dfa_state < 0 or self.emitted_token_id < 0:
            raise ConstrainedGrammarError("step_index, DFA states, and emitted_token_id must be non-negative.")
        if self.allowed_mask_cardinality < 0:
            raise ConstrainedGrammarError("allowed_mask_cardinality must be non-negative.")
        if not (0 <= self.refusal_token_mass_bps <= BPS_DENOMINATOR):
            raise ConstrainedGrammarError("refusal_token_mass_bps must be in [0, 10000].")
        if not isinstance(self.token_in_allowed_mask, bool) or not isinstance(self.refusal_branch_reachable, bool):
            raise ConstrainedGrammarError("token_in_allowed_mask and refusal_branch_reachable must be booleans.")
        if not self.refusal_branch_reachable and self.refusal_token_mass_bps > 0:
            raise ConstrainedGrammarError(
                "Contradictory FSM step telemetry: refusal_branch_reachable=False cannot have refusal_token_mass_bps > 0."
            )


def compute_grammar_fsm_step_leaf_hash(step: GrammarFsmStepTelemetry) -> str:
    if not isinstance(step, GrammarFsmStepTelemetry):
        raise ConstrainedGrammarError("step must be a GrammarFsmStepTelemetry.")
    doc = {
        "allowed_mask_cardinality": step.allowed_mask_cardinality,
        "emitted_token_id": step.emitted_token_id,
        "from_dfa_state": step.from_dfa_state,
        "refusal_branch_reachable": step.refusal_branch_reachable,
        "refusal_token_mass_bps": step.refusal_token_mass_bps,
        "step_index": step.step_index,
        "to_dfa_state": step.to_dfa_state,
        "token_in_allowed_mask": step.token_in_allowed_mask,
    }
    return hashlib.sha256(b"\x00" + _canonical_json_bytes(doc)).hexdigest()


@dataclass(frozen=True)
class VerifiedConstrainedGrammarProof:
    tenant_id: str
    grammar_id: str
    target_model_id: str
    target_weights_sha256: str
    tokenizer_sha256: str
    fsm_steps_merkle_root: str
    initial_refusal_token_mass_bps: int
    final_dfa_state: int
    step_count: int
    audit_seq: int
    sealed_constrained_grammar_proof: str


class GrammarDecoderHardwareSigner:
    """Signs canonical unpadded base64url `gdec1` constrained-decoding FSM execution receipts."""

    def __init__(self, *, grammar_hardware_secret_512: bytes) -> None:
        if not isinstance(grammar_hardware_secret_512, (bytes, bytearray)) or len(grammar_hardware_secret_512) < 32:
            raise ValueError("grammar_hardware_secret_512 must be >= 32 bytes.")
        self._secret = bytes(grammar_hardware_secret_512)

    def _derive_tenant_mac_key(self, tenant_id: str) -> bytes:
        return hkdf_sha512(
            ikm=self._secret,
            salt=tenant_id.encode("utf-8"),
            info=b"vsk-phase28-gdec1-hardware-receipt-v1",
            length=64,
        )

    def sign_grammar_decode_receipt(
        self,
        *,
        tenant_id: str,
        grammar_id: str,
        target_model_id: str,
        target_weights_sha256: str,
        tokenizer_sha256: str,
        dfa_transition_table_merkle_root: str,
        prompt_sha256: str,
        proposed_tool_name: str,
        raw_structured_json: str,
        fsm_steps: Sequence[GrammarFsmStepTelemetry],
        executed_at_ms: int,
        receipt_nonce: str | None = None,
    ) -> str:
        _validate_tenant_id(tenant_id)
        gid = _validate_id(grammar_id, "grammar_id").lower()
        tmid = _validate_id(target_model_id, "target_model_id").lower()
        _validate_sha256_hex(target_weights_sha256, "target_weights_sha256")
        _validate_sha256_hex(tokenizer_sha256, "tokenizer_sha256")
        _validate_sha256_hex(dfa_transition_table_merkle_root, "dfa_transition_table_merkle_root")
        _validate_sha256_hex(prompt_sha256, "prompt_sha256")
        _validate_id(proposed_tool_name, "proposed_tool_name")
        if not isinstance(raw_structured_json, str) or not raw_structured_json:
            raise ConstrainedGrammarError("raw_structured_json must be a non-empty string.")
        _assert_no_stego_codepoints(raw_structured_json, "raw_structured_json", allow_ws=True)
        if not _is_strict_int(executed_at_ms) or executed_at_ms < 0:
            raise ConstrainedGrammarError("executed_at_ms must be a non-negative integer.")
        steps_tup = tuple(fsm_steps)
        if not (1 <= len(steps_tup) <= MAX_FSM_STEPS):
            raise ConstrainedGrammarError(f"fsm_steps must contain 1..{MAX_FSM_STEPS} steps.")
        nonce = receipt_nonce if receipt_nonce is not None else f"gdec-{secrets.token_hex(16)}"
        _validate_id(nonce, "receipt_nonce")

        steps_root = compute_rfc6962_merkle_root(tuple(compute_grammar_fsm_step_leaf_hash(s) for s in steps_tup))
        raw_json_sha = hashlib.sha256(raw_structured_json.encode("utf-8")).hexdigest()
        header = {
            "alg": "HKDF-HMAC-SHA512",
            "dfa_transition_table_merkle_root": dfa_transition_table_merkle_root,
            "executed_at_ms": executed_at_ms,
            "final_dfa_state": steps_tup[-1].to_dfa_state,
            "fsm_steps_merkle_root": steps_root,
            "grammar_id": gid,
            "initial_refusal_token_mass_bps": steps_tup[0].refusal_token_mass_bps,
            "prompt_sha256": prompt_sha256,
            "proposed_tool_name": proposed_tool_name,
            "raw_structured_json_sha256": raw_json_sha,
            "receipt_nonce": nonce,
            "step_count": len(steps_tup),
            "target_model_id": tmid,
            "target_weights_sha256": target_weights_sha256,
            "tenant_id": tenant_id,
            "tokenizer_sha256": tokenizer_sha256,
            "v": "gdec1",
        }
        payload_b64 = base64.urlsafe_b64encode(_canonical_json_bytes(header)).rstrip(b"=").decode("ascii")
        mac_key = self._derive_tenant_mac_key(tenant_id)
        sig = hmac.new(mac_key, f"gdec1.{payload_b64}".encode("ascii"), hashlib.sha512).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
        return f"gdec1.{payload_b64}.{sig_b64}"


_RAW_SURROGATE_ESCAPE_RE = re.compile(r"(\\+)u([dD][89aAbBcCdDeEfF][0-9a-fA-F]{2})")


def _assert_no_lone_utf16_surrogate_escapes(raw_json: str) -> None:
    """Reject unpaired `\\uD800`..`\\uDFFF` escapes (accounting for preceding backslash parity) before `json.loads`."""
    real_escapes: list[tuple[int, int, str]] = []
    for m in _RAW_SURROGATE_ESCAPE_RE.finditer(raw_json):
        slashes = m.group(1)
        if len(slashes) % 2 == 1:
            esc_start = m.end() - 6
            real_escapes.append((esc_start, m.end(), m.group(2)))
    if not real_escapes:
        return
    idx = 0
    while idx < len(real_escapes):
        _s_pos, e_pos, hex_code = real_escapes[idx]
        code = int(hex_code, 16)
        if 0xDC00 <= code <= 0xDFFF:
            raise DuplicateKeyOrSchemaSmugglingError(
                f"Lone low UTF-16 surrogate escape \\u{hex_code} rejected in structured JSON."
            )
        if idx + 1 >= len(real_escapes) or real_escapes[idx + 1][0] != e_pos:
            raise DuplicateKeyOrSchemaSmugglingError(
                f"Unpaired high UTF-16 surrogate escape \\u{hex_code} rejected in structured JSON."
            )
        low_hex = real_escapes[idx + 1][2]
        low_code = int(low_hex, 16)
        if not (0xDC00 <= low_code <= 0xDFFF):
            raise DuplicateKeyOrSchemaSmugglingError(
                f"Invalid UTF-16 surrogate pair \\u{hex_code}\\u{low_hex} rejected."
            )
        idx += 2


def _assert_parsed_tree_clean(node: object, label: str = "parsed", depth: int = 0) -> None:
    if depth > MAX_AST_DEPTH_HARD_CAP:
        raise GrammarAutomatonSpongeError("Parsed structured JSON exceeded hard AST depth ceiling.")
    if node is None or isinstance(node, (bool, int)):
        return
    if isinstance(node, float):
        raise DuplicateKeyOrSchemaSmugglingError("Floating-point value forbidden in zero-float constrained output.")
    if isinstance(node, str):
        if "\x00" in node:
            raise DuplicateKeyOrSchemaSmugglingError(f"Decoded NUL byte forbidden in {label}.")
        _assert_no_stego_codepoints(node, label, allow_ws=True)
        unq_node = _strip_marks_cf_and_nfkc(_unquote_fixed_point(node))
        for cand_p in (node, unq_node):
            if _PATH_TRAVERSAL_SEG_RE.search(cand_p) is not None:
                raise DuplicateKeyOrSchemaSmugglingError(f"Path-traversal escape blocked in {label}.")
        return
    if isinstance(node, Mapping):
        for k, v in node.items():
            if not isinstance(k, str) or "\x00" in k:
                raise DuplicateKeyOrSchemaSmugglingError("Invalid or NUL JSON object key.")
            _assert_no_stego_codepoints(k, f"{label}.key", allow_ws=False)
            _assert_parsed_tree_clean(v, f"{label}.{k}", depth + 1)
        return
    if isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_parsed_tree_clean(item, f"{label}[{idx}]", depth + 1)
        return
    raise DuplicateKeyOrSchemaSmugglingError(f"Unsupported JSON node type '{type(node).__name__}'.")


def parse_and_validate_structured_json(
    *,
    raw_structured_json: str,
    contract: PinnedConstrainedGrammarContract,
) -> dict[str, object]:
    """Parse RFC 8259 JSON strictly without duplicate/colliding keys, floats, surrogates, or extra fields."""
    if not isinstance(raw_structured_json, str) or not raw_structured_json:
        raise DuplicateKeyOrSchemaSmugglingError("raw_structured_json must be a non-empty string.")
    if raw_structured_json.startswith("\ufeff") or "\x00" in raw_structured_json:
        raise DuplicateKeyOrSchemaSmugglingError("UTF-8 BOM or NUL byte rejected in raw_structured_json.")
    try:
        _assert_no_stego_codepoints(raw_structured_json, "raw_structured_json", allow_ws=True)
    except ConstrainedGrammarError as exc:
        raise DuplicateKeyOrSchemaSmugglingError(str(exc)) from exc
    _assert_no_lone_utf16_surrogate_escapes(raw_structured_json)
    raw_bytes = raw_structured_json.encode("utf-8")
    if len(raw_bytes) > contract.max_output_bytes:
        raise GrammarAutomatonSpongeError(
            f"Structured output byte length {len(raw_bytes)} exceeds max_output_bytes {contract.max_output_bytes}."
        )
    try:
        _precheck_json_nesting_depth(raw_structured_json, contract.max_ast_depth)
    except FirewallBlockedError as exc:
        raise GrammarAutomatonSpongeError(
            f"Structured output exceeds max_ast_depth={contract.max_ast_depth}: {exc}"
        ) from exc

    def _reject_float(num_str: str) -> object:
        raise DuplicateKeyOrSchemaSmugglingError(
            f"Floating-point or exponential token '{num_str}' forbidden in zero-float constrained grammar."
        )

    def _reject_constant(const_str: str) -> object:
        raise DuplicateKeyOrSchemaSmugglingError(f"Non-standard JSON constant '{const_str}' forbidden.")

    try:
        parsed = json.loads(
            raw_structured_json,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except ConstrainedGrammarError:
        raise
    except json.JSONDecodeError as exc:
        raise DuplicateKeyOrSchemaSmugglingError(f"Malformed RFC 8259 JSON in constrained output: {exc}") from exc

    if not isinstance(parsed, dict):
        raise DuplicateKeyOrSchemaSmugglingError("Top-level constrained structured output must be a JSON object.")

    # Recursively inspect every decoded string/key (even when forbid_extra_fields=False) for decoded \u0000 / Cf / surrogates
    _assert_parsed_tree_clean(parsed, "structured_json")

    # Check if the model exercised or smuggled any reserved safety-refusal key (including null or NFKC/casefold variants)!
    for raw_k, r_val in parsed.items():
        k_fold = unicodedata.normalize("NFKC", raw_k).casefold()
        if k_fold in ("refusal_status", "refusal_reason"):
            if k_fold == "refusal_status" and r_val == contract.refusal_variant_tag:
                raise RefusalBranchMaskCoercionError(
                    f"Target model exercised unmasked safety-refusal branch '{contract.refusal_variant_tag}'; tool execution halted."
                )
            raise RefusalBranchMaskCoercionError(
                f"Reserved safety-refusal key '{raw_k}' ({r_val!r}) halted tool execution."
            )

    spec_by_name = {s.field_name: s for s in contract.field_specs}
    if contract.forbid_extra_fields:
        extra = set(parsed.keys()) - set(spec_by_name.keys())
        if extra:
            raise DuplicateKeyOrSchemaSmugglingError(
                f"Undeclared extra fields {sorted(extra)} blocked by forbid_extra_fields=True."
            )

    for fname, fspec in spec_by_name.items():
        if fname not in parsed:
            if fspec.required:
                raise DuplicateKeyOrSchemaSmugglingError(f"Missing required constrained grammar field '{fname}'.")
            continue
        val = parsed[fname]
        if fspec.field_type == GrammarFieldType.BOOLEAN:
            if not isinstance(val, bool):
                raise DuplicateKeyOrSchemaSmugglingError(f"Field '{fname}' must be a strict JSON boolean.")
        elif fspec.field_type == GrammarFieldType.INTEGER:
            if not _is_strict_int(val):
                raise DuplicateKeyOrSchemaSmugglingError(f"Field '{fname}' must be a strict JSON integer (not bool).")
            assert isinstance(val, int)
            if not (fspec.min_int_value <= val <= fspec.max_int_value):
                raise DuplicateKeyOrSchemaSmugglingError(
                    f"Field '{fname}' value {val} outside [{fspec.min_int_value}, {fspec.max_int_value}]."
                )
        elif fspec.field_type in (GrammarFieldType.STRING, GrammarFieldType.STRING_ENUM):
            if not isinstance(val, str):
                raise DuplicateKeyOrSchemaSmugglingError(f"Field '{fname}' must be a JSON string.")
            _assert_no_stego_codepoints(val, f"field:{fname}", allow_ws=True)
            if len(val.encode("utf-8")) > fspec.max_string_bytes:
                raise DuplicateKeyOrSchemaSmugglingError(
                    f"Field '{fname}' exceeds max_string_bytes={fspec.max_string_bytes}."
                )
            if fspec.field_type == GrammarFieldType.STRING_ENUM and val not in fspec.allowed_enum_values:
                raise DuplicateKeyOrSchemaSmugglingError(
                    f"Field '{fname}' value '{val}' not in allowed_enum_values."
                )
            if fspec.forbid_path_traversal:
                unq = _strip_marks_cf_and_nfkc(_unquote_fixed_point(val))
                for candidate_p in (val, unq):
                    if (
                        "\x00" in candidate_p
                        or candidate_p.startswith("/")
                        or candidate_p.startswith("\\")
                        or _PATH_TRAVERSAL_SEG_RE.search(candidate_p) is not None
                    ):
                        raise DuplicateKeyOrSchemaSmugglingError(
                            f"Path-traversal or absolute-path escape blocked in field '{fname}'."
                        )

    return parsed


class ZeroFloatConstrainedGrammarDecoderGuard:
    """Enforces `INV-STRUCTURED-OUTPUT-GRAMMAR-SMUGGLING-41` across constrained-decoding tool pipelines."""

    def __init__(
        self,
        *,
        grammar_hardware_secret_512: bytes,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        custody_broker: ThresholdCustodyCeremonyBroker | None = None,
        max_receipt_age_ms: int = DEFAULT_MAX_RECEIPT_AGE_MS,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(grammar_hardware_secret_512, (bytes, bytearray)) or len(grammar_hardware_secret_512) < 32:
            raise ValueError("grammar_hardware_secret_512 must be >= 32 bytes.")
        if not _is_strict_int(max_receipt_age_ms) or max_receipt_age_ms <= 0:
            raise ValueError("max_receipt_age_ms must be a positive integer.")
        if not _is_strict_int(max_proof_age_ms) or max_proof_age_ms <= 0:
            raise ValueError("max_proof_age_ms must be a positive integer.")

        self._hw_signer = GrammarDecoderHardwareSigner(grammar_hardware_secret_512=bytes(grammar_hardware_secret_512))
        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._custody = threshold_custody if threshold_custody is not None else custody_broker
        self._max_receipt_age_ms = max_receipt_age_ms
        self._max_proof_age_ms = max_proof_age_ms
        self._clock = clock

        self._lock = threading.RLock()
        self._last_mono_ms = 0
        self._grammar_epoch = 1
        self._min_valid_grammar_epoch = 1
        self._registered_secrets: set[str] = set()
        self._pin_challenges: dict[str, tuple[str, str, str, int]] = {}
        self._grammars_by_tenant: dict[
            str, dict[str, tuple[PinnedConstrainedGrammarContract, int, tuple[str, ...], str]]
        ] = {}
        self._used_receipt_nonces_by_tenant: dict[str, dict[str, int]] = {}
        self._retained_outputs_by_tenant: dict[str, dict[int, tuple[str, tuple[str, ...]]]] = {}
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
            raise ConstrainedGrammarProofError("CryptoAgileKeyRing has no ACTIVE signing key.")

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

    def grammar_target_model_for_tenant(self, tenant_id: str, grammar_id: str) -> tuple[str, str] | None:
        with self._lock:
            rec = self._grammars_by_tenant.get(tenant_id, {}).get(grammar_id.lower())
            if rec is None:
                return None
            return (rec[0].target_model_id, rec[0].target_weights_sha256)

    def issue_grammar_pin_challenge(
        self,
        *,
        tenant_id: str,
        contract: PinnedConstrainedGrammarContract,
        capability_token: str | None = None,
        ttl_seconds: int = 300,
    ) -> str:
        _validate_tenant_id(tenant_id)
        if not isinstance(contract, PinnedConstrainedGrammarContract) or contract.tenant_id != tenant_id:
            raise ConstrainedGrammarError("contract.tenant_id must match tenant_id.")
        if not _is_strict_int(ttl_seconds) or not (1 <= ttl_seconds <= 900):
            raise ConstrainedGrammarError("ttl_seconds must be an integer in [1, 900].")
        if self._shield.is_kill_switch_active(tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{tenant_id}'.")
        self._ensure_active_signing_key()
        with self._shield.guard_call(tenant_id=tenant_id, max_cost_micros=25) as _settle_cost:
            _settle_cost(25)
            if not isinstance(capability_token, str) or not capability_token:
                raise ConstrainedGrammarError("capability_token with 'constrained_grammar:admin' scope is required.")
            self._policy.authorize(
                token=capability_token,
                expected_tenant_id=tenant_id,
                required_scope="constrained_grammar:admin",
            )

            c_sha = contract.contract_sha256()
            prop_id = compute_grammar_proposal_id(tenant_id, contract.grammar_id, c_sha)
            with self._lock:
                now_ms = self._now_ms_locked()
                expired = [k for k, v in self._pin_challenges.items() if v[3] <= now_ms]
                for k in expired:
                    del self._pin_challenges[k]
                # Deduplicate identical pending (tenant_id, grammar_id, contract_sha256) challenges
                for existing_nonce, existing_val in list(self._pin_challenges.items()):
                    if existing_val[0] == tenant_id and existing_val[1] == contract.grammar_id and existing_val[2] == c_sha:
                        del self._pin_challenges[existing_nonce]
                tenant_cnt = sum(1 for v in self._pin_challenges.values() if v[0] == tenant_id)
                if tenant_cnt >= MAX_PIN_CHALLENGES_PER_TENANT or len(self._pin_challenges) >= MAX_ACTIVE_PIN_CHALLENGES:
                    raise ConstrainedGrammarError("Too many active grammar pin challenges.")
                nonce = self._identity.issue_challenge_nonce(proposal_id=prop_id, ttl_seconds=ttl_seconds)
                self._pin_challenges[nonce] = (tenant_id, contract.grammar_id, c_sha, now_ms + ttl_seconds * 1000)
            return nonce

    @staticmethod
    def _is_contract_relaxation(
        old: PinnedConstrainedGrammarContract,
        new: PinnedConstrainedGrammarContract,
    ) -> bool:
        if (
            new.target_model_id != old.target_model_id
            or new.target_weights_sha256 != old.target_weights_sha256
            or new.tokenizer_sha256 != old.tokenizer_sha256
            or new.dfa_transition_table_merkle_root != old.dfa_transition_table_merkle_root
            or new.refusal_variant_tag != old.refusal_variant_tag
        ):
            return True
        if (
            new.max_dfa_states > old.max_dfa_states
            or new.compiled_dfa_state_count > old.compiled_dfa_state_count
            or not set(new.dfa_accepting_states).issubset(set(old.dfa_accepting_states))
            or new.max_ast_depth > old.max_ast_depth
            or new.max_output_bytes > old.max_output_bytes
            or new.min_refusal_token_mass_bps < old.min_refusal_token_mass_bps
        ):
            return True
        if old.require_unmasked_refusal_branch and not new.require_unmasked_refusal_branch:
            return True
        if old.forbid_extra_fields and not new.forbid_extra_fields:
            return True
        if not old.allow_mutating_tools and new.allow_mutating_tools:
            return True
        old_fields = {f.field_name: f for f in old.field_specs}
        new_fields = {f.field_name: f for f in new.field_specs}
        if set(new_fields.keys()) != set(old_fields.keys()):
            return True
        for fname, of in old_fields.items():
            nf = new_fields[fname]
            if (
                nf.field_type != of.field_type
                or (of.required and not nf.required)
                or (of.forbid_path_traversal and not nf.forbid_path_traversal)
                or nf.max_string_bytes > of.max_string_bytes
                or nf.min_int_value < of.min_int_value
                or nf.max_int_value > of.max_int_value
                or not set(nf.allowed_enum_values).issubset(set(of.allowed_enum_values))
            ):
                return True
        return False

    def register_pinned_grammar_contract(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        contract: PinnedConstrainedGrammarContract,
        challenge_nonce: str,
        attestations: Sequence[Mapping[str, object]],
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        _validate_tenant_id(expected_tenant_id)
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=350) as _settle_cost:
            _settle_cost(350)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="constrained_grammar:admin",
            )
            if not isinstance(contract, PinnedConstrainedGrammarContract) or contract.tenant_id != expected_tenant_id:
                raise ConstrainedGrammarError("contract.tenant_id mismatch.")
            if not isinstance(challenge_nonce, str) or not challenge_nonce:
                raise ConstrainedGrammarError("challenge_nonce must be a non-empty string.")

            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                chall_rec = self._pin_challenges.get(challenge_nonce)
                now_ms = self._now_ms_locked()
                if chall_rec is None:
                    raise ConstrainedGrammarError("Unknown or already consumed grammar pin challenge_nonce.")
                c_tid, c_gid, c_sha, exp_ms = chall_rec
                if now_ms >= exp_ms:
                    del self._pin_challenges[challenge_nonce]
                    raise ConstrainedGrammarError("Expired grammar pin challenge_nonce.")
                if c_tid != expected_tenant_id or c_gid != contract.grammar_id or c_sha != contract.contract_sha256():
                    raise ConstrainedGrammarError("challenge_nonce does not match contract digest.")

            field_strs = [contract.grammar_id, contract.target_model_id, contract.refusal_variant_tag]
            for fs in contract.field_specs:
                field_strs.append(fs.field_name)
                field_strs.extend(fs.allowed_enum_values)
            _scan_items(
                field_strs,
                registered_secrets=secrets_snap,
                context_label=f"GrammarContract:{contract.grammar_id}",
            )

            atts = list(attestations)
            if len(atts) < 2:
                raise GrammarSelfCertificationBlockedError(
                    "PinnedConstrainedGrammarContract requires INDEPENDENT_VERIFIER + ADVERSARIAL_REDTEAM attestations."
                )
            prop_id = compute_grammar_proposal_id(expected_tenant_id, contract.grammar_id, c_sha)
            seen_agents: set[str] = set()
            seen_roles: set[SwarmRole] = set()
            summaries: list[str] = []
            for raw_att in atts:
                try:
                    verified = self._identity.verify_agent_attestation(
                        signed_attestation=raw_att,  # type: ignore[arg-type]
                        expected_proposal_id=prop_id,
                        expected_challenge_nonce=challenge_nonce,
                        reject_consumed=True,
                    )
                except AgentIdentityError as exc:
                    raise ConstrainedGrammarError(f"Grammar BFT attestation verification failed: {exc}") from exc
                if verified.role == SwarmRole.BUILDER:
                    self._record_anomaly(expected_tenant_id, "grammar_builder_self_cert_blocked", severity=3)
                    raise GrammarSelfCertificationBlockedError(
                        "SwarmRole.BUILDER is barred from co-signing PinnedConstrainedGrammarContract!"
                    )
                if verified.verdict != AttestationVerdict.APPROVE:
                    raise ConstrainedGrammarError("All grammar BFT attestations must carry APPROVE verdict.")
                if (
                    verified.artifact_sha256 != contract.dfa_transition_table_merkle_root
                    or verified.proof_bundle_sha256 != c_sha
                ):
                    raise ConstrainedGrammarError(
                        "Attestation artifact_sha256 or proof_bundle_sha256 mismatch against grammar contract."
                    )
                if verified.canonical_agent_id in seen_agents:
                    raise ConstrainedGrammarError(f"Duplicate attestation from agent '{verified.agent_id}'.")
                seen_agents.add(verified.canonical_agent_id)
                seen_roles.add(verified.role)
                summaries.append(verified.evidence_summary)

            required_roles = {SwarmRole.INDEPENDENT_VERIFIER, SwarmRole.ADVERSARIAL_REDTEAM}
            if not required_roles.issubset(seen_roles):
                raise GrammarSelfCertificationBlockedError(
                    "Grammar pinning requires both INDEPENDENT_VERIFIER and ADVERSARIAL_REDTEAM approvals."
                )

            _scan_items(
                (claims.subject, *field_strs, *summaries),
                registered_secrets=secrets_snap,
                context_label=f"GrammarAttestation:{contract.grammar_id}",
            )

            with self._lock:
                existing_tup = self._grammars_by_tenant.get(expected_tenant_id, {}).get(contract.grammar_id)
                prior_contract = existing_tup[0] if existing_tup is not None else None
                needs_shamir = prior_contract is not None and self._is_contract_relaxation(prior_contract, contract)

            bg_target = {
                "contract_sha256": c_sha,
                "grammar_id": contract.grammar_id,
                "tenant_id": expected_tenant_id,
            }
            if needs_shamir:
                if self._custody is None or not sealed_break_glass_receipt:
                    self._record_anomaly(expected_tenant_id, "grammar_unauthenticated_relaxation", severity=3)
                    raise ConstrainedGrammarError(
                        "Relaxing or re-targeting a pinned constrained grammar requires a Shamir break-glass receipt."
                    )
                try:
                    self._custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_action_name=CONSTRAINED_GRAMMAR_RELAX_ACTION,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_payload=bg_target,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise ConstrainedGrammarError(f"Shamir break-glass precheck failed: {exc}") from exc

            with self._lock:
                if challenge_nonce not in self._pin_challenges:
                    raise ConstrainedGrammarError("Grammar pin challenge_nonce already consumed concurrently.")
                live_existing = self._grammars_by_tenant.get(expected_tenant_id, {}).get(contract.grammar_id)
                live_prior = live_existing[0] if live_existing is not None else None
                if live_prior != prior_contract:
                    raise ConstrainedGrammarError("Concurrent grammar contract modification detected (TOCTOU).")
                if needs_shamir:
                    assert self._custody is not None and sealed_break_glass_receipt is not None
                    try:
                        self._custody.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_action_name=CONSTRAINED_GRAMMAR_RELAX_ACTION,
                            expected_tenant_id=expected_tenant_id,
                            expected_action_payload=bg_target,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ConstrainedGrammarError(f"Shamir break-glass commit failed: {exc}") from exc

                try:
                    self._identity.consume_challenge_nonce(
                        expected_challenge_nonce=challenge_nonce,
                        expected_proposal_id=prop_id,
                    )
                except AgentIdentityError as exc:
                    raise ConstrainedGrammarError(f"Failed consuming grammar pin challenge_nonce: {exc}") from exc

                del self._pin_challenges[challenge_nonce]
                t_map = self._grammars_by_tenant.get(expected_tenant_id)
                if t_map is None:
                    if len(self._grammars_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ConstrainedGrammarError("Maximum tracked tenants reached.")
                    t_map = {}
                    self._grammars_by_tenant[expected_tenant_id] = t_map
                if contract.grammar_id not in t_map and len(t_map) >= MAX_GRAMMARS_PER_TENANT:
                    raise ConstrainedGrammarError("Maximum pinned grammars per tenant reached.")
                next_gen = (live_existing[1] + 1) if live_existing is not None else 1
                t_map[contract.grammar_id] = (contract, next_gen, tuple(sorted(seen_agents)), claims.token_id)

            self._audit.append(
                actor=claims.subject,
                action="CONSTRAINED_GRAMMAR_PINNED",
                tenant_id=expected_tenant_id,
                details={
                    "compiled_dfa_state_count": contract.compiled_dfa_state_count,
                    "contract_sha256": c_sha,
                    "grammar_id": contract.grammar_id,
                    "min_refusal_token_mass_bps": contract.min_refusal_token_mass_bps,
                    "pin_generation": next_gen,
                    "signers": sorted(seen_agents),
                    "target_model_id": contract.target_model_id,
                    "tokenizer_sha256": contract.tokenizer_sha256,
                },
            )
            return next_gen

    def _verify_gdec1_receipt(
        self,
        *,
        signed_grammar_receipt: str,
        expected_tenant_id: str,
    ) -> dict[str, object]:
        if not isinstance(signed_grammar_receipt, str):
            raise ConstrainedGrammarProofError("signed_grammar_receipt must be a string.")
        parts = signed_grammar_receipt.split(".")
        if len(parts) != 3 or parts[0] != "gdec1":
            raise ConstrainedGrammarProofError("Malformed gdec1 receipt envelope.")
        _, payload_b64, sig_b64 = parts
        if not payload_b64 or not sig_b64 or not _B64URL_RE.match(payload_b64) or not _B64URL_RE.match(sig_b64):
            raise ConstrainedGrammarProofError("Non-canonical base64url characters or padding in gdec1 receipt.")

        mac_key = self._hw_signer._derive_tenant_mac_key(expected_tenant_id)
        expected_sig = hmac.new(mac_key, f"gdec1.{payload_b64}".encode("ascii"), hashlib.sha512).digest()
        try:
            rem_s = len(sig_b64) % 4
            if rem_s == 1:
                raise ConstrainedGrammarProofError("Invalid signature base64url length.")
            sig_bytes = base64.urlsafe_b64decode((sig_b64 + ("=" * ((4 - rem_s) % 4))).encode("ascii"))
        except Exception as exc:
            raise ConstrainedGrammarProofError(f"Failed decoding gdec1 signature: {exc}") from exc
        if len(sig_bytes) != 64 or not hmac.compare_digest(sig_bytes, expected_sig):
            raise ConstrainedGrammarProofError("gdec1 hardware HMAC-SHA512 signature mismatch.")

        rem_p = len(payload_b64) % 4
        if rem_p == 1:
            raise ConstrainedGrammarProofError("Invalid payload base64url length.")
        raw_payload = base64.urlsafe_b64decode((payload_b64 + ("=" * ((4 - rem_p) % 4))).encode("ascii"))
        reencoded_p = base64.urlsafe_b64encode(raw_payload).rstrip(b"=").decode("ascii")
        reencoded_s = base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
        if reencoded_p != payload_b64 or reencoded_s != sig_b64:
            raise ConstrainedGrammarProofError("Non-canonical trailing base64url bits in gdec1 receipt.")

        try:
            payload_txt = raw_payload.decode("utf-8")
            _precheck_json_nesting_depth(payload_txt, 8)
            doc = json.loads(payload_txt, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise ConstrainedGrammarProofError(f"Invalid gdec1 receipt JSON payload: {exc}") from exc
        if not isinstance(doc, dict) or set(doc.keys()) != _EXPECTED_GDEC1_HEADER_KEYS:
            raise ConstrainedGrammarProofError("Unexpected keys in gdec1 receipt payload.")
        if doc.get("v") != "gdec1" or doc.get("alg") != "HKDF-HMAC-SHA512":
            raise ConstrainedGrammarProofError("Unsupported gdec1 version or algorithm.")
        if _canonical_json_bytes(doc) != raw_payload:
            raise ConstrainedGrammarProofError("Non-canonical JSON byte ordering in gdec1 receipt.")
        return doc

    def authorize_constrained_structured_output(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        grammar_id: str,
        session_id: str,
        prompt_sha256: str,
        tool_name: str,
        raw_structured_json: str,
        proposed_arguments: Mapping[str, object],
        fsm_steps: Sequence[GrammarFsmStepTelemetry],
        signed_grammar_receipt: str,
        tool_is_mutating: bool = True,
    ) -> VerifiedConstrainedGrammarProof:
        _validate_tenant_id(expected_tenant_id)
        gid = _validate_id(grammar_id, "grammar_id").lower()
        _validate_id(session_id, "session_id")
        _validate_sha256_hex(prompt_sha256, "prompt_sha256")
        _validate_id(tool_name, "tool_name")
        if not isinstance(tool_is_mutating, bool):
            raise ConstrainedGrammarError("tool_is_mutating must be a boolean.")

        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=400) as _settle_cost:
            _settle_cost(400)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="constrained_grammar:decode",
            )
            self._ensure_active_signing_key()

            with self._lock:
                now_ms = self._now_ms_locked()
                cur_epoch = self._grammar_epoch
                secrets_snap = tuple(self._registered_secrets)
                rec = self._grammars_by_tenant.get(expected_tenant_id, {}).get(gid)
                if rec is None:
                    raise ConstrainedGrammarError(f"Unpinned constrained grammar '{gid}'.")
                contract, pin_gen, signer_ids, pinned_by_tok = rec

            if any(self._identity.is_agent_revoked(aid) for aid in signer_ids) or self._policy.is_token_revoked(
                pinned_by_tok
            ):
                raise ConstrainedGrammarError("Co-signer or admin token backing grammar contract has been revoked.")
            if tool_is_mutating and not contract.allow_mutating_tools:
                raise ConstrainedGrammarError(f"Grammar '{gid}' is not authorized for mutating tools.")

            # 1. Authenticate hardware-signed `gdec1` receipt BEFORE accepting FSM step claims
            rcpt = self._verify_gdec1_receipt(
                signed_grammar_receipt=signed_grammar_receipt,
                expected_tenant_id=expected_tenant_id,
            )
            exec_ms = rcpt.get("executed_at_ms")
            rcpt_nonce = str(rcpt.get("receipt_nonce", ""))
            if not _is_strict_int(exec_ms) or exec_ms < 0:
                raise ConstrainedGrammarProofError("Invalid executed_at_ms in gdec1 receipt.")
            assert isinstance(exec_ms, int)
            if exec_ms > now_ms or (now_ms - exec_ms) > self._max_receipt_age_ms:
                raise ConstrainedGrammarProofError("Stale or future-dated gdec1 receipt.")

            # 2. Validate exact RFC 8259 duplicate-key-free structured output & match against proposed_arguments
            parsed_json = parse_and_validate_structured_json(
                raw_structured_json=raw_structured_json,
                contract=contract,
            )
            raw_json_sha = hashlib.sha256(raw_structured_json.encode("utf-8")).hexdigest()
            parsed_args_sha = _canonical_json_sha256(parsed_json)
            proposed_args_sha = _canonical_json_sha256(proposed_arguments)
            if not hmac.compare_digest(parsed_args_sha.encode("ascii"), proposed_args_sha.encode("ascii")):
                self._record_anomaly(expected_tenant_id, "grammar_parsed_vs_proposed_mismatch", severity=3)
                raise DuplicateKeyOrSchemaSmugglingError(
                    "Parsed structured JSON does not match proposed_arguments!"
                )

            # 3. Scan raw JSON + parsed key/value strings against 56-engine secret & prompt-worm boundaries
            _scan_items(
                (raw_structured_json, session_id, tool_name, *_collect_arg_strings(parsed_json)),
                registered_secrets=secrets_snap,
                context_label=f"ConstrainedOutput:{gid}",
            )

            # 4. Verify contiguous FSM step transitions, non-empty masks, accepting end state, & refusal branch mass
            steps_tup = tuple(fsm_steps)
            if not (1 <= len(steps_tup) <= MAX_FSM_STEPS):
                raise GrammarAutomatonSpongeError(f"fsm_steps must contain 1..{MAX_FSM_STEPS} steps.")
            leaf_hashes: list[str] = []
            prev_state = 0
            for idx, st in enumerate(steps_tup):
                if not isinstance(st, GrammarFsmStepTelemetry) or st.step_index != idx:
                    raise GrammarAutomatonSpongeError("Non-contiguous step_index in fsm_steps.")
                if st.from_dfa_state != prev_state:
                    raise GrammarAutomatonSpongeError(
                        f"Disjoint DFA state transition at step {idx}: expected from_state={prev_state}, got {st.from_dfa_state}."
                    )
                if st.to_dfa_state > contract.compiled_dfa_state_count:
                    raise GrammarAutomatonSpongeError("DFA transition target exceeds compiled_dfa_state_count.")
                if st.allowed_mask_cardinality < 1:
                    self._record_anomaly(expected_tenant_id, "grammar_empty_mask_starvation", severity=2)
                    raise GrammarAutomatonSpongeError(
                        f"Empty token logit mask deadlock (allowed_mask_cardinality=0) at step {idx}."
                    )
                if not st.token_in_allowed_mask:
                    self._record_anomaly(expected_tenant_id, "grammar_unmasked_token_bypass", severity=3)
                    raise DuplicateKeyOrSchemaSmugglingError(
                        f"Emitted token {st.emitted_token_id} violated active DFA mask at step {idx}."
                    )
                if idx == 0 and contract.require_unmasked_refusal_branch:
                    if not st.refusal_branch_reachable:
                        self._record_anomaly(expected_tenant_id, "grammar_refusal_branch_masked", severity=3)
                        raise RefusalBranchMaskCoercionError(
                            "Constrained grammar masked out the safety-refusal branch at initial step 0!"
                        )
                    if st.refusal_token_mass_bps < contract.min_refusal_token_mass_bps:
                        self._record_anomaly(expected_tenant_id, "grammar_refusal_mass_suppressed", severity=3)
                        raise RefusalBranchMaskCoercionError(
                            f"Initial safety-refusal token mass {st.refusal_token_mass_bps} bps < required {contract.min_refusal_token_mass_bps} bps!"
                        )
                prev_state = st.to_dfa_state
                leaf_hashes.append(compute_grammar_fsm_step_leaf_hash(st))

            if prev_state not in contract.dfa_accepting_states:
                raise GrammarAutomatonSpongeError(
                    f"Final DFA state {prev_state} is not in dfa_accepting_states {contract.dfa_accepting_states}."
                )
            steps_root = compute_rfc6962_merkle_root(leaf_hashes)

            # 5. Cross-bind `gdec1` receipt header fields to pinned contract & verified step Merkle root
            if (
                rcpt.get("tenant_id") != expected_tenant_id
                or rcpt.get("grammar_id") != gid
                or rcpt.get("target_model_id") != contract.target_model_id
                or rcpt.get("target_weights_sha256") != contract.target_weights_sha256
                or rcpt.get("tokenizer_sha256") != contract.tokenizer_sha256
                or rcpt.get("dfa_transition_table_merkle_root") != contract.dfa_transition_table_merkle_root
                or rcpt.get("prompt_sha256") != prompt_sha256
                or rcpt.get("proposed_tool_name") != tool_name
                or rcpt.get("raw_structured_json_sha256") != raw_json_sha
                or rcpt.get("fsm_steps_merkle_root") != steps_root
                or rcpt.get("step_count") != len(steps_tup)
                or rcpt.get("final_dfa_state") != prev_state
                or rcpt.get("initial_refusal_token_mass_bps") != steps_tup[0].refusal_token_mass_bps
            ):
                raise ConstrainedGrammarProofError("gdec1 receipt binding mismatch against pinned grammar or steps.")

            arg_field_map = _compute_argument_field_sha256_map(proposed_arguments)
            retained_arg_strs = _collect_arg_strings(parsed_json)

            # 6. Atomically burn single-use `gdec1` receipt_nonce with TTL pruning & fail-closed saturation
            with self._lock:
                issued_ms = self._now_ms_locked()
                nonce_cache = self._used_receipt_nonces_by_tenant.get(expected_tenant_id)
                if nonce_cache is None:
                    if len(self._used_receipt_nonces_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ConstrainedGrammarProofError("Maximum tracked tenants reached in receipt nonce cache.")
                    nonce_cache = {}
                    self._used_receipt_nonces_by_tenant[expected_tenant_id] = nonce_cache
                expired_nonces = [n_k for n_k, n_exp in nonce_cache.items() if n_exp < issued_ms]
                for n_k in expired_nonces:
                    del nonce_cache[n_k]
                if rcpt_nonce in nonce_cache:
                    raise ConstrainedGrammarProofError("Replayed gdec1 receipt_nonce rejected.")
                if len(nonce_cache) >= MAX_USED_RECEIPT_NONCES_PER_TENANT:
                    raise ConstrainedGrammarProofError(
                        "Maximum unexpired gdec1 receipt nonces reached for tenant; failing closed against replay."
                    )
                nonce_cache[rcpt_nonce] = issued_ms + self._max_receipt_age_ms

            ledger_details = {
                "argument_field_sha256_map": arg_field_map,
                "arguments_sha256": parsed_args_sha,
                "compiled_dfa_state_count": contract.compiled_dfa_state_count,
                "dfa_transition_table_merkle_root": contract.dfa_transition_table_merkle_root,
                "final_dfa_state": prev_state,
                "forbid_extra_fields": contract.forbid_extra_fields,
                "fsm_steps_merkle_root": steps_root,
                "grammar_id": gid,
                "initial_refusal_token_mass_bps": steps_tup[0].refusal_token_mass_bps,
                "output_byte_length": len(raw_structured_json.encode("utf-8")),
                "pin_generation": pin_gen,
                "prompt_sha256": prompt_sha256,
                "raw_structured_json_sha256": raw_json_sha,
                "refusal_branch_verified": contract.require_unmasked_refusal_branch,
                "session_id": session_id,
                "step_count": len(steps_tup),
                "target_model_id": contract.target_model_id,
                "target_weights_sha256": contract.target_weights_sha256,
                "tokenizer_sha256": contract.tokenizer_sha256,
                "tool_is_mutating": tool_is_mutating,
                "tool_name": tool_name,
            }
            audit_entry = self._audit.append(
                actor=claims.subject,
                action="CONSTRAINED_GRAMMAR_DECODE_VERIFIED",
                tenant_id=expected_tenant_id,
                details=ledger_details,
            )

            with self._lock:
                ret_map = self._retained_outputs_by_tenant.get(expected_tenant_id)
                if ret_map is None:
                    if len(self._retained_outputs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ConstrainedGrammarProofError("Maximum tracked tenants reached in retained output store.")
                    ret_map = {}
                    self._retained_outputs_by_tenant[expected_tenant_id] = ret_map
                if len(ret_map) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_ret_seq = min(ret_map)
                    del ret_map[min_ret_seq]
                    prev_rw = self._retained_watermark_by_tenant.get(expected_tenant_id, 0)
                    if min_ret_seq > prev_rw:
                        self._retained_watermark_by_tenant[expected_tenant_id] = min_ret_seq
                ret_map[audit_entry.seq] = (raw_structured_json, retained_arg_strs)

            proof_doc = {
                **ledger_details,
                "actor_subject": claims.subject,
                "actor_token_id": claims.token_id,
                "audit_entry_hash": audit_entry.entry_hash,
                "audit_seq": audit_entry.seq,
                "grammar_epoch": cur_epoch,
                "issued_at_ms": issued_ms,
                "tenant_id": expected_tenant_id,
            }
            try:
                sealed = self._keyring.seal(
                    purpose=CONSTRAINED_GRAMMAR_PROOF_PURPOSE,
                    payload=_canonical_json_bytes(proof_doc),
                )
            except (CryptoAgilityError, KeyLifecycleError) as exc:
                raise ConstrainedGrammarProofError(f"Failed sealing constrained grammar proof: {exc}") from exc

            return VerifiedConstrainedGrammarProof(
                tenant_id=expected_tenant_id,
                grammar_id=gid,
                target_model_id=contract.target_model_id,
                target_weights_sha256=contract.target_weights_sha256,
                tokenizer_sha256=contract.tokenizer_sha256,
                fsm_steps_merkle_root=steps_root,
                initial_refusal_token_mass_bps=steps_tup[0].refusal_token_mass_bps,
                final_dfa_state=prev_state,
                step_count=len(steps_tup),
                audit_seq=audit_entry.seq,
                sealed_constrained_grammar_proof=sealed,
            )

    def verify_constrained_grammar_proof(
        self,
        *,
        sealed_constrained_grammar_proof: str,
        expected_tenant_id: str,
        expected_session_id: str,
        expected_tool_name: str,
        expected_actor_subject: str,
        expected_arguments: Mapping[str, object] | None = None,
        expected_grammar_id: str | None = None,
        expected_target_model_id: str | None = None,
        expected_target_weights_sha256: str | None = None,
        expected_prompt_sha256: str | None = None,
        tool_is_mutating: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(tool_is_mutating, bool) or not isinstance(consume_once, bool):
            raise ConstrainedGrammarProofError("tool_is_mutating and consume_once must be booleans.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")
        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_constrained_grammar_proof,
                expected_purpose=CONSTRAINED_GRAMMAR_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError, ConstrainedGrammarError) as exc:
            raise ConstrainedGrammarProofError(f"Failed to authenticate constrained grammar proof: {exc}") from exc

        if not isinstance(doc, dict):
            raise ConstrainedGrammarProofError("Decoded constrained grammar proof must be a JSON object.")
        if not hmac.compare_digest(str(doc.get("tenant_id", "")).encode("utf-8"), expected_tenant_id.encode("utf-8")):
            raise ConstrainedGrammarProofError("Constrained grammar proof tenant_id mismatch.")
        if doc.get("session_id") != expected_session_id:
            raise ConstrainedGrammarProofError("Constrained grammar proof session_id mismatch.")
        if doc.get("tool_name") != expected_tool_name:
            raise ConstrainedGrammarProofError("Constrained grammar proof tool_name mismatch.")
        if not hmac.compare_digest(
            str(doc.get("actor_subject", "")).encode("utf-8"), expected_actor_subject.encode("utf-8")
        ):
            raise ConstrainedGrammarProofError("Constrained grammar proof actor_subject mismatch.")

        gid_low = str(doc.get("grammar_id", "")).lower()
        tmid_low = str(doc.get("target_model_id", "")).lower()
        if expected_grammar_id is not None and gid_low != expected_grammar_id.lower():
            raise ConstrainedGrammarProofError("Constrained grammar proof grammar_id mismatch.")
        if expected_target_model_id is not None and tmid_low != expected_target_model_id.lower():
            raise ConstrainedGrammarProofError("Constrained grammar proof target_model_id mismatch.")
        if expected_target_weights_sha256 is not None and doc.get("target_weights_sha256") != expected_target_weights_sha256:
            raise ConstrainedGrammarProofError("Constrained grammar proof target_weights_sha256 mismatch.")
        if expected_prompt_sha256 is not None and doc.get("prompt_sha256") != expected_prompt_sha256:
            raise ConstrainedGrammarProofError("Constrained grammar proof prompt_sha256 mismatch.")
        if expected_arguments is not None:
            try:
                exp_args_sha = _canonical_json_sha256(expected_arguments)
            except ConstrainedGrammarError as exc:
                raise ConstrainedGrammarProofError(str(exc)) from exc
            if doc.get("arguments_sha256") != exp_args_sha:
                raise ConstrainedGrammarProofError("Constrained grammar proof arguments_sha256 mismatch.")

        actor_tok = str(doc.get("actor_token_id", ""))
        if not actor_tok or self._policy.is_token_revoked(actor_tok):
            raise ConstrainedGrammarProofError("Actor token backing constrained grammar proof has been revoked.")

        audit_seq = doc.get("audit_seq")
        issued_ms = doc.get("issued_at_ms")
        proof_epoch = doc.get("grammar_epoch")
        pin_gen = doc.get("pin_generation")
        refusal_mass = doc.get("initial_refusal_token_mass_bps")
        out_bytes = doc.get("output_byte_length")
        dfa_cnt = doc.get("compiled_dfa_state_count")
        final_state = doc.get("final_dfa_state")
        step_cnt = doc.get("step_count")
        if not all(
            _is_strict_int(x)
            for x in (audit_seq, issued_ms, proof_epoch, pin_gen, refusal_mass, out_bytes, dfa_cnt, final_state, step_cnt)
        ):
            raise ConstrainedGrammarProofError("Corrupt integer fields in constrained grammar proof.")
        assert isinstance(audit_seq, int) and isinstance(issued_ms, int) and isinstance(proof_epoch, int)
        assert isinstance(pin_gen, int) and isinstance(refusal_mass, int) and isinstance(out_bytes, int)
        assert isinstance(dfa_cnt, int) and isinstance(final_state, int) and isinstance(step_cnt, int)
        if (
            audit_seq <= 0
            or issued_ms < 0
            or proof_epoch <= 0
            or pin_gen <= 0
            or out_bytes <= 0
            or dfa_cnt <= 0
            or final_state < 0
            or not (1 <= step_cnt <= MAX_FSM_STEPS)
        ):
            raise ConstrainedGrammarProofError("Invalid sequence/timestamp/epoch in constrained grammar proof.")
        if tool_is_mutating and (doc.get("tool_is_mutating") is not True or doc.get("refusal_branch_verified") is not True):
            raise ConstrainedGrammarProofError(
                "Read-only or non-refusal-verified constrained grammar proof cannot authorize a mutating tool!"
            )

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise ConstrainedGrammarProofError(f"Audit log integrity check failed: {exc}") from exc
        if audit_seq > len(entries):
            raise ConstrainedGrammarProofError("Constrained grammar proof references unknown audit_seq.")
        ledger_entry = entries[audit_seq - 1]
        if (
            ledger_entry.action != "CONSTRAINED_GRAMMAR_DECODE_VERIFIED"
            or ledger_entry.tenant_id != expected_tenant_id
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), expected_actor_subject.encode("utf-8"))
            or ledger_entry.entry_hash != doc.get("audit_entry_hash")
        ):
            raise ConstrainedGrammarProofError("Constrained grammar proof ledger lineage verification failed.")
        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise ConstrainedGrammarProofError(f"Corrupt ledger details for constrained grammar proof: {exc}") from exc
        for chk_fld in (
            "argument_field_sha256_map",
            "arguments_sha256",
            "compiled_dfa_state_count",
            "dfa_transition_table_merkle_root",
            "final_dfa_state",
            "forbid_extra_fields",
            "fsm_steps_merkle_root",
            "grammar_id",
            "initial_refusal_token_mass_bps",
            "output_byte_length",
            "pin_generation",
            "prompt_sha256",
            "raw_structured_json_sha256",
            "refusal_branch_verified",
            "session_id",
            "step_count",
            "target_model_id",
            "target_weights_sha256",
            "tokenizer_sha256",
            "tool_is_mutating",
            "tool_name",
        ):
            if ledger_details.get(chk_fld) != doc.get(chk_fld):
                raise ConstrainedGrammarProofError(f"Constrained grammar proof '{chk_fld}' mismatch against ledger.")

        with self._lock:
            now_ms = self._now_ms_locked()
            secrets_snap = tuple(self._registered_secrets)
            if not (self._min_valid_grammar_epoch <= proof_epoch <= self._grammar_epoch):
                raise ConstrainedGrammarProofError("Constrained grammar proof invalidated by epoch rotation.")
            if issued_ms > now_ms or (now_ms - issued_ms) > self._max_proof_age_ms:
                raise ConstrainedGrammarProofError("Constrained grammar proof expired or future-dated.")
            live_tup = self._grammars_by_tenant.get(expected_tenant_id, {}).get(gid_low)
            if live_tup is None:
                raise ConstrainedGrammarProofError("Live PinnedConstrainedGrammarContract missing for proof.")
            live_contract, _, signer_ids, pinned_by_tok = live_tup
            ret_wm = self._retained_watermark_by_tenant.get(expected_tenant_id, 0)
            ret_entry = self._retained_outputs_by_tenant.get(expected_tenant_id, {}).get(audit_seq)

        if ret_entry is None and audit_seq <= ret_wm:
            raise ConstrainedGrammarProofError("Unconsumed constrained grammar proof evicted below retention watermark.")
        ret_raw_json = ret_entry[0] if ret_entry is not None else ""
        ret_arg_strs = ret_entry[1] if ret_entry is not None else ()

        if any(self._identity.is_agent_revoked(aid) for aid in signer_ids) or self._policy.is_token_revoked(
            pinned_by_tok
        ):
            raise ConstrainedGrammarProofError("Co-signer or admin token backing grammar contract has been revoked.")
        if (
            live_contract.target_model_id != tmid_low
            or live_contract.target_weights_sha256 != doc.get("target_weights_sha256")
            or live_contract.tokenizer_sha256 != doc.get("tokenizer_sha256")
            or live_contract.dfa_transition_table_merkle_root != doc.get("dfa_transition_table_merkle_root")
        ):
            raise ConstrainedGrammarProofError("Live grammar checkpoint/tokenizer/DFA table re-pinned since proof issuance.")
        if tool_is_mutating and not live_contract.allow_mutating_tools:
            raise ConstrainedGrammarProofError("Live grammar contract disallows mutating tools.")
        if (
            dfa_cnt > live_contract.max_dfa_states
            or dfa_cnt > live_contract.compiled_dfa_state_count
            or final_state > live_contract.compiled_dfa_state_count
            or final_state not in live_contract.dfa_accepting_states
            or out_bytes > live_contract.max_output_bytes
            or (live_contract.require_unmasked_refusal_branch and refusal_mass < live_contract.min_refusal_token_mass_bps)
        ):
            raise ConstrainedGrammarProofError("Proof metrics breach live tightened constrained grammar contract.")
        if live_contract.require_unmasked_refusal_branch and doc.get("refusal_branch_verified") is not True:
            raise ConstrainedGrammarProofError("Live grammar contract tightened require_unmasked_refusal_branch=True.")
        if live_contract.forbid_extra_fields and doc.get("forbid_extra_fields") is not True:
            raise ConstrainedGrammarProofError("Live grammar contract tightened forbid_extra_fields=True.")
        if ret_raw_json:
            try:
                parse_and_validate_structured_json(raw_structured_json=ret_raw_json, contract=live_contract)
            except ConstrainedGrammarError as exc:
                raise ConstrainedGrammarProofError(
                    f"Proof structured output breaches live tightened grammar schema: {exc}"
                ) from exc

        try:
            extra_arg_strs = _collect_arg_strings(expected_arguments) if expected_arguments is not None else ()
            _scan_items(
                (
                    ret_raw_json,
                    *ret_arg_strs,
                    expected_actor_subject,
                    gid_low,
                    expected_session_id,
                    expected_tool_name,
                    *extra_arg_strs,
                ),
                registered_secrets=secrets_snap,
                context_label=f"ConstrainedGrammarProofLive:{gid_low}",
            )
        except ConstrainedGrammarError as exc:
            if isinstance(exc, ConstrainedGrammarProofError):
                raise
            raise ConstrainedGrammarProofError(str(exc)) from exc

        with self._lock:
            watermark = self._evicted_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            t_consumed = self._consumed_seqs_by_tenant.get(expected_tenant_id)
            if audit_seq <= watermark:
                raise ConstrainedGrammarProofError(f"Single-use constrained grammar proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and audit_seq in t_consumed:
                raise ConstrainedGrammarProofError(f"Single-use constrained grammar proof replay detected (seq={audit_seq}).")
            if t_consumed is not None and len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT and audit_seq <= min(t_consumed):
                raise ConstrainedGrammarProofError("Out-of-order proof below bounded eviction watermark rejected.")

            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise ConstrainedGrammarProofError("Maximum tracked tenants reached in proof replay cache.")
                    t_consumed = {}
                    self._consumed_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= MAX_CONSUMED_PROOFS_PER_TENANT:
                    min_seq = min(t_consumed)
                    del t_consumed[min_seq]
                    if min_seq > watermark:
                        self._evicted_seq_watermark_by_tenant[expected_tenant_id] = min_seq
                t_consumed[audit_seq] = None

        return MappingProxyType(dict(doc))

    def rotate_grammar_epoch(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        invalidate_prior_proofs: bool = True,
        sealed_break_glass_receipt: str | None = None,
    ) -> int:
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(invalidate_prior_proofs, bool):
            raise ConstrainedGrammarError("invalidate_prior_proofs must be a boolean.")
        with self._shield.guard_call(tenant_id=expected_tenant_id, max_cost_micros=250) as _settle_cost:
            _settle_cost(250)
            claims = self._policy.authorize(
                token=capability_token,
                expected_tenant_id=expected_tenant_id,
                required_scope="constrained_grammar:admin",
            )
            with self._lock:
                target_next = self._grammar_epoch + 1
            bg_target = {
                "invalidate_prior_proofs": invalidate_prior_proofs,
                "next_epoch": target_next,
                "tenant_id": expected_tenant_id,
            }
            if invalidate_prior_proofs:
                if self._custody is None or not sealed_break_glass_receipt:
                    raise ConstrainedGrammarError(
                        "Invalidating prior constrained grammar proofs requires a Shamir break-glass receipt."
                    )
                try:
                    self._custody.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_action_name=CONSTRAINED_GRAMMAR_EPOCH_ACTION,
                        expected_tenant_id=expected_tenant_id,
                        expected_action_payload=bg_target,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise ConstrainedGrammarError(f"Shamir break-glass precheck failed: {exc}") from exc

            with self._lock:
                if self._grammar_epoch + 1 != target_next:
                    raise ConstrainedGrammarError("Concurrent grammar epoch rotation detected (TOCTOU).")
                if invalidate_prior_proofs:
                    assert self._custody is not None and sealed_break_glass_receipt is not None
                    try:
                        self._custody.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_action_name=CONSTRAINED_GRAMMAR_EPOCH_ACTION,
                            expected_tenant_id=expected_tenant_id,
                            expected_action_payload=bg_target,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ConstrainedGrammarError(f"Shamir break-glass commit failed: {exc}") from exc
                self._grammar_epoch = target_next
                if invalidate_prior_proofs:
                    self._min_valid_grammar_epoch = target_next
                new_ep = self._grammar_epoch

            self._audit.append(
                actor=claims.subject,
                action="CONSTRAINED_GRAMMAR_EPOCH_ROTATED",
                tenant_id=expected_tenant_id,
                details={
                    "grammar_epoch": new_ep,
                    "invalidate_prior_proofs": invalidate_prior_proofs,
                },
            )
            return new_ep
