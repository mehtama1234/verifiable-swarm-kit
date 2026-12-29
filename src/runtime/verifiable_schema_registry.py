"""Phase 17 (North Star 8.0): Verifiable Backward/Forward/Full-Transitive Schema Evolution & Payload Projection Gate.

Prevents silent schema drift, two-step transitive compatibility bypasses (`v1 -> v2 -> v3`),
type narrowing/coercion bugs, and unvalidated extra-field smuggling across rolling multi-agent
fleets, event buses, and persistent state checkpoints:
1. Formal Algebraic `Reader-Accepts-Writer` Compatibility Proofs (`check_reader_accepts_writer`):
   - `writer_always_emits = w_f.required` (optional writer fields can be omitted on the wire!).
   - Rejects `writer.allow_additional_fields and not reader.allow_additional_fields`.
   - `FULL_TRANSITIVE` enforces BOTH `BACKWARD_TRANSITIVE` and `FORWARD_TRANSITIVE` across
     all historical generations within the active major epoch (`epoch_start .. N-1`).
2. Atomic Lock-Protected Shamir `(k, n)` Break-Glass Major-Version Cutover Override:
   - Pre-checks `verify_break_glass_receipt(..., consume_once=False)` outside `self._lock` and
     atomically consumes `consume_once=True` inside `self._lock` *after* re-verifying quotas
     and concurrent version lineage (zero burned Shamir receipts on races!).
   - Slices transitive history from the latest `used_break_glass_override` epoch boundary so
     `2.0.1` / `2.1.0` evolutions after a `2.0.0` major cutover are never bricked by `1.0.0`!
3. Deterministic Default Hydration, Non-String Tenant-Alias Bleed Guard & Bounded Payload Projection:
   - Enforces `MAX_TOTAL_PAYLOAD_CHARS = 65_536`, strict `str`-only `_TENANT_KEY_ALIASES`
     matching `claims.tenant_id`, 6-pass `Cf`/URL/NFKC/decoded-Base64/sliding-window scanning,
     and `MappingProxyType` freezing.
4. Single-Use Ledger-Anchored Compatibility Proofs (`schema:compatibility-proof-v1`).
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import re
import threading
from types import MappingProxyType
import unicodedata
import urllib.parse

from src.guards.wallet_shield import KillSwitchTrippedError, WalletShield
from src.resilience.containment import SelfHealingCoordinator
from src.security.ai_firewall import FirewallBlockedError, _precheck_json_nesting_depth
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError, KeyLifecycleError, KeyState
from src.security.memory_guard import _detect_prompt_poisoning, _matches_normalized_injection
from src.security.policy import PolicyEngine
from src.security.threshold_custody import BreakGlassReceiptError, ThresholdCustodyCeremonyBroker
from src.telemetry.audit_chain import AuditTamperError, TamperEvidentAuditLog


SCHEMA_COMPATIBILITY_PROOF_PURPOSE = "schema:compatibility-proof-v1"
SCHEMA_BREAKING_MAJOR_OVERRIDE_ACTION = "SCHEMA_BREAKING_MAJOR_EVOLUTION_OVERRIDE"

MAX_FIELDS_PER_SCHEMA = 64
MAX_VERSIONS_PER_SUBJECT = 64
MAX_SUBJECTS_PER_TENANT = 128
MAX_TRACKED_TENANTS = 256
MAX_UNKNOWN_EXTRA_FIELDS = 32
MAX_STRING_VALUE_CHARS = 4_096
MAX_LIST_ITEMS = 64
MAX_TOTAL_PAYLOAD_CHARS = 65_536

_SUBJECT_RE = re.compile(r"^[a-z][a-z0-9._-]{1,63}$")
_FIELD_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$")
_SEMVER_STRICT_RE = re.compile(r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")
_FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype", "__class__", "__dict__"})
_SUPPORTED_FIELD_TYPES = frozenset({"str", "int", "bool", "list_str"})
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


class _NoDefaultSentinel:
    def __repr__(self) -> str:
        return "NO_DEFAULT"


NO_DEFAULT = _NoDefaultSentinel()


class SchemaEvolutionError(PermissionError):
    """Base fail-closed exception for verifiable schema evolution & payload validation."""


class SchemaIncompatibilityError(SchemaEvolutionError):
    """Raised when a candidate schema violates its configured backward/forward/transitive mode."""


class SchemaPayloadValidationError(SchemaEvolutionError):
    """Raised when a runtime payload violates field types, bounds, enums, tenant isolation, or secret scans."""


class SchemaCompatibilityProofError(SchemaEvolutionError):
    """Raised when a `schema:compatibility-proof-v1` proof fails verification or is replayed."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX_CHARS for ch in value)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise SchemaCompatibilityProofError(f"Duplicate JSON key '{k}' rejected.")
        out[k] = v
    return out


def _validate_subject(value: object, label: str = "subject_name") -> str:
    if not isinstance(value, str) or not _SUBJECT_RE.match(value):
        raise ValueError(f"{label} must match ^[a-z][a-z0-9._-]{{1,63}}$.")
    return value


def _validate_clean_str(value: object, label: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{label} must be a non-empty string <= {max_len} chars.")
    for ch in value:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise ValueError(f"{label} cannot contain ASCII control characters.")
        if unicodedata.category(ch) == "Cf":
            raise SchemaEvolutionError(f"{label} contains forbidden Unicode format/BiDi character.")
    value.encode("utf-8")
    return value


def _validate_tenant_id(value: object, label: str = "expected_tenant_id") -> str:
    clean = _validate_clean_str(value, label, max_len=128)
    if "|" in clean:
        raise ValueError(f"{label} cannot contain '|'.")
    return clean


def _parse_strict_semver(version: str) -> tuple[int, int, int]:
    if not isinstance(version, str):
        raise ValueError("semver must be a string.")
    m = _SEMVER_STRICT_RE.match(version)
    if m is None:
        raise ValueError(f"Invalid strict SemVer '{version}' (expected MAJOR.MINOR.PATCH).")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _unquote_fixed_point(text: str, max_passes: int = 6) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _b64_invariants(raw: bytes) -> tuple[str, ...]:
    out: list[str] = []
    for pad in (b"", b"X", b"XX"):
        enc = base64.b64encode(pad + raw).decode("ascii")
        s = 0 if len(pad) == 0 else 4
        e = len(enc) - (4 if len(enc) % 4 != 0 or enc.endswith("=") else 0)
        core = enc[s:e]
        if len(core) >= 8:
            out.append(core)
            out.append(core.replace("+", "-").replace("/", "_"))
    return tuple(dict.fromkeys(out))


def _scan_schema_or_payload_buckets(
    buckets: Sequence[Sequence[str]],
    *,
    registered_secrets: Sequence[str],
    error_cls: type[SchemaEvolutionError],
    context_label: str,
) -> None:
    secret_bytes_list = [s.encode("utf-8") for s in registered_secrets]
    for strings in buckets:
        if not strings:
            continue
        seq_list = list(strings)
        orderings = [seq_list, list(reversed(seq_list)), sorted(seq_list)]
        blobs: list[str] = []
        for ord_seq in orderings:
            blobs.append(" ".join(ord_seq))
            blobs.append("".join(ord_seq))

        for candidate_blob in dict.fromkeys(blobs):
            if any(unicodedata.category(ch) == "Cf" for ch in candidate_blob):
                raise error_cls(f"Unicode format/BiDi character blocked in {context_label}.")
            unq = _unquote_fixed_point(candidate_blob)
            if any(unicodedata.category(ch) == "Cf" for ch in unq):
                raise error_cls(f"URL-encoded Unicode format/BiDi character blocked in {context_label}.")
            nfkc = unicodedata.normalize("NFKC", unq)
            if (
                _detect_prompt_poisoning(candidate_blob) is not None
                or _detect_prompt_poisoning(unq) is not None
                or _detect_prompt_poisoning(nfkc) is not None
            ):
                raise error_cls(f"Prompt-injection worm blocked in {context_label}.")

            no_ws = _WS_RE.sub("", nfkc)
            low_no_ws = no_ws.lower()
            hex_collapsed = _NON_HEX_RE.sub("", low_no_ws)
            b64_collapsed = _NON_B64_RE.sub("", no_ws)

            for spat in _HIGH_CONF_SECRET_PATTERNS:
                if spat.search(nfkc):
                    raise error_cls(f"Credential pattern blocked in {context_label}.")
            for sec, sec_b in zip(registered_secrets, secret_bytes_list):
                if sec in candidate_blob or sec in unq or sec in nfkc or sec in no_ws:
                    raise error_cls(f"Registered runtime secret blocked in {context_label}.")
                sec_hex = sec_b.hex()
                if len(sec_hex) >= 10 and (
                    sec_hex in low_no_ws
                    or sec_hex[1:-1] in low_no_ws
                    or sec_hex in hex_collapsed
                    or sec_hex[1:-1] in hex_collapsed
                ):
                    raise error_cls(f"Hex-encoded runtime secret blocked in {context_label}.")
                for bm in _b64_invariants(sec_b):
                    if bm in no_ws or bm in b64_collapsed:
                        raise error_cls(f"Base64-encoded runtime secret blocked in {context_label}.")

            b64_candidates = [m.group(0) for m in _B64_TOKEN_RE.finditer(no_ws)]
            if len(b64_collapsed) >= 12:
                if len(b64_collapsed) <= 8_192:
                    b64_candidates.append(b64_collapsed)
                else:
                    for offset in range(0, len(b64_collapsed), 4_096):
                        b64_candidates.append(b64_collapsed[offset : offset + 8_192])

            for cand in b64_candidates:
                tok = cand.replace("-", "+").replace("_", "/")
                for trim in (0, 1, 2, 3):
                    sub = tok[trim:]
                    if len(sub) < 12:
                        continue
                    rem = len(sub) % 4
                    if rem == 1:
                        sub = sub[:-1]
                    elif rem in (2, 3):
                        sub = sub + ("=" * (4 - rem))
                    try:
                        dec = base64.b64decode(sub, validate=False)
                    except Exception:
                        continue
                    if not dec:
                        continue
                    for sb in secret_bytes_list:
                        if sb in dec:
                            raise error_cls(f"Decoded Base64 runtime secret blocked in {context_label}.")
                    dec_text = dec.decode("utf-8", errors="ignore")
                    if dec_text:
                        for spat in _HIGH_CONF_SECRET_PATTERNS:
                            if spat.search(dec_text):
                                raise error_cls(f"Decoded Base64 credential pattern blocked in {context_label}.")
                        if len(dec_text) >= 12 and _matches_normalized_injection(dec_text):
                            raise error_cls(f"Decoded Base64 prompt worm blocked in {context_label}.")


class SchemaCompatibilityMode(Enum):
    """Algebraic schema evolution compatibility discipline enforced per subject."""

    BACKWARD = "BACKWARD"
    BACKWARD_TRANSITIVE = "BACKWARD_TRANSITIVE"
    FORWARD = "FORWARD"
    FORWARD_TRANSITIVE = "FORWARD_TRANSITIVE"
    FULL_TRANSITIVE = "FULL_TRANSITIVE"


@dataclass(frozen=True)
class SchemaFieldContract:
    """Typed, domain-bounded field contract with optional immutable default value."""

    name: str
    field_type: str
    required: bool = True
    default_value: object = NO_DEFAULT
    min_value: int | None = None
    max_value: int | None = None
    max_length: int | None = None
    allowed_values: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _FIELD_NAME_RE.match(self.name) or self.name in _FORBIDDEN_KEYS:
            raise ValueError(f"Invalid or forbidden field name: {self.name!r}")
        if self.field_type not in _SUPPORTED_FIELD_TYPES:
            raise ValueError(f"Unsupported field_type {self.field_type!r}; must be in {sorted(_SUPPORTED_FIELD_TYPES)}.")
        norm_alias = re.sub(r"[^a-z0-9]", "", self.name.lower())
        if norm_alias in _TENANT_KEY_ALIASES and self.field_type != "str":
            raise ValueError(f"Tenant-identifier field '{self.name}' must have field_type='str'.")
        if not isinstance(self.required, bool):
            raise TypeError("required must be a bool.")

        if self.min_value is not None:
            if self.field_type != "int" or not _is_strict_int(self.min_value):
                raise ValueError("min_value is only valid as a strict int on 'int' fields.")
        if self.max_value is not None:
            if self.field_type != "int" or not _is_strict_int(self.max_value):
                raise ValueError("max_value is only valid as a strict int on 'int' fields.")
        if self.min_value is not None and self.max_value is not None and self.min_value > self.max_value:
            raise ValueError("min_value cannot exceed max_value.")

        if self.max_length is not None:
            if self.field_type not in ("str", "list_str") or not _is_strict_int(self.max_length) or self.max_length < 1:
                raise ValueError("max_length must be a positive int on 'str' or 'list_str' fields.")
            if self.field_type == "str" and self.max_length > MAX_STRING_VALUE_CHARS:
                raise ValueError(f"max_length for 'str' cannot exceed {MAX_STRING_VALUE_CHARS}.")
            if self.field_type == "list_str" and self.max_length > MAX_LIST_ITEMS:
                raise ValueError(f"max_length for 'list_str' cannot exceed {MAX_LIST_ITEMS}.")

        if self.allowed_values is not None:
            if self.field_type not in ("str", "list_str"):
                raise ValueError("allowed_values is only supported on 'str' and 'list_str' fields.")
            if not isinstance(self.allowed_values, (set, frozenset)) or not self.allowed_values:
                raise ValueError("allowed_values must be a non-empty set/frozenset of strings.")
            norm_av = frozenset(_validate_clean_str(v, "allowed_values item", max_len=256) for v in self.allowed_values)
            if len(norm_av) > 128:
                raise ValueError("allowed_values cannot exceed 128 items.")
            object.__setattr__(self, "allowed_values", norm_av)

        if self.default_value is not NO_DEFAULT:
            frozen_def = self.validate_field_value(self.default_value)
            object.__setattr__(self, "default_value", frozen_def)

    @property
    def has_default(self) -> bool:
        return self.default_value is not NO_DEFAULT

    def validate_field_value(self, raw_val: object) -> object:
        if self.field_type == "bool":
            if not isinstance(raw_val, bool):
                raise SchemaPayloadValidationError(f"Field '{self.name}' must be a bool.")
            return raw_val
        if self.field_type == "int":
            if not _is_strict_int(raw_val):
                raise SchemaPayloadValidationError(f"Field '{self.name}' must be a strict int (bool rejected).")
            ival = int(raw_val)
            if self.min_value is not None and ival < self.min_value:
                raise SchemaPayloadValidationError(f"Field '{self.name}' ({ival}) < min_value ({self.min_value}).")
            if self.max_value is not None and ival > self.max_value:
                raise SchemaPayloadValidationError(f"Field '{self.name}' ({ival}) > max_value ({self.max_value}).")
            return ival
        if self.field_type == "str":
            if not isinstance(raw_val, str):
                raise SchemaPayloadValidationError(f"Field '{self.name}' must be a str.")
            if "\x00" in raw_val or any(ord(c) < 0x20 and c not in ("\n", "\t") or ord(c) == 0x7F for c in raw_val):
                raise SchemaPayloadValidationError(f"Field '{self.name}' contains forbidden control characters.")
            if any(unicodedata.category(c) == "Cf" for c in raw_val):
                raise SchemaPayloadValidationError(f"Field '{self.name}' contains Unicode format/BiDi character.")
            raw_val.encode("utf-8")
            limit = self.max_length if self.max_length is not None else MAX_STRING_VALUE_CHARS
            if len(raw_val) > limit:
                raise SchemaPayloadValidationError(f"Field '{self.name}' length ({len(raw_val)}) exceeds {limit}.")
            if self.allowed_values is not None and raw_val not in self.allowed_values:
                raise SchemaPayloadValidationError(f"Field '{self.name}' value {raw_val!r} not in allowed_values.")
            return raw_val
        if self.field_type == "list_str":
            if not isinstance(raw_val, (list, tuple)):
                raise SchemaPayloadValidationError(f"Field '{self.name}' must be a list/tuple of strings.")
            max_items = self.max_length if self.max_length is not None else MAX_LIST_ITEMS
            if len(raw_val) > max_items:
                raise SchemaPayloadValidationError(f"Field '{self.name}' item count ({len(raw_val)}) exceeds {max_items}.")
            out_items: list[str] = []
            for idx, item in enumerate(raw_val):
                if not isinstance(item, str) or len(item) > MAX_STRING_VALUE_CHARS:
                    raise SchemaPayloadValidationError(f"Field '{self.name}[{idx}]' must be a str <= {MAX_STRING_VALUE_CHARS}.")
                if "\x00" in item or any(ord(c) < 0x20 and c not in ("\n", "\t") or ord(c) == 0x7F for c in item):
                    raise SchemaPayloadValidationError(f"Field '{self.name}[{idx}]' contains control characters.")
                if any(unicodedata.category(c) == "Cf" for c in item):
                    raise SchemaPayloadValidationError(f"Field '{self.name}[{idx}]' contains Unicode format/BiDi character.")
                item.encode("utf-8")
                if self.allowed_values is not None and item not in self.allowed_values:
                    raise SchemaPayloadValidationError(f"Field '{self.name}[{idx}]' value {item!r} not in allowed_values.")
                out_items.append(item)
            return tuple(out_items)
        raise SchemaPayloadValidationError(f"Unsupported field_type '{self.field_type}'.")

    def to_canonical_dict(self) -> dict[str, object]:
        d: dict[str, object] = {
            "allowed_values": None if self.allowed_values is None else sorted(self.allowed_values),
            "field_type": self.field_type,
            "has_default": self.has_default,
            "max_length": self.max_length,
            "max_value": self.max_value,
            "min_value": self.min_value,
            "name": self.name,
            "required": self.required,
        }
        if self.has_default:
            d["default_value"] = list(self.default_value) if isinstance(self.default_value, tuple) else self.default_value
        return d


@dataclass(frozen=True)
class ContractSchemaSpec:
    """Immutable schema specification for a named swarm contract subject."""

    subject_name: str
    fields: Mapping[str, SchemaFieldContract]
    allow_additional_fields: bool = False

    def __post_init__(self) -> None:
        _validate_subject(self.subject_name)
        if not isinstance(self.allow_additional_fields, bool):
            raise TypeError("allow_additional_fields must be a bool.")
        if not isinstance(self.fields, Mapping) or not self.fields or len(self.fields) > MAX_FIELDS_PER_SCHEMA:
            raise ValueError(f"fields must be a non-empty mapping of <= {MAX_FIELDS_PER_SCHEMA} SchemaFieldContract items.")
        frozen_map: dict[str, SchemaFieldContract] = {}
        for k in sorted(self.fields.keys()):
            fc = self.fields[k]
            if not isinstance(fc, SchemaFieldContract) or fc.name != k:
                raise ValueError(f"fields key {k!r} must map to a SchemaFieldContract with matching .name.")
            frozen_map[k] = fc
        object.__setattr__(self, "fields", MappingProxyType(frozen_map))

    def canonical_sha256(self) -> str:
        doc = {
            "allow_additional_fields": self.allow_additional_fields,
            "fields": {k: self.fields[k].to_canonical_dict() for k in sorted(self.fields.keys())},
            "subject_name": self.subject_name,
        }
        return hashlib.sha256(json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()


def check_reader_accepts_writer(
    *,
    reader: ContractSchemaSpec,
    writer: ContractSchemaSpec,
) -> tuple[bool, str]:
    """Algebraic proof that EVERY valid wire payload emitted under `writer` is accepted by `reader`."""
    if not isinstance(reader, ContractSchemaSpec) or not isinstance(writer, ContractSchemaSpec):
        raise TypeError("reader and writer must be ContractSchemaSpec instances.")
    if reader.subject_name != writer.subject_name:
        return False, "Schema subject_name mismatch."

    # 1. Closed-world reader check: neither extra writer-declared fields NOR open-world writer extras can pass!
    if not reader.allow_additional_fields:
        if writer.allow_additional_fields:
            return (
                False,
                "Open-world writer (allow_additional_fields=True) can emit unknown fields rejected by closed-world reader.",
            )
        for w_name in sorted(writer.fields.keys()):
            if w_name not in reader.fields:
                return (
                    False,
                    f"Writer emits field '{w_name}' rejected by closed-world reader (allow_additional_fields=False).",
                )

    # 2. Every field expected by reader must either have a reader default/optionality OR be strictly required on wire by writer!
    for r_name in sorted(reader.fields.keys()):
        r_f = reader.fields[r_name]
        w_f = writer.fields.get(r_name)
        if w_f is None:
            if r_f.required and not r_f.has_default:
                return (
                    False,
                    f"Writer omits field '{r_name}' which is required by reader without a default_value.",
                )
            continue

        if w_f.field_type != r_f.field_type:
            return False, f"Field '{r_name}' type changed from '{w_f.field_type}' to '{r_f.field_type}'."

        # Wire presence guarantee: optional writer fields (`w_f.required == False`) MAY be omitted on raw JSON wire
        # even if `w_f` defines a reader-side default_value! Thus if `r_f` requires wire presence (`r_f.required and not r_f.has_default`),
        # `w_f.required` MUST be True!
        writer_always_emits_on_wire = w_f.required
        reader_requires_wire_presence = r_f.required and not r_f.has_default
        if reader_requires_wire_presence and not writer_always_emits_on_wire:
            return False, f"Writer makes field '{r_name}' optional on wire, but reader requires it without default."

        # Domain inclusion: Dom(w_f) ⊆ Dom(r_f)
        if r_f.field_type == "int":
            if r_f.min_value is not None and (w_f.min_value is None or w_f.min_value < r_f.min_value):
                return False, f"Field '{r_name}' min_value domain wider in writer ({w_f.min_value}) than reader ({r_f.min_value})."
            if r_f.max_value is not None and (w_f.max_value is None or w_f.max_value > r_f.max_value):
                return False, f"Field '{r_name}' max_value domain wider in writer ({w_f.max_value}) than reader ({r_f.max_value})."

        if r_f.field_type in ("str", "list_str"):
            w_eff_max = w_f.max_length if w_f.max_length is not None else (
                MAX_STRING_VALUE_CHARS if w_f.field_type == "str" else MAX_LIST_ITEMS
            )
            r_eff_max = r_f.max_length if r_f.max_length is not None else (
                MAX_STRING_VALUE_CHARS if r_f.field_type == "str" else MAX_LIST_ITEMS
            )
            if w_eff_max > r_eff_max:
                return False, f"Field '{r_name}' max_length wider in writer ({w_eff_max}) than reader ({r_eff_max})."

            if r_f.allowed_values is not None:
                if w_f.allowed_values is None or not w_f.allowed_values.issubset(r_f.allowed_values):
                    return False, f"Field '{r_name}' allowed_values in writer is not a subset of reader allowed_values."

    return True, "OK"


@dataclass(frozen=True)
class RegisteredSchemaVersion:
    """Immutable pinned schema generation anchored to `TamperEvidentAuditLog`."""

    tenant_id: str
    subject_name: str
    generation: int
    semver: str
    semver_tuple: tuple[int, int, int]
    compatibility_mode: SchemaCompatibilityMode
    schema_spec: ContractSchemaSpec
    schema_sha256: str
    used_break_glass_override: bool
    audit_seq: int
    sealed_compatibility_proof: str


class VerifiableSchemaEvolutionRegistry:
    """Algebraic backward/forward/full-transitive schema evolution & payload projection registry."""

    MAX_CONSUMED_PROOFS = 4_096
    OP_COST_MICROS = 3

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
    ) -> None:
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

        self._policy = policy_engine
        self._shield = wallet_shield
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody

        self._lock = threading.Lock()
        self._subjects: OrderedDict[
            str,
            OrderedDict[str, tuple[SchemaCompatibilityMode, list[RegisteredSchemaVersion]]],
        ] = OrderedDict()
        self._registered_secrets: set[str] = set()
        self._consumed_proof_seqs: set[int] = set()
        self._evicted_proof_seq_watermark: int = 0

    def register_sensitive_value(self, secret_value: str) -> None:
        """Register a runtime secret so it can never be embedded in schema defaults/enums or runtime payloads."""
        if not isinstance(secret_value, str) or len(secret_value) < 6 or "\x00" in secret_value:
            raise ValueError("secret_value must be a non-NUL string of >= 6 chars.")
        secret_value.encode("utf-8")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def _ensure_active_key(self) -> None:
        kid = self._keyring.active_kid
        if kid is None or self._keyring.key_state(kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("VerifiableSchemaEvolutionRegistry requires an ACTIVE key in CryptoAgileKeyRing.")

    def _scan_schema_spec(self, spec: ContractSchemaSpec, secrets_snap: Sequence[str]) -> None:
        key_strs: list[str] = [spec.subject_name]
        val_strs: list[str] = []
        for fname in sorted(spec.fields.keys()):
            fc = spec.fields[fname]
            key_strs.append(fname)
            if fc.allowed_values is not None:
                val_strs.extend(sorted(fc.allowed_values))
            if fc.has_default:
                if isinstance(fc.default_value, str):
                    val_strs.append(fc.default_value)
                elif isinstance(fc.default_value, tuple):
                    val_strs.extend(str(x) for x in fc.default_value)
        _scan_schema_or_payload_buckets(
            (val_strs, key_strs, key_strs + val_strs),
            registered_secrets=secrets_snap,
            error_cls=SchemaEvolutionError,
            context_label=f"schema '{spec.subject_name}'",
        )

    def _verify_compatibility_against_history(
        self,
        *,
        mode: SchemaCompatibilityMode,
        candidate: ContractSchemaSpec,
        history: Sequence[RegisteredSchemaVersion],
    ) -> tuple[bool, str]:
        if not history:
            return True, "GENESIS"

        # Slice transitive history from the latest Shamir break-glass major-epoch cutover boundary
        # so legitimate `2.0.1` / `2.1.0` evolutions after a `2.0.0` major cutover are not bricked by `1.0.0`!
        epoch_start = 0
        for idx, hv in enumerate(history):
            if hv.used_break_glass_override:
                epoch_start = idx
        active_epoch_history = list(history[epoch_start:])

        targets = (
            [active_epoch_history[-1]]
            if mode in (SchemaCompatibilityMode.BACKWARD, SchemaCompatibilityMode.FORWARD)
            else active_epoch_history
        )

        if mode in (
            SchemaCompatibilityMode.BACKWARD,
            SchemaCompatibilityMode.BACKWARD_TRANSITIVE,
            SchemaCompatibilityMode.FULL_TRANSITIVE,
        ):
            for old_ver in targets:
                ok, reason = check_reader_accepts_writer(reader=candidate, writer=old_ver.schema_spec)
                if not ok:
                    return False, f"{mode.value} violation reading {old_ver.semver}: {reason}"

        if mode in (
            SchemaCompatibilityMode.FORWARD,
            SchemaCompatibilityMode.FORWARD_TRANSITIVE,
            SchemaCompatibilityMode.FULL_TRANSITIVE,
        ):
            for old_ver in targets:
                ok, reason = check_reader_accepts_writer(reader=old_ver.schema_spec, writer=candidate)
                if not ok:
                    return False, f"{mode.value} violation writing to {old_ver.semver} reader: {reason}"

        return True, "OK"

    def register_schema_version(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        schema_spec: ContractSchemaSpec,
        semver: str,
        compatibility_mode: SchemaCompatibilityMode = SchemaCompatibilityMode.FULL_TRANSITIVE,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
        required_scope: str = "schema:register",
    ) -> RegisteredSchemaVersion:
        """Verify monotonic SemVer & algebraic compatibility (or atomic Shamir major bump) and pin schema."""
        _validate_tenant_id(expected_tenant_id)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(schema_spec, ContractSchemaSpec):
            raise TypeError("schema_spec must be a ContractSchemaSpec.")
        if not isinstance(compatibility_mode, SchemaCompatibilityMode):
            raise TypeError("compatibility_mode must be a SchemaCompatibilityMode.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be an integer >= 2.")
        new_ver = _parse_strict_semver(semver)

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if "|" in claims.tenant_id:
            raise ValueError("Authorized tenant_id cannot contain '|'.")
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            self._scan_schema_spec(schema_spec, secrets_snap)
            schema_sha = schema_spec.canonical_sha256()

            with self._lock:
                t_subjs = self._subjects.get(claims.tenant_id)
                if t_subjs is None and len(self._subjects) >= MAX_TRACKED_TENANTS:
                    raise SchemaEvolutionError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                existing_entry = None if t_subjs is None else t_subjs.get(schema_spec.subject_name)
                if existing_entry is None and t_subjs is not None and len(t_subjs) >= MAX_SUBJECTS_PER_TENANT:
                    raise SchemaEvolutionError(f"Per-tenant schema subject limit ({MAX_SUBJECTS_PER_TENANT}) reached.")

                if existing_entry is not None:
                    locked_mode, hist_copy = existing_entry[0], list(existing_entry[1])
                    if compatibility_mode != locked_mode:
                        raise SchemaIncompatibilityError(
                            f"Subject '{schema_spec.subject_name}' compatibility_mode is locked to {locked_mode.value} "
                            f"(cannot downgrade/switch to {compatibility_mode.value})!"
                        )
                    if len(hist_copy) >= MAX_VERSIONS_PER_SUBJECT:
                        raise SchemaEvolutionError(
                            f"Subject '{schema_spec.subject_name}' reached MAX_VERSIONS_PER_SUBJECT={MAX_VERSIONS_PER_SUBJECT}."
                        )
                    prev = hist_copy[-1]
                    if new_ver <= prev.semver_tuple:
                        raise SchemaIncompatibilityError(
                            f"SemVer downgrade/duplicate rejected for '{schema_spec.subject_name}': {semver} <= {prev.semver}."
                        )
                else:
                    locked_mode = compatibility_mode
                    hist_copy = []

            compat_ok, compat_reason = self._verify_compatibility_against_history(
                mode=locked_mode,
                candidate=schema_spec,
                history=hist_copy,
            )

            expected_bg_payload: dict[str, object] | None = None
            if not compat_ok:
                assert hist_copy, "Genesis schema cannot fail compatibility."
                prev_latest = hist_copy[-1]
                major_bumped = new_ver[0] > prev_latest.semver_tuple[0]
                if not major_bumped:
                    raise SchemaIncompatibilityError(
                        f"Breaking schema change on '{schema_spec.subject_name}' ({prev_latest.semver} -> {semver}) "
                        f"requires a MAJOR SemVer bump + Shamir break-glass override ({compat_reason})!"
                    )
                if sealed_break_glass_receipt is None:
                    raise SchemaIncompatibilityError(
                        f"Breaking major schema evolution ({prev_latest.semver} -> {semver}) blocked without Shamir "
                        f"break-glass authorization: {compat_reason}"
                    )
                if self._threshold is None:
                    raise SchemaIncompatibilityError("No ThresholdCustodyCeremonyBroker configured for break-glass override.")

                expected_bg_payload = {
                    "compatibility_mode": locked_mode.value,
                    "new_schema_sha256": schema_sha,
                    "new_semver": semver,
                    "previous_semver": prev_latest.semver,
                    "subject_name": schema_spec.subject_name,
                    "tenant_id": claims.tenant_id,
                }
                # Step 1: Non-destructive pre-check (`consume_once=False`) outside `self._lock`!
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=SCHEMA_BREAKING_MAJOR_OVERRIDE_ACTION,
                        expected_action_payload=expected_bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise SchemaIncompatibilityError(f"Break-glass major schema override invalid: {exc}") from exc

            with self._lock:
                t_subjs2 = self._subjects.get(claims.tenant_id)
                if t_subjs2 is None:
                    if len(self._subjects) >= MAX_TRACKED_TENANTS:
                        raise SchemaEvolutionError(f"Maximum tracked tenants ({MAX_TRACKED_TENANTS}) reached.")
                    t_subjs2 = OrderedDict()
                    self._subjects[claims.tenant_id] = t_subjs2

                cur_entry = t_subjs2.get(schema_spec.subject_name)
                if cur_entry is None and len(t_subjs2) >= MAX_SUBJECTS_PER_TENANT:
                    raise SchemaEvolutionError(f"Per-tenant schema subject limit ({MAX_SUBJECTS_PER_TENANT}) reached.")
                cur_hist = [] if cur_entry is None else cur_entry[1]
                if len(cur_hist) != len(hist_copy) or len(cur_hist) >= MAX_VERSIONS_PER_SUBJECT:
                    raise SchemaEvolutionError("Concurrent schema registration conflict; retry sequentially.")
                if cur_hist and new_ver <= cur_hist[-1].semver_tuple:
                    raise SchemaIncompatibilityError("Concurrent SemVer downgrade/duplicate rejected.")

                # Step 2: Atomically consume single-use Shamir break-glass receipt AFTER all lock & conflict checks pass!
                used_bg = False
                if expected_bg_payload is not None:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=SCHEMA_BREAKING_MAJOR_OVERRIDE_ACTION,
                            expected_action_payload=expected_bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise SchemaIncompatibilityError(f"Break-glass major schema override invalid: {exc}") from exc
                    used_bg = True

                gen = len(cur_hist) + 1
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="SCHEMA_EVOLUTION_VERSION_REGISTERED",
                    details={
                        "compatibility_mode": locked_mode.value,
                        "generation": gen,
                        "schema_sha256": schema_sha,
                        "semver": semver,
                        "subject_name": schema_spec.subject_name,
                        "used_break_glass_override": used_bg,
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "compatibility_mode": locked_mode.value,
                    "generation": gen,
                    "schema_sha256": schema_sha,
                    "semver": semver,
                    "subject_name": schema_spec.subject_name,
                    "tenant_id": claims.tenant_id,
                    "used_break_glass_override": used_bg,
                }
                sealed = self._keyring.seal(
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True).encode("utf-8"),
                    purpose=SCHEMA_COMPATIBILITY_PROOF_PURPOSE,
                )
                reg_ver = RegisteredSchemaVersion(
                    tenant_id=claims.tenant_id,
                    subject_name=schema_spec.subject_name,
                    generation=gen,
                    semver=semver,
                    semver_tuple=new_ver,
                    compatibility_mode=locked_mode,
                    schema_spec=schema_spec,
                    schema_sha256=schema_sha,
                    used_break_glass_override=used_bg,
                    audit_seq=entry.seq,
                    sealed_compatibility_proof=sealed,
                )
                if cur_entry is None:
                    t_subjs2[schema_spec.subject_name] = (locked_mode, [reg_ver])
                else:
                    cur_hist.append(reg_ver)

            settle(self.OP_COST_MICROS)
            return reg_ver

    def validate_and_project_payload(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        subject_name: str,
        reader_semver: str,
        raw_payload: Mapping[str, object],
        required_scope: str = "schema:validate",
    ) -> Mapping[str, object]:
        """Validate payload against pinned `(subject_name, reader_semver)`, hydrate defaults, project & freeze."""
        _validate_tenant_id(expected_tenant_id)
        _validate_subject(subject_name)
        _parse_strict_semver(reader_semver)
        _validate_clean_str(required_scope, "required_scope", max_len=64)
        if not isinstance(raw_payload, Mapping):
            raise TypeError("raw_payload must be a Mapping.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope=required_scope,
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=1) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                sub_entry = self._subjects.get(claims.tenant_id, {}).get(subject_name)
                target_ver = None
                if sub_entry is not None:
                    for rv in sub_entry[1]:
                        if rv.semver == reader_semver:
                            target_ver = rv
                            break

            if target_ver is None:
                raise SchemaPayloadValidationError(
                    f"Unknown schema subject '{subject_name}' @ '{reader_semver}' for tenant '{claims.tenant_id}'."
                )

            spec = target_ver.schema_spec
            if len(raw_payload) > len(spec.fields) + MAX_UNKNOWN_EXTRA_FIELDS:
                raise SchemaPayloadValidationError("raw_payload exceeds maximum permitted key count.")

            total_chars = 0
            raw_keys_sorted: list[str] = []
            extra_val_strings: list[str] = []
            for rk in raw_payload.keys():
                if not isinstance(rk, str) or not rk or len(rk) > 64 or rk in _FORBIDDEN_KEYS:
                    raise SchemaPayloadValidationError(f"Forbidden or malformed payload key: {rk!r}")
                if any(unicodedata.category(c) == "Cf" for c in rk):
                    raise SchemaPayloadValidationError(f"Unicode format/BiDi character forbidden in key: {rk!r}")
                total_chars += len(rk)
                raw_keys_sorted.append(rk)
            raw_keys_sorted.sort()

            unknown_keys = [k for k in raw_keys_sorted if k not in spec.fields]
            if unknown_keys and not spec.allow_additional_fields:
                raise SchemaPayloadValidationError(
                    f"Unknown field(s) {unknown_keys} rejected by closed-world schema '{subject_name}@{reader_semver}'!"
                )
            for uk in unknown_keys:
                uv = raw_payload[uk]
                norm_alias = re.sub(r"[^a-z0-9]", "", uk.lower())
                if norm_alias in _TENANT_KEY_ALIASES:
                    if not isinstance(uv, str) or not hmac.compare_digest(uv.encode("utf-8"), claims.tenant_id.encode("utf-8")):
                        raise SchemaPayloadValidationError(f"Cross-tenant bleed blocked in extra field '{uk}'!")
                if isinstance(uv, str):
                    if len(uv) > MAX_STRING_VALUE_CHARS or "\x00" in uv or any(unicodedata.category(c) == "Cf" for c in uv):
                        raise SchemaPayloadValidationError(f"Invalid string in unknown field '{uk}'.")
                    total_chars += len(uv)
                    if total_chars > MAX_TOTAL_PAYLOAD_CHARS:
                        raise SchemaPayloadValidationError(
                            f"Payload exceeds MAX_TOTAL_PAYLOAD_CHARS ({MAX_TOTAL_PAYLOAD_CHARS})."
                        )
                    extra_val_strings.append(uv)
                elif isinstance(uv, (list, tuple)):
                    if len(uv) > MAX_LIST_ITEMS:
                        raise SchemaPayloadValidationError(f"Oversize list in unknown field '{uk}'.")
                    for item in uv:
                        if isinstance(item, str):
                            if len(item) > MAX_STRING_VALUE_CHARS or "\x00" in item or any(unicodedata.category(c) == "Cf" for c in item):
                                raise SchemaPayloadValidationError(f"Invalid list item in unknown field '{uk}'.")
                            total_chars += len(item)
                            if total_chars > MAX_TOTAL_PAYLOAD_CHARS:
                                raise SchemaPayloadValidationError(
                                    f"Payload exceeds MAX_TOTAL_PAYLOAD_CHARS ({MAX_TOTAL_PAYLOAD_CHARS})."
                                )
                            extra_val_strings.append(item)
                        elif not (item is None or isinstance(item, bool) or _is_strict_int(item)):
                            raise SchemaPayloadValidationError(f"Nested container forbidden in unknown field '{uk}'.")
                elif not (uv is None or isinstance(uv, bool) or _is_strict_int(uv)):
                    raise SchemaPayloadValidationError(f"Nested mapping/object forbidden in unknown field '{uk}'.")

            projected: dict[str, object] = {}
            val_strings: list[str] = []
            for fname in sorted(spec.fields.keys()):
                fc = spec.fields[fname]
                if fname in raw_payload:
                    v = fc.validate_field_value(raw_payload[fname])
                    projected[fname] = v
                elif fc.has_default:
                    projected[fname] = fc.default_value
                elif fc.required:
                    raise SchemaPayloadValidationError(
                        f"Missing required field '{fname}' for schema '{subject_name}@{reader_semver}'!"
                    )

                if fname in projected:
                    pv = projected[fname]
                    norm_alias = re.sub(r"[^a-z0-9]", "", fname.lower())
                    if norm_alias in _TENANT_KEY_ALIASES:
                        if not isinstance(pv, str) or not hmac.compare_digest(pv.encode("utf-8"), claims.tenant_id.encode("utf-8")):
                            raise SchemaPayloadValidationError(f"Cross-tenant data bleed blocked in field '{fname}'!")
                    if isinstance(pv, str):
                        total_chars += len(pv)
                        if total_chars > MAX_TOTAL_PAYLOAD_CHARS:
                            raise SchemaPayloadValidationError(
                                f"Payload exceeds MAX_TOTAL_PAYLOAD_CHARS ({MAX_TOTAL_PAYLOAD_CHARS})."
                            )
                        val_strings.append(pv)
                    elif isinstance(pv, tuple):
                        for x in pv:
                            sx = str(x)
                            total_chars += len(sx)
                            if total_chars > MAX_TOTAL_PAYLOAD_CHARS:
                                raise SchemaPayloadValidationError(
                                    f"Payload exceeds MAX_TOTAL_PAYLOAD_CHARS ({MAX_TOTAL_PAYLOAD_CHARS})."
                                )
                            val_strings.append(sx)

            _scan_schema_or_payload_buckets(
                (val_strings, extra_val_strings, raw_keys_sorted, raw_keys_sorted + val_strings + extra_val_strings),
                registered_secrets=secrets_snap,
                error_cls=SchemaPayloadValidationError,
                context_label=f"payload for '{subject_name}@{reader_semver}'",
            )

            settle(1)
            return MappingProxyType(projected)

    def verify_compatibility_proof(
        self,
        *,
        sealed_compatibility_proof: str,
        expected_tenant_id: str,
        expected_subject_name: str,
        expected_semver: str | None = None,
        expected_schema_sha256: str | None = None,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify `schema:compatibility-proof-v1` proof against kill-switch, live ledger, and single-use replay."""
        _validate_tenant_id(expected_tenant_id)
        _validate_subject(expected_subject_name, "expected_subject_name")
        if expected_semver is not None:
            _parse_strict_semver(expected_semver)
        if expected_schema_sha256 is not None and not _is_hex64(expected_schema_sha256):
            raise ValueError("expected_schema_sha256 must be 64 lowercase hex chars or None.")
        if not isinstance(consume_once, bool):
            raise TypeError("consume_once must be a bool.")
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise SchemaCompatibilityProofError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")
        if (
            not isinstance(sealed_compatibility_proof, str)
            or not sealed_compatibility_proof
            or len(sealed_compatibility_proof) > 32_768
        ):
            raise SchemaCompatibilityProofError("Invalid sealed_compatibility_proof envelope.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_compatibility_proof,
                expected_purpose=SCHEMA_COMPATIBILITY_PROOF_PURPOSE,
            )
            raw_text = raw_bytes.decode("utf-8")
            _precheck_json_nesting_depth(raw_text, 16)
            doc = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
        except (CryptoAgilityError, FirewallBlockedError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SchemaCompatibilityProofError(f"Schema compatibility proof authentication failed: {exc}") from exc

        if not isinstance(doc, dict):
            raise SchemaCompatibilityProofError("Schema compatibility proof payload must be a JSON object.")

        seq = doc.get("audit_seq")
        ent_hash = doc.get("audit_entry_hash")
        t_id = doc.get("tenant_id")
        actor_sub = doc.get("actor_subject")
        subj = doc.get("subject_name")
        s_ver = doc.get("semver")
        s_sha = doc.get("schema_sha256")
        gen = doc.get("generation")
        c_mode = doc.get("compatibility_mode")
        used_bg = doc.get("used_break_glass_override")

        if (
            not _is_strict_int(seq)
            or seq <= 0
            or not _is_hex64(ent_hash)
            or not isinstance(t_id, str)
            or not hmac.compare_digest(t_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not isinstance(actor_sub, str)
            or not actor_sub
            or subj != expected_subject_name
            or not isinstance(s_ver, str)
            or not _is_hex64(s_sha)
            or not _is_strict_int(gen)
            or gen < 1
            or not isinstance(c_mode, str)
            or not isinstance(used_bg, bool)
        ):
            raise SchemaCompatibilityProofError("Schema compatibility proof metadata mismatch.")

        if expected_semver is not None and s_ver != expected_semver:
            raise SchemaCompatibilityProofError("Schema compatibility proof semver mismatch.")
        if expected_schema_sha256 is not None and not hmac.compare_digest(
            s_sha.encode("ascii"),
            expected_schema_sha256.encode("ascii"),
        ):
            raise SchemaCompatibilityProofError("Schema compatibility proof schema_sha256 mismatch.")

        entries = self._audit.snapshot()
        try:
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise SchemaCompatibilityProofError(f"Audit ledger integrity check failed: {exc}") from exc

        if seq > len(entries):
            raise SchemaCompatibilityProofError("Schema compatibility proof references nonexistent audit_seq.")
        ledger_entry = entries[seq - 1]
        if (
            ledger_entry.action != "SCHEMA_EVOLUTION_VERSION_REGISTERED"
            or not hmac.compare_digest(ledger_entry.tenant_id.encode("utf-8"), expected_tenant_id.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.actor.encode("utf-8"), actor_sub.encode("utf-8"))
            or not hmac.compare_digest(ledger_entry.entry_hash.encode("ascii"), ent_hash.encode("ascii"))
        ):
            raise SchemaCompatibilityProofError("Schema compatibility proof failed live ledger lineage verification!")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ldet = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except Exception as exc:
            raise SchemaCompatibilityProofError("Corrupted details_json in ledger entry.") from exc
        if (
            not isinstance(ldet, dict)
            or ldet.get("subject_name") != expected_subject_name
            or ldet.get("semver") != s_ver
            or ldet.get("schema_sha256") != s_sha
            or ldet.get("generation") != gen
            or ldet.get("compatibility_mode") != c_mode
            or ldet.get("used_break_glass_override") is not used_bg
        ):
            raise SchemaCompatibilityProofError("Schema compatibility proof details diverged from live audit ledger!")

        with self._lock:
            if seq <= self._evicted_proof_seq_watermark or seq in self._consumed_proof_seqs:
                raise SchemaCompatibilityProofError(f"Schema compatibility proof seq={seq} has already been consumed!")
            if consume_once:
                if len(self._consumed_proof_seqs) >= self.MAX_CONSUMED_PROOFS:
                    min_seq = min(self._consumed_proof_seqs)
                    self._consumed_proof_seqs.remove(min_seq)
                    if min_seq > self._evicted_proof_seq_watermark:
                        self._evicted_proof_seq_watermark = min_seq
                self._consumed_proof_seqs.add(seq)

        return MappingProxyType(doc)
