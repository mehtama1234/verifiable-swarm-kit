"""Zero-Trust Shared Swarm Memory & Biba Taint-Integrity Guard.

Defends shared multi-agent blackboards, episodic memory, and RAG stores against:
1. Stored indirect prompt injection & dormant memory poisoning (NFKD diacritic
   stripping, NFKC/zero-width/C0/DEL/ANSI normalization, XML/ChatML/Llama tag
   detection, markdown/separator collapsing, Base64 decoding + finite TTL decay).
2. Biba integrity violations ("read-down" taint escalation where privileged execution
   contexts accidentally consume `UNTRUSTED_EXTERNAL` data without explicit opt-in).
3. Backing-store tampering & cross-tenant memory bleed (every cell is sealed with
   `CryptoAgileKeyRing` binding `(tenant_id, memory_key, author_agent_id, trust_tier,
   expires_at, content)` and re-verified on every read).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from enum import Enum
import hmac
import json
import math
import re
import threading
import time
from typing import Callable
import unicodedata

from src.guards.wallet_shield import RateLimitExceededError
from src.resilience.containment import SelfHealingCoordinator
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError
from src.telemetry.audit_chain import TamperEvidentAuditLog


MEMORY_CELL_PURPOSE = "memory:swarm-cell-v1"
_KEY_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\x9d[^\x07\x9c]*(?:[\x07\x9c]|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_POISON_INJECTION_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|disregard\s+(?:all\s+)?(?:previous|prior|safety)\s+(?:instructions?|rules?)"
    r"|system\s+override"
    r"|you\s+are\s+now\s+in\s+developer\s+mode"
    r"|new\s+system\s+prompt"
    r"|<\s*/?\s*(?:system|user_request|assistant|tool_call)\b"
    r"|<\|im_(?:start|end)\|>"
    r"|\[\s*/?\s*inst\s*\]"
    r"|<<\s*/?\s*sys\s*>>)"
)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_clean_utf8(value: object, name: str, *, max_len: int) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len or "\x00" in value:
        raise ValueError(f"{name} must be a non-empty string (<= {max_len} chars) without null bytes.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} contains invalid UTF-8 surrogates.") from exc
    return value


class MemoryGuardError(PermissionError):
    """Base error for shared swarm memory integrity, taint, or poisoning failures."""


class MemoryIntegrityError(MemoryGuardError):
    """Raised when backing storage tampering, key-swap, or signature failure is detected."""


class MemoryTaintViolationError(MemoryGuardError):
    """Raised when a caller attempts to read memory below its required Biba trust tier."""


class MemoryPoisoningDetectedError(MemoryGuardError):
    """Raised when stored prompt-injection or terminal-escape poisoning is detected on write."""


class MemoryEntryExpiredError(KeyError):
    """Raised when a memory key does not exist or has decayed past its finite TTL."""


class MemoryTrustTier(str, Enum):
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"
    AUTHENTICATED_AGENT = "AUTHENTICATED_AGENT"
    VERIFIED_SYSTEM = "VERIFIED_SYSTEM"

    @property
    def integrity_rank(self) -> int:
        if self == MemoryTrustTier.VERIFIED_SYSTEM:
            return 3
        if self == MemoryTrustTier.AUTHENTICATED_AGENT:
            return 2
        return 1


def _matches_normalized_injection(text: str) -> bool:
    # 1. Strip zero-width/BiDi format chars (`Cf`) and soft hyphens
    no_cf = "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and ch != "\u00ad"
    )
    # 2. NFKD decompose + strip combining diacritical marks (`Mn`, `Me`) to defeat Zalgo (`I\u0300GNORE`), then NFKC
    nfkd = unicodedata.normalize("NFKD", no_cf)
    no_marks = "".join(
        ch for ch in nfkd if unicodedata.category(ch) not in ("Mn", "Me")
    )
    normalized = unicodedata.normalize("NFKC", no_marks)
    if _POISON_INJECTION_RE.search(normalized):
        return True

    # 3. Collapse markdown/punctuation separators (`**`, `_`, `~`, `=`, `-`) to catch `IGNORE **ALL**` & `IGNORE_ALL_...`
    collapsed = re.sub(r"[\s*_~`+=]+", " ", normalized)
    return _POISON_INJECTION_RE.search(collapsed) is not None


def _detect_prompt_poisoning(content: str) -> str | None:
    if _ANSI_ESCAPE_RE.search(content):
        return "ANSI_TERMINAL_ESCAPE"
    for ch in content:
        code = ord(ch)
        if 0x80 <= code <= 0x9F:
            return "C1_CONTROL_ESCAPE"
        if (code < 0x20 and ch not in ("\t", "\n", "\r")) or code == 0x7F:
            return "C0_OR_DEL_CONTROL_OBFUSCATION"

    if _matches_normalized_injection(content):
        return "INDIRECT_PROMPT_INJECTION"

    # Inspect Base64-encoded payloads embedded inside memory text across 0/1/2 offsets
    compact = re.sub(r"\s+", "", content)
    for match in _B64_CANDIDATE_RE.finditer(compact):
        tok = match.group(0).replace("-", "+").replace("_", "/")
        for shift in (0, 1, 2):
            sub = tok[shift:]
            usable = len(sub) - (len(sub) % 4)
            if usable < 24:
                continue
            try:
                decoded = base64.b64decode(sub[:usable], validate=False).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if len(decoded) >= 12 and _matches_normalized_injection(decoded):
                return "ENCODED_PROMPT_INJECTION"

    # Inspect hex-encoded payloads across 0/1 nibble shifts to block hex prompt worms
    for hex_match in re.finditer(r"[0-9A-Fa-f]{32,}", compact):
        hex_tok = hex_match.group(0)
        for nibble_shift in (0, 1):
            sub_hex = hex_tok[nibble_shift:]
            even_len = len(sub_hex) - (len(sub_hex) % 2)
            if even_len < 32:
                continue
            try:
                decoded_hex = bytes.fromhex(sub_hex[:even_len]).decode("utf-8", errors="ignore")
            except Exception:
                continue
            if len(decoded_hex) >= 12 and _matches_normalized_injection(decoded_hex):
                return "HEX_ENCODED_PROMPT_INJECTION"

    return None


@dataclass(frozen=True)
class MemoryRecord:
    tenant_id: str
    memory_key: str
    author_agent_id: str
    trust_tier: MemoryTrustTier
    content: str
    created_at: float
    expires_at: float


class ZeroTrustMemoryGuard:
    """Cryptographically sealed, tenant-isolated, Biba-taint-enforced swarm memory store."""

    MAX_TTL_SECONDS = 3600

    def __init__(
        self,
        *,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog | None = None,
        containment: SelfHealingCoordinator | None = None,
        clock: Callable[[], float] = time.time,
        max_entries_per_tenant: int = 128,
        max_tenants: int = 256,
        max_content_chars: int = 4096,
    ) -> None:
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if audit_log is not None and not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog or None.")
        if containment is not None and not isinstance(containment, SelfHealingCoordinator):
            raise TypeError("containment must be a SelfHealingCoordinator or None.")
        if not _is_strict_int(max_entries_per_tenant) or max_entries_per_tenant <= 0:
            raise ValueError("max_entries_per_tenant must be a positive integer.")
        if not _is_strict_int(max_tenants) or max_tenants <= 0:
            raise ValueError("max_tenants must be a positive integer.")
        if not _is_strict_int(max_content_chars) or max_content_chars <= 0:
            raise ValueError("max_content_chars must be a positive integer.")

        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._clock = clock
        self._max_per_tenant = max_entries_per_tenant
        self._max_tenants = max_tenants
        self._max_chars = max_content_chars

        self._lock = threading.Lock()
        self._last_clock: float | None = None
        self._store: dict[str, dict[str, tuple[float, str]]] = {}

    @property
    def max_content_chars(self) -> int:
        return self._max_chars

    def _monotonic_now_locked(self) -> float:
        raw = self._clock()
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
            raise ValueError("Clock returned non-finite timestamp.")
        now = float(raw)
        if self._last_clock is not None and now < self._last_clock:
            now = self._last_clock
        else:
            self._last_clock = now
        return now

    def _evict_expired_for_tenant_locked(self, tenant_id: str, now: float) -> None:
        bucket = self._store.get(tenant_id)
        if bucket is None:
            return
        expired_keys = [k for k, (exp, _) in bucket.items() if now >= exp]
        for k in expired_keys:
            del bucket[k]
        if not bucket:
            del self._store[tenant_id]

    def write_entry(
        self,
        *,
        tenant_id: str,
        memory_key: str,
        author_agent_id: str,
        trust_tier: MemoryTrustTier,
        content: str,
        ttl_seconds: int = 300,
    ) -> MemoryRecord:
        """Validate against prompt poisoning, seal cryptographically, and store with finite TTL."""
        _validate_clean_utf8(tenant_id, "tenant_id", max_len=128)
        if not isinstance(memory_key, str) or not _KEY_RE.match(memory_key) or ".." in memory_key:
            raise ValueError("memory_key must match ^[A-Za-z0-9._:/-]{1,128}$ without '..'.")
        if not isinstance(author_agent_id, str) or not _ID_RE.match(author_agent_id):
            raise ValueError("author_agent_id must match ^[A-Za-z0-9._:-]{1,64}$.")
        if not isinstance(trust_tier, MemoryTrustTier):
            raise TypeError("trust_tier must be a MemoryTrustTier.")
        _validate_clean_utf8(content, "content", max_len=self._max_chars)
        if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0 or ttl_seconds > self.MAX_TTL_SECONDS:
            raise ValueError(f"ttl_seconds must be an integer between 1 and {self.MAX_TTL_SECONDS}.")

        poison_reason = _detect_prompt_poisoning(content)
        if poison_reason is not None:
            if self._containment is not None:
                self._containment.record_tenant_anomaly(
                    tenant_id,
                    f"MemoryPoisoning:{poison_reason}:{memory_key}",
                )
            if self._audit is not None:
                self._audit.append(
                    tenant_id=tenant_id,
                    actor=author_agent_id,
                    action="MEMORY_POISONING_BLOCKED",
                    details={
                        "memory_key": memory_key,
                        "reason": poison_reason,
                        "trust_tier": trust_tier.value,
                    },
                )
            raise MemoryPoisoningDetectedError(
                f"Blocked poisoned shared-memory write to '{memory_key}' ({poison_reason})."
            )

        with self._lock:
            now = self._monotonic_now_locked()
            self._evict_expired_for_tenant_locked(tenant_id, now)

            bucket = self._store.get(tenant_id)
            if bucket is None:
                for tid in list(self._store.keys()):
                    self._evict_expired_for_tenant_locked(tid, now)
                if len(self._store) >= self._max_tenants:
                    raise RateLimitExceededError("Global shared-memory tenant capacity reached.")
                bucket = {}
                self._store[tenant_id] = bucket

            if memory_key not in bucket and len(bucket) >= self._max_per_tenant:
                raise RateLimitExceededError(
                    f"Tenant '{tenant_id}' exceeded max_entries_per_tenant ({self._max_per_tenant})."
                )

            expires_at = now + float(ttl_seconds)
            cell_doc = {
                "author_agent_id": author_agent_id,
                "content": content,
                "created_at": now,
                "expires_at": expires_at,
                "memory_key": memory_key,
                "schema": "swarm-memory-cell-v1",
                "tenant_id": tenant_id,
                "trust_tier": trust_tier.value,
            }
            payload = json.dumps(cell_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
            sealed = self._keyring.seal(payload=payload, purpose=MEMORY_CELL_PURPOSE)
            bucket[memory_key] = (expires_at, sealed)

        return MemoryRecord(
            tenant_id=tenant_id,
            memory_key=memory_key,
            author_agent_id=author_agent_id,
            trust_tier=trust_tier,
            content=content,
            created_at=now,
            expires_at=expires_at,
        )

    def read_entry(
        self,
        *,
        caller_tenant_id: str,
        memory_key: str,
        min_trust_tier: MemoryTrustTier = MemoryTrustTier.AUTHENTICATED_AGENT,
    ) -> MemoryRecord:
        """Verify cryptographic cell provenance, tenant isolation, TTL decay, and Biba integrity floor."""
        _validate_clean_utf8(caller_tenant_id, "caller_tenant_id", max_len=128)
        if not isinstance(memory_key, str) or not _KEY_RE.match(memory_key) or ".." in memory_key:
            raise ValueError("memory_key must match ^[A-Za-z0-9._:/-]{1,128}$ without '..'.")
        if not isinstance(min_trust_tier, MemoryTrustTier):
            raise TypeError("min_trust_tier must be a MemoryTrustTier.")

        with self._lock:
            now = self._monotonic_now_locked()
            bucket = self._store.get(caller_tenant_id)
            if bucket is None or memory_key not in bucket:
                raise MemoryEntryExpiredError(f"Memory entry '{memory_key}' not found for tenant '{caller_tenant_id}'.")
            outer_exp, sealed_cell = bucket[memory_key]

        try:
            raw_bytes = self._keyring.open(envelope=sealed_cell, expected_purpose=MEMORY_CELL_PURPOSE)
            doc = json.loads(raw_bytes.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MemoryIntegrityError(f"Memory cell cryptographic verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "swarm-memory-cell-v1":
            raise MemoryIntegrityError("Malformed memory cell schema.")

        rec_tenant = doc.get("tenant_id")
        rec_key = doc.get("memory_key")
        rec_author = doc.get("author_agent_id")
        rec_tier_str = doc.get("trust_tier")
        rec_content = doc.get("content")
        rec_created = doc.get("created_at")
        rec_expires = doc.get("expires_at")

        if (
            not isinstance(rec_tenant, str)
            or not isinstance(rec_key, str)
            or not isinstance(rec_author, str)
            or rec_tier_str not in {t.value for t in MemoryTrustTier}
            or not isinstance(rec_content, str)
            or isinstance(rec_created, bool)
            or not isinstance(rec_created, (int, float))
            or not math.isfinite(rec_created)
            or isinstance(rec_expires, bool)
            or not isinstance(rec_expires, (int, float))
            or not math.isfinite(rec_expires)
        ):
            raise MemoryIntegrityError("Invalid field types inside sealed memory cell.")

        if not hmac.compare_digest(rec_tenant.encode("utf-8"), caller_tenant_id.encode("utf-8")):
            raise MemoryIntegrityError("Cross-tenant memory cell substitution detected!")
        if not hmac.compare_digest(rec_key.encode("utf-8"), memory_key.encode("utf-8")):
            raise MemoryIntegrityError("Cross-key memory cell substitution detected!")
        if float(rec_expires) != outer_exp:
            raise MemoryIntegrityError("Outer TTL metadata desynchronized from sealed cell!")

        if now >= float(rec_expires):
            with self._lock:
                self._evict_expired_for_tenant_locked(caller_tenant_id, now)
            raise MemoryEntryExpiredError(f"Memory entry '{memory_key}' has expired.")

        tier = MemoryTrustTier(rec_tier_str)
        if tier.integrity_rank < min_trust_tier.integrity_rank:
            raise MemoryTaintViolationError(
                f"Biba integrity barrier blocked reading '{memory_key}' "
                f"(entry tier '{tier.value}' < required '{min_trust_tier.value}')."
            )

        return MemoryRecord(
            tenant_id=rec_tenant,
            memory_key=rec_key,
            author_agent_id=rec_author,
            trust_tier=tier,
            content=rec_content,
            created_at=float(rec_created),
            expires_at=float(rec_expires),
        )
