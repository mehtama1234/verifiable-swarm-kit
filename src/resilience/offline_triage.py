"""Safe Out-of-Band Offline Incident Triager (Anti-Log-Poisoning & Anti-Live-RSI).

Enforces deterministic guardrails between production incidents and offline staging
repair swarms:
1. Cryptographically verifies `TamperEvidentAuditLog` chain integrity *before*
   ingesting telemetry (defeating post-compromise log-tampering poisoning).
2. Sanitizes untrusted exception messages against ANSI CSI/OSC/8-bit C1 terminal
   escapes, Unicode BiDi/zero-width `Cf` overrides, NFKC fullwidth homoglyphs,
   lone surrogates, raw/encoded secret leakage, and indirect prompt-injection markers.
3. Deterministically clusters `IncidentPacket`s with length-prefixed framing and
   seals an `OFFLINE_STAGING_ONLY` reproduction bundle via `CryptoAgileKeyRing`.
"""

from __future__ import annotations

import base64
from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import json
import math
import re
import threading
import unicodedata

from src.resilience.containment import HealthState, IncidentPacket
from src.security.crypto_agility import CryptoAgileKeyRing, CryptoAgilityError
from src.telemetry.audit_chain import GENESIS_PREV_HASH, TamperEvidentAuditLog


TRIAGE_BUNDLE_PURPOSE = "triage:staging-repro-bundle-v1"

# Strip 7-bit/8-bit OSC (`ESC ] ... BEL/ST` and `0x9D ...`), CSI (`ESC [` and `0x9B`), and 2-byte ESC sequences
_ANSI_ALL_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\x9d[^\x07\x9c]*(?:[\x07\x9c]|$)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_SECRET_REDACTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]+)?"),
    re.compile(r"(?i)\b(?:bearer|api[_-]?key|secret|password|token)\s*[:=]\s*[^\s,;\"']+"),
)
_PROMPT_INJECTION_PHRASES_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions?"
    r"|system\s+override"
    r"|you\s+are\s+now\s+in\s+developer\s+mode"
    r"|new\s+system\s+prompt)"
)


class TriageVerificationError(PermissionError):
    """Raised when a triage bundle fails cryptographic, schema, or live-patch safety checks."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _secret_encoding_variants(secret: str) -> list[str]:
    """Build raw, Base64 (all 3 alignment offsets + full padded), Base64URL, and hex variants."""
    raw = secret.encode("utf-8")
    variants: set[str] = {
        secret,
        base64.b64encode(raw).decode("ascii"),
        base64.b64encode(raw).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(raw).decode("ascii"),
        base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="),
        raw.hex(),
        raw.hex().upper(),
    }
    length = len(raw)
    start_by_offset = (0, 2, 3)
    for offset in (0, 1, 2):
        padded = (b"x" * offset) + raw
        end_char = ((offset + length) // 3) * 4
        start_char = start_by_offset[offset]
        if end_char - start_char >= 8:
            variants.add(base64.b64encode(padded).decode("ascii")[start_char:end_char])
            variants.add(base64.urlsafe_b64encode(padded).decode("ascii")[start_char:end_char])
    # Replace longest variants first so full Base64 tokens are replaced cleanly before inner slices
    return sorted((v for v in variants if len(v) >= 8), key=len, reverse=True)


def _redact_all_secrets(text: str, extra_variants: Sequence[str]) -> str:
    out = text
    for variant in extra_variants:
        if variant in out:
            out = out.replace(variant, "[REDACTED_SECRET]")
    for pattern in _SECRET_REDACTION_PATTERNS:
        out = pattern.sub("[REDACTED_SECRET]", out)
    return out


def sanitize_telemetry_text(
    raw_text: str,
    *,
    extra_secrets: Sequence[str] = (),
    max_chars: int = 160,
) -> str:
    """Strip ANSI/BiDi/zero-width chars, normalize NFKC, redact secrets, and neutralize prompt injection."""
    if not isinstance(raw_text, str):
        raise TypeError("raw_text must be a string.")
    if not _is_strict_int(max_chars) or max_chars <= 0:
        raise ValueError("max_chars must be a positive integer.")

    extra_variants: list[str] = []
    for sec in extra_secrets:
        if isinstance(sec, str) and sec:
            clean_sec = sec.encode("utf-8", errors="replace").decode("utf-8")
            extra_variants.extend(_secret_encoding_variants(clean_sec))
            if len(clean_sec) < 8:
                extra_variants.append(clean_sec)
    extra_variants.sort(key=len, reverse=True)

    # 1. Replace lone UTF-16 surrogates safely
    cleaned = raw_text.encode("utf-8", errors="replace").decode("utf-8")

    # 2. Pre-normalization secret redaction (catches secrets containing '<', '>', '`', etc. before stripping)
    cleaned = _redact_all_secrets(cleaned, extra_variants)

    # 3. Strip 7-bit/8-bit ANSI CSI & OSC terminal escape sequences
    cleaned = _ANSI_ALL_ESCAPE_RE.sub(" ", cleaned)

    # 4. Strip all Unicode `Cf` format/zero-width/BiDi override characters & soft hyphens
    cleaned = "".join(
        ch for ch in cleaned if unicodedata.category(ch) != "Cf" and ch != "\u00ad"
    )

    # 5. NFKC compatibility normalization defeats fullwidth homoglyphs (`＜system＞`, `ＩＧＮＯＲＥ`)
    cleaned = unicodedata.normalize("NFKC", cleaned)

    # 6. Post-normalization secret redaction & prompt-injection neutralization (catches ZWSP-split secrets/injections)
    cleaned = _redact_all_secrets(cleaned, extra_variants)
    cleaned = _PROMPT_INJECTION_PHRASES_RE.sub("[NEUTRALIZED_INJECTION_ATTEMPT]", cleaned)

    # 7. Strip markup delimiters (`<`, `>`, `` ` ``) and C0/DEL/C1 control characters (`0x00..0x1F`, `0x7F..0x9F`)
    filtered_chars: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if ch in ("<", ">", "`") or code < 0x20 or (0x7F <= code <= 0x9F):
            filtered_chars.append(" ")
        else:
            filtered_chars.append(ch)

    sanitized = " ".join("".join(filtered_chars).split())
    return sanitized[:max_chars]


@dataclass(frozen=True)
class TriageCluster:
    cluster_id: str
    component_name: str
    error_type: str
    target_state: str
    is_tenant_quarantine: bool
    occurrence_count: int
    max_failures_in_window: int
    quarantined_tenants: tuple[str, ...]
    sanitized_error_sample: str


class OfflineIncidentTriager:
    """Builds audit-verified, prompt-injection-sanitized, sealed offline staging triage bundles."""

    def __init__(
        self,
        *,
        keyring: CryptoAgileKeyRing,
        max_clusters: int = 64,
        max_sample_chars: int = 160,
    ) -> None:
        if not isinstance(keyring, CryptoAgileKeyRing):
            raise TypeError("keyring must be a CryptoAgileKeyRing.")
        if not _is_strict_int(max_clusters) or max_clusters <= 0:
            raise ValueError("max_clusters must be a positive integer.")
        if not _is_strict_int(max_sample_chars) or max_sample_chars <= 0 or max_sample_chars > 512:
            raise ValueError("max_sample_chars must be an integer between 1 and 512.")

        self._keyring = keyring
        self._max_clusters = max_clusters
        self._max_sample_chars = max_sample_chars
        self._lock = threading.Lock()
        self._registered_secrets: list[str] = []

    def register_sensitive_value(self, secret: str) -> None:
        if not isinstance(secret, str) or len(secret) < 8:
            raise ValueError("secret must be a string of at least 8 characters.")
        secret.encode("utf-8")
        with self._lock:
            if secret not in self._registered_secrets:
                self._registered_secrets.append(secret)

    def sanitize_text(self, text: str, *, max_chars: int = 200) -> str:
        """Sanitize arbitrary error/telemetry text using all secrets registered on this triager."""
        if not isinstance(text, str):
            raise TypeError("text must be a string.")
        if not _is_strict_int(max_chars) or max_chars <= 0 or max_chars > 2048:
            raise ValueError("max_chars must be an integer between 1 and 2048.")
        with self._lock:
            extra_secrets = tuple(self._registered_secrets)
        return sanitize_telemetry_text(text, extra_secrets=extra_secrets, max_chars=max_chars)

    def build_sealed_triage_bundle(
        self,
        *,
        incidents: Sequence[IncidentPacket],
        audit_log: TamperEvidentAuditLog,
        expected_audit_count: int | None = None,
        expected_head_hash: str | None = None,
    ) -> str:
        if not isinstance(audit_log, TamperEvidentAuditLog):
            raise TypeError("audit_log must be a TamperEvidentAuditLog.")
        if not isinstance(incidents, Sequence) or isinstance(incidents, (str, bytes)):
            raise TypeError("incidents must be a Sequence of IncidentPacket objects.")

        # 1. Verify cryptographic audit chain BEFORE trusting any incident telemetry
        snap = audit_log.snapshot()
        snap_head_hash = snap[-1].entry_hash if snap else GENESIS_PREV_HASH
        audit_log.verify_integrity(
            snap,
            expected_count=len(snap) if expected_audit_count is None else expected_audit_count,
            expected_head_hash=snap_head_hash if expected_head_hash is None else expected_head_hash,
        )

        with self._lock:
            extra_secrets = tuple(self._registered_secrets)

        # 2. Validate & deterministically cluster IncidentPackets
        clusters_by_key: dict[tuple[str, str, str, bool], dict[str, object]] = {}
        for pkt in incidents:
            if not isinstance(pkt, IncidentPacket):
                raise TypeError("All incidents items must be IncidentPacket instances.")
            if (
                not _is_strict_int(pkt.incident_id)
                or pkt.incident_id <= 0
                or not isinstance(pkt.component_name, str)
                or not pkt.component_name
                or not isinstance(pkt.previous_state, HealthState)
                or not isinstance(pkt.new_state, HealthState)
                or not _is_strict_int(pkt.failure_count_in_window)
                or pkt.failure_count_in_window < 0
                or isinstance(pkt.triggered_at, bool)
                or not isinstance(pkt.triggered_at, (int, float))
                or not math.isfinite(pkt.triggered_at)
                or not isinstance(pkt.last_error_type, str)
                or not pkt.last_error_type
                or not isinstance(pkt.last_error_message, str)
            ):
                raise ValueError(f"Malformed IncidentPacket: {pkt!r}")
            if pkt.quarantined_tenant_id is not None and (
                not isinstance(pkt.quarantined_tenant_id, str) or not pkt.quarantined_tenant_id
            ):
                raise ValueError("Invalid quarantined_tenant_id in IncidentPacket.")

            safe_component = sanitize_telemetry_text(pkt.component_name, extra_secrets=extra_secrets, max_chars=64)
            safe_err_type = sanitize_telemetry_text(pkt.last_error_type, extra_secrets=extra_secrets, max_chars=64)
            safe_msg = sanitize_telemetry_text(
                pkt.last_error_message,
                extra_secrets=extra_secrets,
                max_chars=self._max_sample_chars,
            )
            is_quarantine = pkt.quarantined_tenant_id is not None
            key = (safe_component, safe_err_type, pkt.new_state.value, is_quarantine)

            if key not in clusters_by_key:
                if len(clusters_by_key) >= self._max_clusters:
                    continue
                # Length-prefixed framing prevents pipe-delimiter collisions across component_name and error_type
                framed_key = "|".join(f"{len(str(part))}:{part}" for part in key).encode("utf-8")
                cid = hashlib.sha256(framed_key).hexdigest()[:16]
                clusters_by_key[key] = {
                    "cluster_id": cid,
                    "component_name": safe_component,
                    "error_type": safe_err_type,
                    "target_state": pkt.new_state.value,
                    "is_tenant_quarantine": is_quarantine,
                    "occurrence_count": 0,
                    "max_failures_in_window": 0,
                    "quarantined_tenants": set(),
                    "sanitized_error_sample": safe_msg,
                }

            bucket = clusters_by_key[key]
            bucket["occurrence_count"] = int(bucket["occurrence_count"]) + 1  # type: ignore[arg-type]
            bucket["max_failures_in_window"] = max(
                int(bucket["max_failures_in_window"]),  # type: ignore[arg-type]
                pkt.failure_count_in_window,
            )
            if pkt.quarantined_tenant_id is not None:
                q_set = bucket["quarantined_tenants"]
                assert isinstance(q_set, set)
                if len(q_set) < 32:
                    q_set.add(
                        sanitize_telemetry_text(pkt.quarantined_tenant_id, extra_secrets=extra_secrets, max_chars=64)
                    )

        serialized_clusters = []
        for key in sorted(clusters_by_key.keys()):
            b = clusters_by_key[key]
            q_set = b["quarantined_tenants"]
            assert isinstance(q_set, set)
            serialized_clusters.append(
                {
                    "cluster_id": b["cluster_id"],
                    "component_name": b["component_name"],
                    "error_type": b["error_type"],
                    "is_tenant_quarantine": b["is_tenant_quarantine"],
                    "max_failures_in_window": b["max_failures_in_window"],
                    "occurrence_count": b["occurrence_count"],
                    "quarantined_tenants": sorted(q_set),
                    "sanitized_error_sample": b["sanitized_error_sample"],
                    "target_state": b["target_state"],
                }
            )

        manifest = {
            "allow_live_prod_patch": False,
            "audit_entries_verified": len(snap),
            "audit_head_hash": snap_head_hash,
            "clusters": serialized_clusters,
            "execution_target": "OFFLINE_STAGING_ONLY",
            "schema": "offline-triage-v1",
            "total_incidents_ingested": len(incidents),
        }
        payload = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return self._keyring.seal(payload=payload, purpose=TRIAGE_BUNDLE_PURPOSE)

    def verify_triage_bundle(self, sealed_bundle: str) -> dict[str, object]:
        """Verify triage bundle signature and enforce offline-only (`allow_live_prod_patch == False`) policy."""
        try:
            raw = self._keyring.open(envelope=sealed_bundle, expected_purpose=TRIAGE_BUNDLE_PURPOSE)
            doc = json.loads(raw.decode("utf-8"))
        except (CryptoAgilityError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TriageVerificationError(f"Triage bundle verification failed: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("schema") != "offline-triage-v1":
            raise TriageVerificationError("Invalid triage bundle schema.")
        if doc.get("allow_live_prod_patch") is not False:
            raise TriageVerificationError("SAFETY VIOLATION: Triage bundle attempted to enable live production patching!")
        if doc.get("execution_target") != "OFFLINE_STAGING_ONLY":
            raise TriageVerificationError("SAFETY VIOLATION: Triage bundle target must be 'OFFLINE_STAGING_ONLY'.")
        if not isinstance(doc.get("clusters"), list):
            raise TriageVerificationError("Malformed clusters list in triage bundle.")
        return doc
