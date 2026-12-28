"""Zero-Trust AI Output & Tool-Call Sandbox Firewall.

Treats every LLM/agent-emitted JSON payload and tool invocation as untrusted input:
- O(1)-stack pre-parse JSON nesting depth guard, byte size, node count, and duplicate-key rejection
- Prototype-pollution / dunder key rejection (`__proto__`, `constructor`, `__*__`)
- Strict immutable tool allowlist & typed argument schemas (`str`, `int`, `bool`, `url`, `rel_path`)
- SSRF & cloud-metadata egress blocking (IDNA/NFKC dot & digit normalization, NAT64, IPv4-mapped/compat IPv6, decimal/hex/octal IPs, backslashes, percent-encoded hosts)
- Multi-pass fixed-point URL-decoded path-traversal & CLI flag-injection (`-rf`) blocking
- Outbound secret-exfiltration blocking (raw, multi-URL-encoded, mixed-case hex, whitespace-split & 0/1/2-offset Base64)
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
import ipaddress
import json
import re
import threading
from types import MappingProxyType
import unicodedata
import urllib.parse


class FirewallBlockedError(PermissionError):
    """Raised when an untrusted AI output or tool call violates zero-trust firewall policy."""


VALID_FIELD_TYPES = frozenset({"str", "int", "bool", "url", "rel_path"})
FORBIDDEN_OBJECT_KEYS = frozenset({"__proto__", "constructor", "prototype"})
BLOCKED_INTERNAL_HOSTS = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IDNA_DOT_TRANSLATION = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_MAX_UNQUOTE_PASSES = 8

# High-confidence credential patterns that must never be exfiltrated via AI tool arguments
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("JWT_OR_BEARER", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_clean_utf8(text: str, context: str) -> None:
    if "\x00" in text:
        raise FirewallBlockedError(f"Null byte forbidden in {context}.")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise FirewallBlockedError(f"Invalid UTF-8 surrogate in {context}.") from exc


def _is_forbidden_key(key: str) -> bool:
    if key in FORBIDDEN_OBJECT_KEYS:
        return True
    return len(key) >= 4 and key.startswith("__") and key.endswith("__")


def _precheck_json_nesting_depth(raw_json: str, max_depth: int) -> None:
    """O(N) time, O(1) stack-space lexical depth check executed BEFORE `json.loads`."""
    depth = 0
    in_string = False
    escaped = False
    for ch in raw_json:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == "{" or ch == "[":
                depth += 1
                if depth > max_depth:
                    raise FirewallBlockedError(f"JSON nesting depth exceeds max_depth ({max_depth}).")
            elif ch == "}" or ch == "]":
                if depth > 0:
                    depth -= 1


def _unquote_to_fixed_point(value: str, context: str) -> list[str]:
    """Iteratively percent-decode up to `_MAX_UNQUOTE_PASSES` until fixed point, returning all forms."""
    forms = [value]
    cur = value
    for _ in range(_MAX_UNQUOTE_PASSES):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            return forms
        forms.append(nxt)
        cur = nxt
    if urllib.parse.unquote(cur) != cur:
        raise FirewallBlockedError(f"Excessive nested percent-encoding in {context}.")
    return forms


def _normalize_hostname_token(raw_host: str) -> str:
    """Apply NFKC + UTS-46 dot normalization + IDNA ASCII lowering before any host/IP classification."""
    if not raw_host or "%" in raw_host or "\\" in raw_host:
        raise FirewallBlockedError(f"Illegal escape or delimiter character in hostname '{raw_host}'.")

    nfkc = unicodedata.normalize("NFKC", raw_host).translate(_IDNA_DOT_TRANSLATION)
    stripped = nfkc.rstrip(".").lower()
    if not stripped or ".." in stripped:
        raise FirewallBlockedError("Malformed URL hostname.")

    if not stripped.isascii():
        try:
            stripped = stripped.encode("idna").decode("ascii").rstrip(".").lower()
        except UnicodeError as exc:
            raise FirewallBlockedError(f"Invalid internationalized domain '{raw_host}'.") from exc

    if not stripped or ".." in stripped or "%" in stripped:
        raise FirewallBlockedError("Malformed normalized URL hostname.")
    return stripped


def _check_ip_is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    if isinstance(ip, ipaddress.IPv6Address):
        if getattr(ip, "scope_id", None) is not None:
            raise FirewallBlockedError("IPv6 zone/scope identifiers are forbidden.")
        if ip.ipv4_mapped is not None:
            _check_ip_is_public(ip.ipv4_mapped)
            return
        if ip.sixtofour is not None:
            _check_ip_is_public(ip.sixtofour)
            return
        if ip.teredo is not None:
            server_ip, client_ip = ip.teredo
            _check_ip_is_public(server_ip)
            _check_ip_is_public(client_ip)
            return
        if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL_USE:
            _check_ip_is_public(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
            return
        # Deprecated IPv4-compatible IPv6 `::w.x.y.z` (`::/96` excluding `::` and `::1`)
        ip_int = int(ip)
        if 1 < ip_int <= 0xFFFFFFFF:
            _check_ip_is_public(ipaddress.IPv4Address(ip_int))
            return

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise FirewallBlockedError(f"SSRF blocked: non-public IP address '{ip}'.")


def _validate_safe_egress_url(url: str, allowed_hosts: frozenset[str] | None) -> str:
    if not url or "\\" in url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise FirewallBlockedError("URL contains backslashes, whitespace, or ASCII control characters.")
    if not url.startswith("https://") or url.startswith("https:///"):
        raise FirewallBlockedError("Only canonical lowercase 'https://' URLs with an explicit host are permitted.")

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise FirewallBlockedError("Only canonical 'https://' URLs with an explicit host are permitted.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise FirewallBlockedError("URL userinfo credentials ('user@host') are forbidden.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise FirewallBlockedError("Malformed URL port.") from exc
    if port not in (None, 443):
        raise FirewallBlockedError(f"Non-standard egress port '{port}' is forbidden.")

    raw_host = parsed.hostname
    if not raw_host:
        raise FirewallBlockedError("URL hostname is missing.")

    if ":" in raw_host:
        if "%" in raw_host:
            raise FirewallBlockedError("IPv6 zone/scope identifiers are forbidden.")
        try:
            ip_obj = ipaddress.ip_address(raw_host)
        except ValueError as exc:
            raise FirewallBlockedError(f"Malformed IPv6 literal '{raw_host}'.") from exc
        _check_ip_is_public(ip_obj)
        host = ip_obj.compressed.lower()
    else:
        host = _normalize_hostname_token(raw_host)
        if host in BLOCKED_INTERNAL_HOSTS or host.endswith(BLOCKED_HOST_SUFFIXES):
            raise FirewallBlockedError(f"SSRF blocked: internal hostname '{host}'.")

        labels = host.split(".")
        last_label = labels[-1]
        looks_numeric_ip = (
            last_label.isdigit()
            or last_label.startswith("0x")
            or all(lbl.isdigit() or lbl.startswith("0x") for lbl in labels)
        )
        if looks_numeric_ip:
            if len(labels) != 4 or any(not lbl.isdigit() or (len(lbl) > 1 and lbl.startswith("0")) for lbl in labels):
                raise FirewallBlockedError(f"Obfuscated or non-canonical numeric IP host '{host}' is forbidden.")
            try:
                ipv4_obj = ipaddress.IPv4Address(host)
            except ValueError as exc:
                raise FirewallBlockedError(f"Invalid IPv4 literal '{host}'.") from exc
            _check_ip_is_public(ipv4_obj)
        else:
            if any(not _DNS_LABEL_RE.match(lbl) for lbl in labels):
                raise FirewallBlockedError(f"Invalid DNS hostname label in '{host}'.")

    if allowed_hosts is not None and host not in allowed_hosts:
        raise FirewallBlockedError(f"Egress host '{host}' is not in the tool's allowed_hosts policy.")

    return url


def _validate_safe_rel_path(path_str: str) -> str:
    if not path_str or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path_str):
        raise FirewallBlockedError("Relative path must be non-empty without control characters.")

    forms = _unquote_to_fixed_point(path_str, "relative path")
    for candidate in forms:
        if "\x00" in candidate or "\\" in candidate:
            raise FirewallBlockedError("Backslashes and null bytes are forbidden in paths.")
        if candidate.startswith(("/", "~", "-")):
            raise FirewallBlockedError("Absolute paths, home-expansion, and leading '-' CLI flags are forbidden.")
        if re.match(r"^[A-Za-z]:", candidate):
            raise FirewallBlockedError("Drive-letter paths are forbidden.")
        segments = candidate.split("/")
        if any(seg in ("", ".", "..") or seg.startswith("-") for seg in segments):
            raise FirewallBlockedError(f"Path traversal, empty segments, or flag segments forbidden: {path_str!r}")

    return path_str


def _phase_invariant_b64_slices(raw_bytes: bytes) -> set[str]:
    """Compute interior Base64 & Base64URL substrings across all 3 byte-alignment offsets (0, 1, 2)."""
    length = len(raw_bytes)
    slices: set[str] = set()
    start_char_by_offset = (0, 2, 3)
    for offset in (0, 1, 2):
        padded_input = (b"x" * offset) + raw_bytes
        end_char = ((offset + length) // 3) * 4
        start_char = start_char_by_offset[offset]
        if end_char - start_char >= 8:
            std = base64.b64encode(padded_input).decode("ascii")[start_char:end_char]
            url = base64.urlsafe_b64encode(padded_input).decode("ascii")[start_char:end_char]
            slices.add(std)
            slices.add(url)
    return slices


@dataclass(frozen=True)
class FieldSpec:
    field_type: str
    required: bool = True
    max_length: int = 1024
    min_value: int | None = None
    max_value: int | None = None
    allowed_values: frozenset[str] | None = None
    allowed_hosts: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if self.field_type not in VALID_FIELD_TYPES:
            raise ValueError(f"field_type must be one of {sorted(VALID_FIELD_TYPES)}.")
        if not isinstance(self.required, bool):
            raise ValueError("required must be a bool.")
        if not _is_strict_int(self.max_length) or self.max_length <= 0:
            raise ValueError("max_length must be a positive integer.")
        if self.min_value is not None and not _is_strict_int(self.min_value):
            raise ValueError("min_value must be an integer or None.")
        if self.max_value is not None and not _is_strict_int(self.max_value):
            raise ValueError("max_value must be an integer or None.")
        if (
            self.min_value is not None
            and self.max_value is not None
            and self.min_value > self.max_value
        ):
            raise ValueError("min_value cannot exceed max_value.")

        if self.allowed_values is not None:
            if not isinstance(self.allowed_values, (set, frozenset)) or not self.allowed_values:
                raise ValueError("allowed_values must be a non-empty set or frozenset of strings.")
            if any(not isinstance(v, str) for v in self.allowed_values):
                raise ValueError("All allowed_values entries must be strings.")
            object.__setattr__(self, "allowed_values", frozenset(self.allowed_values))

        if self.allowed_hosts is not None:
            if not isinstance(self.allowed_hosts, (set, frozenset)) or not self.allowed_hosts:
                raise ValueError("allowed_hosts must be a non-empty set or frozenset of host strings.")
            normalized_hosts: set[str] = set()
            for h in self.allowed_hosts:
                if not isinstance(h, str) or not h:
                    raise ValueError("All allowed_hosts entries must be non-empty strings.")
                normalized_hosts.add(_normalize_hostname_token(h))
            object.__setattr__(self, "allowed_hosts", frozenset(normalized_hosts))


@dataclass(frozen=True)
class ToolSpec:
    name: str
    fields: Mapping[str, FieldSpec]

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name or _is_forbidden_key(self.name):
            raise ValueError("ToolSpec.name must be a valid non-empty string.")
        if not isinstance(self.fields, Mapping):
            raise ValueError("ToolSpec.fields must be a mapping of field_name -> FieldSpec.")
        frozen_copy: dict[str, FieldSpec] = {}
        for fname, fspec in self.fields.items():
            if not isinstance(fname, str) or not fname or _is_forbidden_key(fname):
                raise ValueError(f"Invalid field name in ToolSpec '{self.name}': {fname!r}")
            if not isinstance(fspec, FieldSpec):
                raise TypeError(f"Field '{fname}' must be a FieldSpec instance.")
            frozen_copy[fname] = fspec
        object.__setattr__(self, "fields", MappingProxyType(frozen_copy))


@dataclass(frozen=True)
class ValidatedToolCall:
    tool_name: str
    arguments: dict[str, object]


class UntrustedOutputFirewall:
    """Zero-trust validator for untrusted LLM/agent JSON tool invocations."""

    def __init__(
        self,
        *,
        max_payload_bytes: int = 32_768,
        max_depth: int = 8,
        max_total_nodes: int = 256,
    ) -> None:
        if not _is_strict_int(max_payload_bytes) or max_payload_bytes <= 0:
            raise ValueError("max_payload_bytes must be a positive integer.")
        if not _is_strict_int(max_depth) or max_depth <= 0:
            raise ValueError("max_depth must be a positive integer.")
        if not _is_strict_int(max_total_nodes) or max_total_nodes <= 0:
            raise ValueError("max_total_nodes must be a positive integer.")

        self._max_bytes = max_payload_bytes
        self._max_depth = max_depth
        self._max_nodes = max_total_nodes
        self._lock = threading.Lock()
        self._tools: dict[str, ToolSpec] = {}
        self._secret_fingerprints: set[str] = set()
        self._secret_hex_lower: set[str] = set()

    def register_tool(self, spec: ToolSpec) -> None:
        if not isinstance(spec, ToolSpec):
            raise TypeError("spec must be a ToolSpec.")
        with self._lock:
            self._tools[spec.name] = spec

    def register_sensitive_value(self, secret: str) -> None:
        """Register a runtime secret/canary value so raw or encoded exfiltration is blocked."""
        if not isinstance(secret, str) or len(secret) < 8:
            raise ValueError("Sensitive secret must be a string of at least 8 characters.")
        _validate_clean_utf8(secret, "secret")
        raw_bytes = secret.encode("utf-8")

        variants = {secret, urllib.parse.quote(secret, safe="")}
        variants.update(_phase_invariant_b64_slices(raw_bytes))
        hex_lower = raw_bytes.hex()

        with self._lock:
            for v in variants:
                if len(v) >= 8:
                    self._secret_fingerprints.add(v)
            self._secret_hex_lower.add(hex_lower)

    def _scan_for_secret_exfiltration(
        self,
        value: str,
        field_name: str,
        fingerprints: tuple[str, ...],
        hex_fingerprints: tuple[str, ...],
    ) -> None:
        decoded_passes = _unquote_to_fixed_point(value, f"argument '{field_name}'")
        candidates: list[str] = []
        seen: set[str] = set()

        for text in decoded_passes:
            if text not in seen:
                seen.add(text)
                candidates.append(text)
            compact = re.sub(r"\s+", "", text)
            if compact not in seen:
                seen.add(compact)
                candidates.append(compact)

            # Decode candidate Base64 tokens across 0/1/2 offsets to catch encoded AKIA/PEM/ghp_ patterns
            for match in _B64_TOKEN_RE.finditer(compact):
                tok = match.group(0)
                normalized_b64 = tok.replace("-", "+").replace("_", "/")
                for shift in (0, 1, 2):
                    sub = normalized_b64[shift:]
                    usable = len(sub) - (len(sub) % 4)
                    if usable < 16:
                        continue
                    try:
                        raw = base64.b64decode(sub[:usable], validate=False)
                        as_text = raw.decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                    if len(as_text) >= 8 and as_text not in seen:
                        seen.add(as_text)
                        candidates.append(as_text)

            # Decode candidate hex runs across 0/1 nibble shifts to catch hex-encoded AKIA/ghp_/PEM/JWT patterns
            for hex_match in re.finditer(r"[0-9A-Fa-f]{32,}", compact):
                hex_tok = hex_match.group(0)
                for nibble_shift in (0, 1):
                    sub_hex = hex_tok[nibble_shift:]
                    even_len = len(sub_hex) - (len(sub_hex) % 2)
                    if even_len < 32:
                        continue
                    try:
                        raw_hex = bytes.fromhex(sub_hex[:even_len])
                        as_hex_text = raw_hex.decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                    if len(as_hex_text) >= 8 and as_hex_text not in seen:
                        seen.add(as_hex_text)
                        candidates.append(as_hex_text)

        for text in candidates:
            for rule_name, pattern in _SECRET_PATTERNS:
                if pattern.search(text):
                    raise FirewallBlockedError(
                        f"Outbound secret exfiltration blocked ({rule_name}) in field '{field_name}'."
                    )
            for fp in fingerprints:
                if fp in text:
                    raise FirewallBlockedError(
                        f"Outbound registered secret exfiltration blocked in field '{field_name}'."
                    )
            lower_text = text.lower()
            for hex_fp in hex_fingerprints:
                if hex_fp in lower_text:
                    raise FirewallBlockedError(
                        f"Outbound hex-encoded secret exfiltration blocked in field '{field_name}'."
                    )

    def scan_outbound_text(self, value: str, field_name: str = "outbound") -> None:
        """Thread-safe outbound secret-exfiltration scan sharing registered runtime secrets."""
        if not isinstance(value, str):
            raise FirewallBlockedError(f"Outbound field '{field_name}' must be a string.")
        _validate_clean_utf8(value, f"field '{field_name}'")
        with self._lock:
            fingerprints = tuple(self._secret_fingerprints)
            hex_fingerprints = tuple(self._secret_hex_lower)
        self._scan_for_secret_exfiltration(value, field_name, fingerprints, hex_fingerprints)

    def parse_untrusted_json(self, raw_json: str) -> dict[str, object]:
        """Safely parse untrusted JSON rejecting oversize, duplicate keys, NaN, deep nesting, and dunder keys."""
        if not isinstance(raw_json, str):
            raise FirewallBlockedError("Raw AI payload must be a JSON string.")
        _validate_clean_utf8(raw_json, "raw_json")
        if len(raw_json.encode("utf-8")) > self._max_bytes:
            raise FirewallBlockedError(f"Payload exceeds max_payload_bytes ({self._max_bytes}).")

        # O(1)-stack lexical depth check BEFORE json.loads prevents CPython RecursionError DoS
        _precheck_json_nesting_depth(raw_json, self._max_depth)

        def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
            obj: dict[str, object] = {}
            for k, v in pairs:
                if _is_forbidden_key(k):
                    raise FirewallBlockedError(f"Forbidden prototype/dunder key '{k}' in JSON object.")
                if k in obj:
                    raise FirewallBlockedError(f"Duplicate JSON key '{k}' rejected (parser-differential guard).")
                obj[k] = v
            return obj

        def _reject_non_finite_constants(token: str) -> object:
            raise FirewallBlockedError(f"Non-standard JSON constant '{token}' is forbidden.")

        try:
            parsed = json.loads(
                raw_json,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_non_finite_constants,
            )
        except FirewallBlockedError:
            raise
        except Exception as exc:
            raise FirewallBlockedError(f"Malformed JSON payload: {exc}") from exc

        if not isinstance(parsed, dict):
            raise FirewallBlockedError("Top-level AI tool payload must be a JSON object.")

        node_count = 0
        stack: list[tuple[object, int]] = [(parsed, 1)]
        while stack:
            current, depth = stack.pop()
            if depth > self._max_depth:
                raise FirewallBlockedError(f"JSON nesting depth exceeds max_depth ({self._max_depth}).")
            node_count += 1
            if node_count > self._max_nodes:
                raise FirewallBlockedError(f"JSON complexity exceeds max_total_nodes ({self._max_nodes}).")

            if isinstance(current, str):
                _validate_clean_utf8(current, "JSON string value")
            elif isinstance(current, dict):
                for k, v in current.items():
                    _validate_clean_utf8(k, "JSON key")
                    stack.append((v, depth + 1))
            elif isinstance(current, list):
                for item in current:
                    stack.append((item, depth + 1))

        return parsed

    def validate_tool_call_json(self, raw_json: str) -> ValidatedToolCall:
        """Parse and validate a `{"tool": "<name>", "arguments": {...}}` AI tool invocation."""
        envelope = self.parse_untrusted_json(raw_json)
        if set(envelope.keys()) != {"tool", "arguments"}:
            raise FirewallBlockedError("Tool envelope must contain exactly 'tool' and 'arguments' keys.")

        tool_name = envelope["tool"]
        raw_args = envelope["arguments"]
        if not isinstance(tool_name, str) or not tool_name:
            raise FirewallBlockedError("'tool' must be a non-empty string.")
        if not isinstance(raw_args, dict):
            raise FirewallBlockedError("'arguments' must be a JSON object.")

        with self._lock:
            spec = self._tools.get(tool_name)
            fingerprints = tuple(self._secret_fingerprints)
            hex_fingerprints = tuple(self._secret_hex_lower)

        if spec is None:
            raise FirewallBlockedError(f"Tool '{tool_name}' is not in the allowlist.")

        unknown_fields = set(raw_args.keys()) - set(spec.fields.keys())
        if unknown_fields:
            raise FirewallBlockedError(
                f"Undeclared argument(s) for tool '{tool_name}': {sorted(unknown_fields)}"
            )

        validated_args: dict[str, object] = {}
        for fname, fspec in spec.fields.items():
            if fname not in raw_args:
                if fspec.required:
                    raise FirewallBlockedError(f"Missing required argument '{fname}' for tool '{tool_name}'.")
                continue

            val = raw_args[fname]
            if fspec.field_type == "bool":
                if not isinstance(val, bool):
                    raise FirewallBlockedError(f"Argument '{fname}' must be a boolean.")
                validated_args[fname] = val

            elif fspec.field_type == "int":
                if not _is_strict_int(val):
                    raise FirewallBlockedError(f"Argument '{fname}' must be a strict integer.")
                assert isinstance(val, int)
                if fspec.min_value is not None and val < fspec.min_value:
                    raise FirewallBlockedError(f"Argument '{fname}' below min_value ({fspec.min_value}).")
                if fspec.max_value is not None and val > fspec.max_value:
                    raise FirewallBlockedError(f"Argument '{fname}' exceeds max_value ({fspec.max_value}).")
                validated_args[fname] = val

            elif fspec.field_type in ("str", "url", "rel_path"):
                if not isinstance(val, str):
                    raise FirewallBlockedError(f"Argument '{fname}' must be a string.")
                if len(val) > fspec.max_length:
                    raise FirewallBlockedError(f"Argument '{fname}' exceeds max_length ({fspec.max_length}).")
                _validate_clean_utf8(val, f"argument '{fname}'")
                self._scan_for_secret_exfiltration(val, fname, fingerprints, hex_fingerprints)

                if fspec.allowed_values is not None and val not in fspec.allowed_values:
                    raise FirewallBlockedError(f"Argument '{fname}' value is not in allowed_values.")

                if fspec.field_type == "url":
                    validated_args[fname] = _validate_safe_egress_url(val, fspec.allowed_hosts)
                elif fspec.field_type == "rel_path":
                    validated_args[fname] = _validate_safe_rel_path(val)
                else:
                    validated_args[fname] = val

        return ValidatedToolCall(tool_name=tool_name, arguments=validated_args)
