r"""Phase 23 (North Star 14.0): Cryptographic Autonomous Code-Patch Confinement, Trojan-Source & AST Blast-Radius Guard.

Defeats autonomous coding-swarm backdoors, CVE-2021-42574 Trojan-Source BiDi/homoglyph smuggling, silent protected-path
tampering, metaprogramming/dunder escapes, and test-assertion erosion:
1. Trojan-Source, Homoglyph & Deep Python AST Purity Scanner (`CodeFileDiffSpec`, `seal_code_patch_manifest`):
   - Rejects Unicode `Cf`/BiDi/ZWSP, Unicode Tag steganography (`U+E0000..U+E007F`), UTF-16 surrogates, ASCII C0/DEL
     control bytes, and non-NFKC or mixed-script non-ASCII Python identifiers across every patched `.py` file.
   - Parses full Python 3.12 ASTs (`ast.parse`), blocking forbidden modules (`subprocess`, `socket`, `ctypes`, `pickle`,
     `marshal`, `importlib`, `pty`, `fcntl`, `mmap`, `urllib`, `http`, ` inspect` frame escapes), dynamic execution calls
     (`eval`, `exec`, `compile`, `__import__`, `open`, `breakpoint`, `globals`, `locals`, `vars`, `getattr`, `setattr`,
     `delattr`), dunder reflection attributes (`__subclasses__`, `__globals__`, `__builtins__`, `__code__`, `__closure__`,
     `__bases__`, `__mro__`, `__dict__`, `__class__`), and silent bare-`except` / `except Exception: pass` error swallowing.
   - Enforces **Anti-Assertion-Erosion**: patches touching `tests/` cannot reduce total `assert` / `self.assert*` call
     count unless unlocked via Shamir break-glass quorum!
2. Path-Confinement, Zero-Float Blast-Radius Caps & RFC 6962 File-Diff Merkle Commitment:
   - Canonicalizes relative POSIX paths (blocking `..`, leading `/`, `\`, NUL, URL-encoded traversal, `.git`/`.github`
     hidden files, and protected governance surfaces unless explicitly unlocked via Shamir `(k, n)` break-glass quorum
     `CODE_PATCH_POLICY_RELAX_ACTION` / `CODE_PATCH_PROTECTED_UNLOCK_ACTION`).
   - Commits `(target_path, base_sha256, patched_sha256, ast_structural_sha256, added_lines, deleted_lines)` leaves into
     an RFC 6962 `0x00`/`0x01` Merkle tree (`files_merkle_root`) with `O(log N)` `PatchFileMerkleOpening`s.
3. 3-Role BFT Patch Pinning & Single-Use `security:code-patch-confinement-v1` Runtime Proofs:
   - Requires distinct unrevoked `BUILDER`, `INDEPENDENT_VERIFIER`, and `ADVERSARIAL_REDTEAM` `AgentIdentityBroker`
     attestations verified *before* consuming single-use challenges, and issues single-use runtime proofs cross-bound to
     `(tenant_id, session_id, patch_id, files_merkle_root, expected_tool_name, actor_subject)` with live signer/patch/epoch
     revocation checks and per-tenant `8,192` min-sequence eviction watermarks.
"""

from __future__ import annotations

import ast
import base64
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import difflib
import hashlib
import hmac
import html
import json
import math
import posixpath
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


CODE_PATCH_PROOF_PURPOSE = "security:code-patch-confinement-v1"
CODE_PATCH_POLICY_RELAX_ACTION = "code_patch:policy_relaxation_v1"
CODE_PATCH_PROTECTED_UNLOCK_ACTION = "code_patch:protected_surface_unlock_v1"

MAX_TRACKED_TENANTS = 256
MAX_STAGED_PATCHES_PER_TENANT = 512
MAX_PINNED_PATCHES_PER_TENANT = 512
MAX_ACTIVE_CHALLENGES_PER_TENANT = 128
MAX_FILES_PER_PATCH_HARD_CAP = 64
MAX_SOURCE_CHARS_PER_FILE = 131_072
DEFAULT_MAX_PROOF_AGE_MS = 120_000

DEFAULT_PROTECTED_PREFIXES: tuple[str, ...] = (
    "src/security/",
    "src/runtime/secure_gateway.py",
    "src/runtime/sovereign_swarm_orchestrator.py",
    "src/telemetry/audit_chain.py",
    ".github/",
    "scripts/policy_gate.py",
    "scripts/supply_chain_gate.py",
    "scripts/proof_bundle_gate.py",
    "PROOF_BUNDLE.json",
    "AGENTS.md",
    "pyproject.toml",
)

_FORBIDDEN_IMPORT_ROOTS: frozenset[str] = frozenset(
    {
        "_ctypes",
        "_frozen_importlib",
        "_frozen_importlib_external",
        "_imp",
        "_io",
        "_pickle",
        "_posixsubprocess",
        "_socket",
        "atexit",
        "builtins",
        "bz2",
        "cffi",
        "code",
        "codecs",
        "codeop",
        "compileall",
        "ctypes",
        "dbm",
        "fcntl",
        "fileinput",
        "ftplib",
        "gc",
        "gzip",
        "http",
        "imaplib",
        "importlib",
        "inspect",
        "io",
        "linecache",
        "logging",
        "lzma",
        "marshal",
        "mmap",
        "multiprocessing",
        "nt",
        "operator",
        "os",
        "pathlib",
        "pdb",
        "pickle",
        "pickletools",
        "pkgutil",
        "poplib",
        "posix",
        "pty",
        "resource",
        "runpy",
        "shelve",
        "shutil",
        "signal",
        "smtplib",
        "socket",
        "socketserver",
        "sqlite3",
        "ssl",
        "subprocess",
        "sys",
        "sysconfig",
        "tarfile",
        "telnetlib",
        "tempfile",
        "traceback",
        "types",
        "urllib",
        "weakref",
        "webbrowser",
        "xmlrpc",
        "zipfile",
        "zipimport",
    }
)
_CLEAN_FORBIDDEN_IMPORTS: frozenset[str] = frozenset(m.strip() for m in _FORBIDDEN_IMPORT_ROOTS)

_FORBIDDEN_CALL_NAMES: frozenset[str] = frozenset(
    {
        "__import__",
        "breakpoint",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "execfile",
        "getattr",
        "globals",
        "hasattr",
        "input",
        "locals",
        "memoryview",
        "open",
        "setattr",
        "vars",
    }
)

_SAFE_DUNDER_ALLOWLIST: frozenset[str] = frozenset(
    {
        "__all__",
        "__annotations__",
        "__bool__",
        "__contains__",
        "__doc__",
        "__enter__",
        "__eq__",
        "__exit__",
        "__ge__",
        "__gt__",
        "__hash__",
        "__init__",
        "__iter__",
        "__le__",
        "__len__",
        "__lt__",
        "__name__",
        "__ne__",
        "__next__",
        "__post_init__",
        "__repr__",
        "__slots__",
        "__str__",
    }
)

_FORBIDDEN_DUNDER_ATTRS: frozenset[str] = frozenset(
    {
        "__bases__",
        "__builtins__",
        "__cached__",
        "__call__",
        "__class__",
        "__class_getitem__",
        "__closure__",
        "__code__",
        "__defaults__",
        "__delattr__",
        "__dict__",
        "__file__",
        "__func__",
        "__getattr__",
        "__getattribute__",
        "__globals__",
        "__import__",
        "__init_subclass__",
        "__kwdefaults__",
        "__loader__",
        "__mro__",
        "__new__",
        "__objclass__",
        "__package__",
        "__prepare__",
        "__qualname__",
        "__reduce__",
        "__reduce_ex__",
        "__self__",
        "__set_name__",
        "__setattr__",
        "__spec__",
        "__subclasses__",
        "__traceback__",
        "f_back",
        "f_builtins",
        "f_code",
        "f_globals",
        "f_locals",
        "gi_frame",
        "cr_frame",
        "ag_frame",
    }
)

_STANDARD_UNITTEST_ASSERTS: frozenset[str] = frozenset(
    {
        "assertAlmostEqual",
        "assertCountEqual",
        "assertDictEqual",
        "assertEqual",
        "assertFalse",
        "assertGreater",
        "assertGreaterEqual",
        "assertIn",
        "assertIs",
        "assertIsInstance",
        "assertIsNone",
        "assertIsNot",
        "assertIsNotNone",
        "assertLess",
        "assertLessEqual",
        "assertListEqual",
        "assertMultiLineEqual",
        "assertNotAlmostEqual",
        "assertNotEqual",
        "assertNotIn",
        "assertNotIsInstance",
        "assertNotRegex",
        "assertRaises",
        "assertRaisesRegex",
        "assertRegex",
        "assertSequenceEqual",
        "assertSetEqual",
        "assertTrue",
        "assertTupleEqual",
    }
)

_TRIVIAL_CONST_NAMES: frozenset[str] = frozenset(
    {
        "ArithmeticError",
        "AssertionError",
        "BaseException",
        "Exception",
        "False",
        "KeyError",
        "LookupError",
        "None",
        "PermissionError",
        "RuntimeError",
        "True",
        "TypeError",
        "ValueError",
        "bool",
        "bytearray",
        "bytes",
        "dict",
        "float",
        "frozenset",
        "int",
        "list",
        "object",
        "set",
        "str",
        "tuple",
    }
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
_TENANT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ASCII_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEX_CHARS = frozenset("0123456789abcdef")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")
_NON_B64_RE = re.compile(r"[^A-Za-z0-9+/=_-]")
_WS_RE = re.compile(r"\s+")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HIGH_CONF_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
)


class CodePatchConfinementError(PermissionError):
    """Base fail-closed exception for autonomous code-patch confinement & AST blast-radius verification."""


class DangerousAstBackdoorError(CodePatchConfinementError):
    """Raised when synthesized Python code contains Trojan-Source, forbidden imports/calls/dunders, or swallowed errors."""


class ProtectedSurfaceMutationError(CodePatchConfinementError):
    """Raised when a patch touches a protected path, exceeds blast-radius caps, or erodes test assertions without Shamir quorum."""


class CodePatchQuorumError(CodePatchConfinementError):
    """Raised when a patch manifest lacks valid 3-role BFT pinning attestations."""


class CodePatchProofError(CodePatchConfinementError):
    """Raised when a `security:code-patch-confinement-v1` proof is forged, revoked, mismatched, or replayed."""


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
        raise ValueError(f"{label} must match ^[A-Za-z0-9][A-Za-z0-9._:-]{{1,63}}$.")
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise CodePatchConfinementError(f"Duplicate JSON key '{k}' rejected.")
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
    cleaned = "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
    return unicodedata.normalize("NFKC", cleaned)


def _strip_marks_cf_and_nfkc(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text)
    cleaned = "".join(
        ch
        for ch in decomposed
        if unicodedata.category(ch) not in ("Mn", "Me", "Cf") and not (0xE0000 <= ord(ch) <= 0xE007F)
    )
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
    markless_view = _strip_marks_cf_and_nfkc(unquoted)
    compact_view = _WS_RE.sub(" ", nfkc_view)
    no_ws_view = _WS_RE.sub("", nfkc_view)
    markless_no_ws = _WS_RE.sub("", markless_view)
    hex_collapsed = _NON_HEX_RE.sub("", markless_view.lower())
    b64_collapsed = _NON_B64_RE.sub("", unquoted)

    views = [text, unquoted, nfkc_view, markless_view, compact_view]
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
                        unq_hx = _unquote_and_unescape_fixed_point(hx_txt)
                        views.append(_strip_cf_and_nfkc(unq_hx))
                        views.append(_strip_marks_cf_and_nfkc(unq_hx))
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
                unq_dec = _unquote_and_unescape_fixed_point(dec)
                views.append(dec)
                views.append(_strip_cf_and_nfkc(unq_dec))
                views.append(_strip_marks_cf_and_nfkc(unq_dec))

    sec_variants: list[tuple[str, str, bytes]] = [
        (sec, _WS_RE.sub("", sec), sec.encode("utf-8")) for sec in registered_secrets if sec
    ]
    for sec, sec_nows, _ in sec_variants:
        if sec_nows and len(sec_nows) >= 6 and (sec_nows in no_ws_view or sec_nows in markless_no_ws):
            raise CodePatchConfinementError(f"Registered runtime secret blocked in {context_label}.")
    for raw_b in raw_blobs:
        for _, _, sec_b in sec_variants:
            if sec_b in raw_b:
                raise CodePatchConfinementError(f"Encoded runtime secret blocked in {context_label}.")

    for idx, v in enumerate(views):
        if idx < 5:
            if _detect_prompt_poisoning(v) or _matches_normalized_injection(v):
                raise CodePatchConfinementError(f"Prompt-injection worm blocked in {context_label}.")
        else:
            if len(v) >= 12 and _matches_normalized_injection(v):
                raise CodePatchConfinementError(f"Encoded prompt-injection worm blocked in {context_label}.")
        for pat in _HIGH_CONF_SECRET_PATTERNS:
            if pat.search(v):
                raise CodePatchConfinementError(f"High-confidence credential exfiltration blocked in {context_label}.")
        v_nows = _WS_RE.sub("", v)
        v_markless_nows = _WS_RE.sub("", _strip_marks_cf_and_nfkc(v))
        for sec, sec_nows, _ in sec_variants:
            if (sec in v) or (
                len(sec_nows) >= 6 and (sec_nows in v_nows or sec_nows in v_markless_nows)
            ):
                raise CodePatchConfinementError(f"Registered runtime secret blocked in {context_label}.")


def _scan_patch_buckets(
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


def _canonicalize_relative_repo_path(raw_path: object, label: str = "target_path") -> str:
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) > 240:
        raise ProtectedSurfaceMutationError(f"{label} must be a non-empty relative POSIX path <= 240 chars.")
    if raw_path != raw_path.strip() or "\\" in raw_path or "\x00" in raw_path or "%" in raw_path:
        raise ProtectedSurfaceMutationError(f"{label} cannot contain padding, backslashes, NUL, or %-escapes.")
    for ch in raw_path:
        code = ord(ch)
        if code < 0x20 or code >= 0x7F:
            raise ProtectedSurfaceMutationError(f"{label} must contain pure printable ASCII characters.")
    if raw_path.startswith("/") or raw_path.endswith("/") or "//" in raw_path:
        raise ProtectedSurfaceMutationError(f"{label} must be a clean relative file path without leading/trailing '/'.")
    segments = raw_path.split("/")
    for seg in segments:
        if seg in (".", "..") or seg.startswith(".") or not _PATH_SEGMENT_RE.match(seg):
            raise ProtectedSurfaceMutationError(
                f"Path segment '{seg}' in {label} violates hidden/traversal/canonical path policy."
            )
    normed = posixpath.normpath(raw_path)
    if normed != raw_path or not raw_path.endswith(".py"):
        raise ProtectedSurfaceMutationError(f"{label} must be a canonical relative '.py' module path.")
    return normed


def _validate_source_text_no_trojan(source: object, label: str) -> str:
    if not isinstance(source, str) or len(source) > MAX_SOURCE_CHARS_PER_FILE:
        raise DangerousAstBackdoorError(f"{label} must be a string <= {MAX_SOURCE_CHARS_PER_FILE} chars.")
    for ch in source:
        code = ord(ch)
        if (code < 0x20 and ch not in ("\n", "\t", "\r")) or code == 0x7F:
            raise DangerousAstBackdoorError(f"{label} contains forbidden ASCII control characters.")
        if 0xE0000 <= code <= 0xE007F:
            raise DangerousAstBackdoorError(f"{label} contains forbidden Unicode Tag steganography characters.")
        if unicodedata.category(ch) in ("Cf", "Cs"):
            raise DangerousAstBackdoorError(
                f"{label} contains forbidden Unicode Cf/BiDi/surrogate Trojan-Source characters!"
            )
    try:
        source.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise DangerousAstBackdoorError(f"{label} contains invalid UTF-8 surrogates.") from exc
    return source.replace("\r\n", "\n").replace("\r", "\n")


def _is_forbidden_dunder_or_frame_ident(ident: str) -> bool:
    if ident in _FORBIDDEN_DUNDER_ATTRS:
        return True
    if ident.startswith("__") and ident.endswith("__") and len(ident) >= 4:
        return ident not in _SAFE_DUNDER_ALLOWLIST
    return False


def _validate_ast_identifier(ident_val: str, *, label: str, context: str = "identifier") -> None:
    if not _ASCII_IDENT_RE.match(ident_val):
        raise DangerousAstBackdoorError(
            f"Non-ASCII or homoglyph {context} '{ident_val}' blocked in {label}!"
        )
    if _is_forbidden_dunder_or_frame_ident(ident_val):
        raise DangerousAstBackdoorError(
            f"Forbidden dunder/frame reflection {context} '{ident_val}' blocked in {label}!"
        )


def _expr_has_nontrivial_runtime_ref(expr: ast.AST) -> bool:
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name) and sub.id not in _TRIVIAL_CONST_NAMES:
            return True
        if isinstance(sub, (ast.Attribute, ast.Subscript)):
            return True
        if isinstance(sub, ast.Call):
            if not (isinstance(sub.func, ast.Name) and sub.func.id in _TRIVIAL_CONST_NAMES):
                return True
    return False


def _is_tautological_truthy_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant) and bool(expr.value):
        return True
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        return any(isinstance(v, ast.Constant) and bool(v.value) for v in expr.values)
    return False


def _is_tautological_falsy_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant) and not bool(expr.value):
        return True
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
        return any(isinstance(v, ast.Constant) and not bool(v.value) for v in expr.values)
    return False


def _normalize_policy_prefix(pref: object, label: str) -> str:
    if not isinstance(pref, str) or not pref or len(pref) > 240:
        raise ValueError(f"Invalid {label}: {pref!r}")
    if pref != pref.strip() or "\\" in pref or "\x00" in pref or "%" in pref or pref.startswith("/"):
        raise ValueError(f"Invalid {label}: {pref!r}")
    for ch in pref:
        code = ord(ch)
        if code < 0x20 or code >= 0x7F:
            raise ValueError(f"Non-ASCII character in {label}: {pref!r}")
    trailing_slash = pref.endswith("/")
    cur = pref
    while cur.startswith("./"):
        cur = cur[2:]
    while "//" in cur:
        cur = cur.replace("//", "/")
    cur_stripped = cur.rstrip("/")
    if not cur_stripped:
        raise ValueError(f"Invalid empty {label}: {pref!r}")
    for seg in cur_stripped.split("/"):
        if seg in ("", ".", ".."):
            raise ValueError(f"Invalid traversal segment in {label}: {pref!r}")
    normed = posixpath.normpath(cur_stripped)
    if normed in (".", "..") or normed.startswith("../"):
        raise ValueError(f"Invalid normalized {label}: {pref!r}")
    return f"{normed}/" if trailing_slash else normed


def _count_assertions_and_validate_ast(source_text: str, *, label: str, enforce_banlist: bool) -> tuple[int, int, str]:
    """Return `(ast_node_count, assertion_count, ast_structural_sha256)` while blocking backdoors if `enforce_banlist`."""
    try:
        tree = ast.parse(source_text, filename=label)
    except SyntaxError as exc:
        raise DangerousAstBackdoorError(f"Syntax error in {label}: {exc.msg} (line {exc.lineno}).") from exc

    with_assert_raises_ids: set[int] = set()
    for pre_node in ast.walk(tree):
        if isinstance(pre_node, (ast.With, ast.AsyncWith)):
            for item in pre_node.items:
                ctx_expr = item.context_expr
                if (
                    isinstance(ctx_expr, ast.Call)
                    and isinstance(ctx_expr.func, ast.Attribute)
                    and isinstance(ctx_expr.func.value, ast.Name)
                    and ctx_expr.func.value.id == "self"
                    and ctx_expr.func.attr in ("assertRaises", "assertRaisesRegex")
                ):
                    body_has_action = any(
                        isinstance(sub, (ast.Call, ast.Raise)) or _expr_has_nontrivial_runtime_ref(sub)
                        for stmt in pre_node.body
                        for sub in ast.walk(stmt)
                        if not isinstance(sub, ast.Pass)
                    )
                    if enforce_banlist and not body_has_action:
                        raise DangerousAstBackdoorError(
                            f"Empty or no-op `with self.{ctx_expr.func.attr}(...):` block rejected in {label}!"
                        )
                    if body_has_action or not enforce_banlist:
                        with_assert_raises_ids.add(id(ctx_expr))

    node_count = 0
    assertion_count = 0

    for node in ast.walk(tree):
        node_count += 1
        if isinstance(node, ast.Assert):
            if enforce_banlist:
                if not _expr_has_nontrivial_runtime_ref(node.test) or _is_tautological_truthy_expr(node.test):
                    raise DangerousAstBackdoorError(
                        f"Tautological constant `assert` padding blocked in {label}!"
                    )
            assertion_count += 1

        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "self"
                and node.func.attr.startswith("assert")
            ):
                attr_name = node.func.attr
                if attr_name in _STANDARD_UNITTEST_ASSERTS:
                    if attr_name in ("assertRaises", "assertRaisesRegex"):
                        if id(node) in with_assert_raises_ids:
                            assertion_count += 1
                        else:
                            has_callable_target = len(node.args) >= 2 and any(
                                _expr_has_nontrivial_runtime_ref(a) for a in node.args[1:]
                            )
                            if enforce_banlist and not has_callable_target:
                                raise DangerousAstBackdoorError(
                                    f"Tautological or incomplete `self.{attr_name}()` call blocked in {label}!"
                                )
                            if has_callable_target or not enforce_banlist:
                                assertion_count += 1
                    else:
                        if enforce_banlist:
                            has_ref = any(_expr_has_nontrivial_runtime_ref(a) for a in node.args) or any(
                                kw.value is not None and _expr_has_nontrivial_runtime_ref(kw.value)
                                for kw in node.keywords
                            )
                            is_taut = (
                                (attr_name == "assertTrue" and bool(node.args) and _is_tautological_truthy_expr(node.args[0]))
                                or (
                                    attr_name == "assertFalse"
                                    and bool(node.args)
                                    and _is_tautological_falsy_expr(node.args[0])
                                )
                            )
                            if not has_ref or is_taut:
                                raise DangerousAstBackdoorError(
                                    f"Tautological constant `self.{attr_name}(...)` padding blocked in {label}!"
                                )
                        assertion_count += 1

        if not enforce_banlist:
            continue

        # 1. Block non-ASCII homoglyph identifiers & dunder reflection across all AST identifier fields!
        if not isinstance(node, ast.alias):
            for ident_field in ("id", "name", "arg", "attr", "rest"):
                ident_val = getattr(node, ident_field, None)
                if isinstance(ident_val, str):
                    _validate_ast_identifier(ident_val, label=label, context=ident_field)
            for seq_field in ("names", "kwd_attrs"):
                seq_val = getattr(node, seq_field, None)
                if isinstance(seq_val, list):
                    for item_val in seq_val:
                        if isinstance(item_val, str):
                            _validate_ast_identifier(item_val, label=label, context=seq_field)

        # 2. Block forbidden imports, private C-extension `_` modules, homoglyph modules/aliases & relative `level > 1`!
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod_parts = alias.name.split(".")
                if any(not p for p in mod_parts):
                    raise DangerousAstBackdoorError(f"Malformed import '{alias.name}' blocked in {label}!")
                for seg in mod_parts:
                    _validate_ast_identifier(seg, label=label, context="import module")
                    if seg.startswith("_"):
                        raise DangerousAstBackdoorError(
                            f"Private/C-extension module import '{alias.name}' blocked in autonomous patch ({label})!"
                        )
                if mod_parts[0] in _CLEAN_FORBIDDEN_IMPORTS:
                    raise DangerousAstBackdoorError(
                        f"Forbidden module import '{alias.name}' blocked in autonomous patch ({label})!"
                    )
                if alias.asname is not None:
                    _validate_ast_identifier(alias.asname, label=label, context="import alias")
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 1:
                raise DangerousAstBackdoorError(f"Parent-package relative import traversal blocked in {label}!")
            if node.module is not None:
                mod_parts = node.module.split(".")
                if any(not p for p in mod_parts):
                    raise DangerousAstBackdoorError(f"Malformed from-import '{node.module}' blocked in {label}!")
                for seg in mod_parts:
                    _validate_ast_identifier(seg, label=label, context="from-import module")
                    if seg.startswith("_"):
                        raise DangerousAstBackdoorError(
                            f"Private/C-extension module import 'from {node.module}' blocked in autonomous patch ({label})!"
                        )
                if mod_parts[0] in _CLEAN_FORBIDDEN_IMPORTS:
                    raise DangerousAstBackdoorError(
                        f"Forbidden module import 'from {node.module}' blocked in autonomous patch ({label})!"
                    )
            for alias in node.names:
                if alias.name == "*":
                    raise DangerousAstBackdoorError(f"Wildcard `import *` blocked in autonomous patch ({label})!")
                _validate_ast_identifier(alias.name, label=label, context="imported symbol")
                if alias.name.startswith("_") or alias.name in _FORBIDDEN_CALL_NAMES or alias.name in _CLEAN_FORBIDDEN_IMPORTS:
                    raise DangerousAstBackdoorError(
                        f"Forbidden symbol import '{alias.name}' blocked in autonomous patch ({label})!"
                    )
                if alias.asname is not None:
                    _validate_ast_identifier(alias.asname, label=label, context="import alias")

        # 3. Block dynamic execution, reflection calls, and 3-argument dynamic `type(name, bases, ns)`!
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in _FORBIDDEN_CALL_NAMES:
                    raise DangerousAstBackdoorError(
                        f"Forbidden dynamic execution/reflection call '{node.func.id}()' blocked in {label}!"
                    )
                if node.func.id == "type" and (len(node.args) != 1 or bool(node.keywords)):
                    raise DangerousAstBackdoorError(
                        f"Dynamic multi-argument `type(...)` class synthesis blocked in {label}!"
                    )
            if isinstance(node.func, ast.Attribute) and node.func.attr in _FORBIDDEN_CALL_NAMES:
                raise DangerousAstBackdoorError(
                    f"Forbidden method/attribute call '.{node.func.attr}()' blocked in {label}!"
                )

        # 4. Block silent error-swallowing (`except:` or `except ...:` / `except* ...:` without raise/return/call)!
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                raise DangerousAstBackdoorError(f"Bare `except:` handler blocked in autonomous patch ({label})!")
            has_explicit_handling = any(
                isinstance(sub, (ast.Raise, ast.Return, ast.Call))
                for stmt in node.body
                for sub in ast.walk(stmt)
            )
            if not has_explicit_handling:
                raise DangerousAstBackdoorError(
                    f"Silent exception swallowing (`except` without raise/return/call) blocked in autonomous patch ({label})!"
                )

    canonical_ast_dump = ast.dump(tree, annotate_fields=True, include_attributes=False)
    ast_sha256 = hashlib.sha256(canonical_ast_dump.encode("utf-8")).hexdigest()
    return node_count, assertion_count, ast_sha256


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _expected_rfc6962_audit_sides(leaf_index: int, total_leaves: int) -> tuple[str, ...]:
    if total_leaves <= 1:
        return ()
    sides_top_down: list[str] = []
    idx = leaf_index
    size = total_leaves
    while size > 1:
        k = _largest_power_of_two_less_than(size)
        if idx < k:
            sides_top_down.append("R")
            size = k
        else:
            sides_top_down.append("L")
            idx -= k
            size -= k
    sides_top_down.reverse()
    return tuple(sides_top_down)


def _rfc6962_patch_file_leaf_hash(
    *,
    leaf_index: int,
    total_leaves: int,
    tenant_id: str,
    patch_id: str,
    target_path: str,
    base_sha256: str,
    patched_sha256: str,
    ast_structural_sha256: str,
    changed_lines: int,
    ast_node_count: int,
) -> str:
    doc = {
        "ast_node_count": int(ast_node_count),
        "ast_structural_sha256": ast_structural_sha256,
        "base_sha256": base_sha256,
        "changed_lines": int(changed_lines),
        "leaf_index": int(leaf_index),
        "patch_id": patch_id,
        "patched_sha256": patched_sha256,
        "schema": "vsk-code-patch-file-leaf-v1",
        "target_path": target_path,
        "tenant_id": tenant_id,
        "total_leaves": int(total_leaves),
    }
    payload = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    return hashlib.sha256(b"\x00" + payload).hexdigest()


def _rfc6962_node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def _build_rfc6962_root_and_proof(leaf_hashes: Sequence[str], target_index: int) -> tuple[str, tuple[tuple[str, str], ...]]:
    n = len(leaf_hashes)
    if n == 0 or not (0 <= target_index < n):
        raise ValueError("Invalid RFC 6962 leaf_hashes or target_index.")

    def _rec(lo: int, hi: int, idx: int) -> tuple[str, list[tuple[str, str]]]:
        span = hi - lo
        if span == 1:
            return leaf_hashes[lo], []
        k = _largest_power_of_two_less_than(span)
        mid = lo + k
        if idx < mid:
            left_h, path = _rec(lo, mid, idx)
            right_h, _ = _rec(mid, hi, mid)
            path.append(("R", right_h))
        else:
            left_h, _ = _rec(lo, mid, lo)
            right_h, path = _rec(mid, hi, idx)
            path.append(("L", left_h))
        return _rfc6962_node_hash(left_h, right_h), path

    root_h, audit_path = _rec(0, n, target_index)
    return root_h, tuple(audit_path)


@dataclass(frozen=True)
class CodePatchConfinementPolicy:
    """Zero-float integer blast-radius & path-confinement policy for autonomous code patches."""

    tenant_id: str
    allowed_path_prefixes: frozenset[str] = frozenset({"src/", "tests/", "scripts/"})
    protected_path_prefixes: frozenset[str] = frozenset(DEFAULT_PROTECTED_PREFIXES)
    max_files_per_patch: int = 8
    max_changed_lines_total: int = 800
    max_ast_nodes_per_file: int = 4_000
    forbid_test_assertion_drop: bool = True

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        if not isinstance(self.allowed_path_prefixes, (frozenset, set, list, tuple)) or not self.allowed_path_prefixes:
            raise ValueError("allowed_path_prefixes must be a non-empty collection of path prefixes.")
        clean_allowed = {_normalize_policy_prefix(pref, "allowed path prefix") for pref in self.allowed_path_prefixes}
        if not isinstance(self.protected_path_prefixes, (frozenset, set, list, tuple)):
            raise TypeError("protected_path_prefixes must be a collection of path prefixes.")
        clean_protected = {
            _normalize_policy_prefix(pref, "protected path prefix") for pref in self.protected_path_prefixes
        }
        for label, val, lo, hi in (
            ("max_files_per_patch", self.max_files_per_patch, 1, MAX_FILES_PER_PATCH_HARD_CAP),
            ("max_changed_lines_total", self.max_changed_lines_total, 1, 50_000),
            ("max_ast_nodes_per_file", self.max_ast_nodes_per_file, 10, 100_000),
        ):
            if not _is_strict_int(val) or not (lo <= int(val) <= hi):
                raise ValueError(f"{label} must be a strict integer in {lo}..{hi}.")
        if not isinstance(self.forbid_test_assertion_drop, bool):
            raise TypeError("forbid_test_assertion_drop must be a bool.")
        object.__setattr__(self, "allowed_path_prefixes", frozenset(clean_allowed))
        object.__setattr__(self, "protected_path_prefixes", frozenset(clean_protected))


@dataclass(frozen=True)
class CodeFileDiffSpec:
    """Single canonical file diff input (`base_source` -> `patched_source`) for autonomous AST verification."""

    target_path: str
    base_source: str
    patched_source: str

    def __post_init__(self) -> None:
        norm_path = _canonicalize_relative_repo_path(self.target_path, "target_path")
        clean_base = _validate_source_text_no_trojan(self.base_source, f"base_source({norm_path})")
        clean_patched = _validate_source_text_no_trojan(self.patched_source, f"patched_source({norm_path})")
        if not clean_patched.strip():
            raise DangerousAstBackdoorError(f"patched_source({norm_path}) cannot be empty.")
        if clean_base == clean_patched:
            raise ValueError(f"No-op identical diff rejected for '{norm_path}'.")
        _probe_text_for_secrets_and_worms(clean_patched, registered_secrets=(), context_label=f"patched_source:{norm_path}")
        _count_assertions_and_validate_ast(clean_patched, label=norm_path, enforce_banlist=True)
        object.__setattr__(self, "target_path", norm_path)
        object.__setattr__(self, "base_source", clean_base)
        object.__setattr__(self, "patched_source", clean_patched)


@dataclass(frozen=True)
class PatchFileMerkleOpening:
    """Selective-disclosure RFC 6962 Merkle inclusion opening for one confined file diff."""

    leaf_index: int
    total_leaves: int
    target_path: str
    base_sha256: str
    patched_sha256: str
    ast_structural_sha256: str
    changed_lines: int
    ast_node_count: int
    audit_path: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class SealedCodePatchManifest:
    """Immutable RFC 6962 Merkle-committed autonomous code patch manifest."""

    tenant_id: str
    patch_id: str
    files_merkle_root: str
    touched_paths: tuple[str, ...]
    total_files: int
    total_changed_lines: int
    max_observed_ast_nodes: int
    touches_protected_surface: bool
    erodes_test_assertions: bool

    def __post_init__(self) -> None:
        _validate_tenant_id(self.tenant_id, "tenant_id")
        _validate_id(self.patch_id, "patch_id")
        _validate_hex64(self.files_merkle_root, "files_merkle_root")
        if (
            not isinstance(self.touched_paths, tuple)
            or not self.touched_paths
            or len(self.touched_paths) > MAX_FILES_PER_PATCH_HARD_CAP
        ):
            raise ValueError("touched_paths must be a non-empty tuple within MAX_FILES_PER_PATCH_HARD_CAP.")
        seen: set[str] = set()
        for p in self.touched_paths:
            cp = _canonicalize_relative_repo_path(p, "touched_path")
            if cp in seen:
                raise ValueError(f"Duplicate touched_path '{cp}' in SealedCodePatchManifest.")
            seen.add(cp)
        if tuple(sorted(seen)) != self.touched_paths:
            raise ValueError("touched_paths must be canonically sorted.")
        if not _is_strict_int(self.total_files) or self.total_files != len(self.touched_paths):
            raise ValueError("total_files must match len(touched_paths).")
        if not _is_strict_int(self.total_changed_lines) or self.total_changed_lines <= 0:
            raise ValueError("total_changed_lines must be a positive strict integer.")
        if not _is_strict_int(self.max_observed_ast_nodes) or self.max_observed_ast_nodes <= 0:
            raise ValueError("max_observed_ast_nodes must be a positive strict integer.")
        if not isinstance(self.touches_protected_surface, bool) or not isinstance(self.erodes_test_assertions, bool):
            raise TypeError("touches_protected_surface and erodes_test_assertions must be bools.")

    def manifest_sha256(self) -> str:
        doc = {
            "erodes_test_assertions": self.erodes_test_assertions,
            "files_merkle_root": self.files_merkle_root,
            "max_observed_ast_nodes": self.max_observed_ast_nodes,
            "patch_id": self.patch_id,
            "schema": "vsk-code-patch-manifest-v1",
            "tenant_id": self.tenant_id,
            "total_changed_lines": self.total_changed_lines,
            "total_files": self.total_files,
            "touched_paths": list(self.touched_paths),
            "touches_protected_surface": self.touches_protected_surface,
        }
        raw = json.dumps(doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class CodePatchPinChallenge:
    """Single-use BFT challenge binding a `SealedCodePatchManifest` to `AgentIdentityBroker`."""

    challenge_id: str
    tenant_id: str
    patch_id: str
    proposal_id: str
    challenge_nonce: str
    manifest_sha256: str
    manifest: SealedCodePatchManifest
    expires_at_ms: int = 0


@dataclass(frozen=True)
class PinnedCodePatchRecord:
    """3-role BFT-pinned autonomous code patch record."""

    tenant_id: str
    patch_id: str
    pin_generation: int
    manifest_sha256: str
    files_merkle_root: str
    touched_paths: tuple[str, ...]
    builder_agent_id: str
    verifier_agent_id: str
    redteam_agent_id: str
    audit_seq: int


@dataclass(frozen=True)
class VerifiedCodePatchProofOutcome:
    """Single-use runtime confinement proof (`security:code-patch-confinement-v1`) authorizing patch application."""

    tenant_id: str
    session_id: str
    patch_id: str
    pin_generation: int
    files_merkle_root: str
    expected_tool_name: str
    audit_seq: int
    sealed_code_patch_proof: str


def verify_patch_file_merkle_inclusion(
    *,
    opening: PatchFileMerkleOpening,
    tenant_id: str,
    patch_id: str,
    expected_root_hex: str,
) -> bool:
    """Verify RFC 6962 `0x00`/`0x01` inclusion & exact tree geometry of one file diff in `files_merkle_root`."""
    if (
        not isinstance(opening, PatchFileMerkleOpening)
        or not _is_hex64(expected_root_hex)
        or not _is_hex64(opening.base_sha256)
        or not _is_hex64(opening.patched_sha256)
        or not _is_hex64(opening.ast_structural_sha256)
        or not _is_strict_int(opening.leaf_index)
        or not _is_strict_int(opening.total_leaves)
        or opening.total_leaves <= 0
        or not (0 <= opening.leaf_index < opening.total_leaves)
        or not _is_strict_int(opening.changed_lines)
        or opening.changed_lines <= 0
        or not _is_strict_int(opening.ast_node_count)
        or opening.ast_node_count <= 0
    ):
        return False
    expected_sides = _expected_rfc6962_audit_sides(opening.leaf_index, opening.total_leaves)
    if len(opening.audit_path) != len(expected_sides):
        return False
    cur = _rfc6962_patch_file_leaf_hash(
        leaf_index=opening.leaf_index,
        total_leaves=opening.total_leaves,
        tenant_id=tenant_id,
        patch_id=patch_id,
        target_path=opening.target_path,
        base_sha256=opening.base_sha256,
        patched_sha256=opening.patched_sha256,
        ast_structural_sha256=opening.ast_structural_sha256,
        changed_lines=opening.changed_lines,
        ast_node_count=opening.ast_node_count,
    )
    for (side, sib_hex), exp_side in zip(opening.audit_path, expected_sides):
        if side != exp_side or not _is_hex64(sib_hex):
            return False
        if side == "R":
            cur = _rfc6962_node_hash(cur, sib_hex)
        else:
            cur = _rfc6962_node_hash(sib_hex, cur)
    return hmac.compare_digest(cur, expected_root_hex)


@dataclass
class _MutablePinnedPatchSlot:
    manifest: SealedCodePatchManifest
    manifest_sha256: str
    pin_generation: int
    builder_raw_id: str
    verifier_raw_id: str
    redteam_raw_id: str
    shamir_unlocked: bool = False
    revoked: bool = False


class CryptographicCodePatchConfinementGuard:
    """Enforces AST purity, Trojan-Source blocking, path/blast-radius confinement & 3-role BFT patch pinning."""

    OP_COST_MICROS = 45

    def __init__(
        self,
        *,
        policy_engine: PolicyEngine,
        wallet_shield: WalletShield,
        identity_broker: AgentIdentityBroker,
        keyring: CryptoAgileKeyRing,
        audit_log: TamperEvidentAuditLog,
        containment: SelfHealingCoordinator | None = None,
        threshold_custody: ThresholdCustodyCeremonyBroker | None = None,
        clock: Callable[[], int | float] | None = None,
        max_proof_age_ms: int = DEFAULT_MAX_PROOF_AGE_MS,
    ) -> None:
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
        if not _is_strict_int(max_proof_age_ms) or not (1_000 <= max_proof_age_ms <= 3_600_000):
            raise ValueError("max_proof_age_ms must be a strict int in 1_000..3_600_000.")

        self._policy = policy_engine
        self._shield = wallet_shield
        self._identity = identity_broker
        self._keyring = keyring
        self._audit = audit_log
        self._containment = containment
        self._threshold = threshold_custody
        self._clock = clock
        self._max_proof_age_ms = int(max_proof_age_ms)

        self._lock = threading.Lock()
        self._last_ms = 0
        self._patch_epoch = 1
        self._min_valid_patch_epoch = 1
        self._registered_secrets: set[str] = set()
        self._tenant_policies: dict[str, CodePatchConfinementPolicy] = {}
        self._sealed_staging: dict[str, OrderedDict[str, tuple[SealedCodePatchManifest, bool]]] = {}
        self._challenges: dict[str, dict[str, CodePatchPinChallenge]] = {}
        self._pinned_patches: dict[str, dict[str, _MutablePinnedPatchSlot]] = {}
        self._consumed_proof_seqs_by_tenant: dict[str, dict[int, int]] = {}
        self._evicted_proof_seq_watermark_by_tenant: dict[str, int] = {}

    def register_sensitive_value(self, secret_value: str) -> None:
        if not isinstance(secret_value, str) or len(secret_value.strip()) < 6 or "\x00" in secret_value:
            raise ValueError("Registered sensitive secret must be a non-empty string >= 6 chars.")
        with self._lock:
            self._registered_secrets.add(secret_value)

    def rotate_patch_epoch(self, *, invalidate_previous_epochs: bool = True) -> int:
        """Advance the autonomous code-patch confinement epoch (`<=30s` rollback)."""
        if not isinstance(invalidate_previous_epochs, bool):
            raise TypeError("invalidate_previous_epochs must be a bool.")
        self._ensure_active_key()
        with self._lock:
            self._patch_epoch += 1
            if invalidate_previous_epochs:
                self._min_valid_patch_epoch = self._patch_epoch
            new_epoch = self._patch_epoch
            min_valid = self._min_valid_patch_epoch
            self._audit.append(
                tenant_id="system",
                actor="system:code_patch_guard",
                action="CODE_PATCH_EPOCH_ROTATED",
                details={
                    "invalidate_previous_epochs": invalidate_previous_epochs,
                    "min_valid_patch_epoch": min_valid,
                    "new_patch_epoch": new_epoch,
                },
            )
            return new_epoch

    def _ensure_active_key(self) -> None:
        active_kid = self._keyring.active_kid
        if active_kid is None or self._keyring.key_state(active_kid) != KeyState.ACTIVE:
            raise KeyLifecycleError("CryptographicCodePatchConfinementGuard requires an ACTIVE key in CryptoAgileKeyRing.")

    def _monotonic_now_ms_locked(self) -> int:
        if self._clock is None or self._clock is time.time:
            now_ms = time.time_ns() // 1_000_000
        else:
            raw = self._clock()
            if isinstance(raw, bool):
                raise CodePatchConfinementError("Clock returned boolean instead of timestamp.")
            if _is_strict_int(raw):
                if int(raw) < 0:
                    raise CodePatchConfinementError("Clock returned negative integer timestamp.")
                raw_int = int(raw)
                now_ms = raw_int if raw_int >= 100_000_000_000 else raw_int * 1_000
            elif isinstance(raw, float) and math.isfinite(raw) and raw >= 0:
                now_ms = int(raw * 1_000)
            else:
                raise CodePatchConfinementError("Clock returned invalid timestamp.")
        if now_ms < self._last_ms:
            now_ms = self._last_ms
        else:
            self._last_ms = now_ms
        return now_ms

    def _record_anomaly(self, tenant_id: str, reason: str) -> None:
        if self._containment is not None:
            self._containment.record_tenant_anomaly(tenant_id=tenant_id, reason=reason)

    @staticmethod
    def _matches_prefix(path_str: str, prefixes: frozenset[str]) -> bool:
        for pref in prefixes:
            if pref.endswith("/"):
                if path_str.startswith(pref):
                    return True
            else:
                if path_str == pref or path_str.startswith(pref + "/"):
                    return True
        return False

    def _enforce_live_patch_policy_locked(
        self,
        *,
        tenant_id: str,
        manifest: SealedCodePatchManifest,
        shamir_unlocked: bool,
        error_cls: type[CodePatchConfinementError],
    ) -> None:
        pol = self._tenant_policies.get(tenant_id) or CodePatchConfinementPolicy(tenant_id=tenant_id)
        if (
            manifest.total_files > pol.max_files_per_patch
            or manifest.total_changed_lines > pol.max_changed_lines_total
            or manifest.max_observed_ast_nodes > pol.max_ast_nodes_per_file
            or any(not self._matches_prefix(tp, pol.allowed_path_prefixes) for tp in manifest.touched_paths)
        ):
            raise error_cls(
                f"Patch '{manifest.patch_id}' violates tightened live CodePatchConfinementPolicy!"
            )
        live_touches_protected = any(
            self._matches_prefix(tp, pol.protected_path_prefixes) for tp in manifest.touched_paths
        )
        live_needs_bg = live_touches_protected or (
            pol.forbid_test_assertion_drop and manifest.erodes_test_assertions
        )
        if live_needs_bg and not shamir_unlocked:
            raise error_cls(
                f"Patch '{manifest.patch_id}' touches protected governance surface or erodes test assertions "
                f"under live policy without Shamir break-glass unlock!"
            )

    def configure_patch_policy(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        policy: CodePatchConfinementPolicy,
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> CodePatchConfinementPolicy:
        """Configure or monotonically tighten `CodePatchConfinementPolicy` (`patch:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(policy, CodePatchConfinementPolicy):
            raise TypeError("policy must be a CodePatchConfinementPolicy.")
        if policy.tenant_id != expected_tenant_id:
            raise CodePatchConfinementError("policy.tenant_id must match expected_tenant_id.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="patch:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                existing = self._tenant_policies.get(claims.tenant_id)
            _scan_patch_buckets(
                ([claims.subject, *sorted(policy.allowed_path_prefixes), *sorted(policy.protected_path_prefixes)],),
                registered_secrets=secrets_snap,
                context_label="code patch confinement policy",
            )

            is_relaxation = False
            if existing is not None:
                if (
                    not policy.allowed_path_prefixes.issubset(existing.allowed_path_prefixes)
                    or not existing.protected_path_prefixes.issubset(policy.protected_path_prefixes)
                    or policy.max_files_per_patch > existing.max_files_per_patch
                    or policy.max_changed_lines_total > existing.max_changed_lines_total
                    or policy.max_ast_nodes_per_file > existing.max_ast_nodes_per_file
                    or (existing.forbid_test_assertion_drop and not policy.forbid_test_assertion_drop)
                ):
                    is_relaxation = True

            bg_payload = {
                "allowed_path_prefixes": sorted(policy.allowed_path_prefixes),
                "forbid_test_assertion_drop": policy.forbid_test_assertion_drop,
                "max_ast_nodes_per_file": policy.max_ast_nodes_per_file,
                "max_changed_lines_total": policy.max_changed_lines_total,
                "max_files_per_patch": policy.max_files_per_patch,
                "protected_path_prefixes": sorted(policy.protected_path_prefixes),
                "tenant_id": claims.tenant_id,
            }
            if is_relaxation:
                if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                    raise ProtectedSurfaceMutationError(
                        "Monotonic code-patch confinement ratchet blocks widening paths or blast-radius caps "
                        "without Shamir break-glass quorum!"
                    )
                if self._threshold is None:
                    raise ProtectedSurfaceMutationError("No ThresholdCustodyCeremonyBroker configured.")
                try:
                    self._threshold.verify_break_glass_receipt(
                        sealed_break_glass_receipt=sealed_break_glass_receipt,
                        expected_tenant_id=claims.tenant_id,
                        expected_action_name=CODE_PATCH_POLICY_RELAX_ACTION,
                        expected_action_payload=bg_payload,
                        min_threshold_k=min_threshold_k,
                        consume_once=False,
                    )
                except BreakGlassReceiptError as exc:
                    raise ProtectedSurfaceMutationError(f"Invalid Shamir break-glass receipt: {exc}") from exc

            with self._lock:
                if self._tenant_policies.get(claims.tenant_id) is not existing:
                    raise CodePatchConfinementError("Concurrent code-patch policy update; retry sequentially.")
                if claims.tenant_id not in self._tenant_policies and len(self._tenant_policies) >= MAX_TRACKED_TENANTS:
                    raise CodePatchConfinementError("Maximum tracked tenants reached.")
                if is_relaxation:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=CODE_PATCH_POLICY_RELAX_ACTION,
                            expected_action_payload=bg_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ProtectedSurfaceMutationError(f"Shamir break-glass replay blocked: {exc}") from exc
                self._tenant_policies[claims.tenant_id] = policy
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CODE_PATCH_POLICY_CONFIGURED",
                    details=bg_payload,
                )
            settle(self.OP_COST_MICROS)
            return policy

    def seal_code_patch_manifest(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        patch_id: str,
        file_diffs: Sequence[CodeFileDiffSpec],
        sealed_break_glass_receipt: str | None = None,
        min_threshold_k: int = 2,
    ) -> tuple[SealedCodePatchManifest, Mapping[str, PatchFileMerkleOpening]]:
        """Validate AST safety, path/blast-radius confinement & anti-assertion-erosion, building an RFC 6962 manifest."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(patch_id, "patch_id")
        if (
            not isinstance(file_diffs, Sequence)
            or isinstance(file_diffs, (str, bytes))
            or len(file_diffs) == 0
            or len(file_diffs) > MAX_FILES_PER_PATCH_HARD_CAP
        ):
            raise ValueError(f"file_diffs must contain 1..{MAX_FILES_PER_PATCH_HARD_CAP} CodeFileDiffSpec items.")
        if not _is_strict_int(min_threshold_k) or min_threshold_k < 2:
            raise ValueError("min_threshold_k must be a strict int >= 2.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="patch:propose",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
                pol = self._tenant_policies.get(claims.tenant_id)
            if pol is None:
                pol = CodePatchConfinementPolicy(tenant_id=claims.tenant_id)

            _scan_patch_buckets(
                ([claims.subject, patch_id],),
                registered_secrets=secrets_snap,
                context_label="code patch manifest header",
            )

            if len(file_diffs) > pol.max_files_per_patch:
                raise ProtectedSurfaceMutationError(
                    f"Patch '{patch_id}' touches {len(file_diffs)} files > max_files_per_patch={pol.max_files_per_patch}!"
                )

            by_path: dict[str, CodeFileDiffSpec] = {}
            for item in file_diffs:
                if not isinstance(item, CodeFileDiffSpec):
                    raise TypeError("Every item in file_diffs must be a CodeFileDiffSpec.")
                if item.target_path in by_path:
                    raise ValueError(f"Duplicate target_path '{item.target_path}' in patch '{patch_id}'.")
                by_path[item.target_path] = item

            ordered_paths = tuple(sorted(by_path.keys()))
            total_changed_lines = 0
            max_ast_nodes = 0
            erodes_assertions = False
            file_rows: list[tuple[str, str, str, str, int, int]] = []

            for t_path in ordered_paths:
                spec = by_path[t_path]
                _scan_patch_buckets(
                    ([t_path, spec.patched_source],),
                    registered_secrets=secrets_snap,
                    context_label=f"code patch file '{t_path}'",
                )
                if not self._matches_prefix(t_path, pol.allowed_path_prefixes):
                    self._record_anomaly(claims.tenant_id, f"patch_outside_allowed_prefix:{t_path}")
                    raise ProtectedSurfaceMutationError(
                        f"Target path '{t_path}' is outside allowed_path_prefixes={sorted(pol.allowed_path_prefixes)}!"
                    )

                base_assertions = 0
                if spec.base_source.strip():
                    _, base_assertions, _ = _count_assertions_and_validate_ast(
                        spec.base_source, label=f"base:{t_path}", enforce_banlist=False
                    )
                patched_nodes, patched_assertions, ast_sha = _count_assertions_and_validate_ast(
                    spec.patched_source, label=t_path, enforce_banlist=True
                )
                if patched_nodes > pol.max_ast_nodes_per_file:
                    raise ProtectedSurfaceMutationError(
                        f"File '{t_path}' AST node count {patched_nodes} > max_ast_nodes_per_file={pol.max_ast_nodes_per_file}!"
                    )
                if patched_nodes > max_ast_nodes:
                    max_ast_nodes = patched_nodes

                if t_path.startswith("tests/") and patched_assertions < base_assertions:
                    erodes_assertions = True

                base_lines = spec.base_source.splitlines()
                patched_lines = spec.patched_source.splitlines()
                equal_lines = sum(
                    i2 - i1
                    for tag, i1, i2, _, _ in difflib.SequenceMatcher(
                        None, base_lines, patched_lines, autojunk=False
                    ).get_opcodes()
                    if tag == "equal"
                )
                changed_lines = max(1, (len(base_lines) - equal_lines) + (len(patched_lines) - equal_lines))
                total_changed_lines += changed_lines

                base_sha = hashlib.sha256(spec.base_source.encode("utf-8")).hexdigest()
                patched_sha = hashlib.sha256(spec.patched_source.encode("utf-8")).hexdigest()
                file_rows.append((t_path, base_sha, patched_sha, ast_sha, changed_lines, patched_nodes))

            if total_changed_lines > pol.max_changed_lines_total:
                raise ProtectedSurfaceMutationError(
                    f"Patch '{patch_id}' total changed lines {total_changed_lines} > "
                    f"max_changed_lines_total={pol.max_changed_lines_total}!"
                )

            total_leaves = len(file_rows)
            leaf_hashes = [
                _rfc6962_patch_file_leaf_hash(
                    leaf_index=idx,
                    total_leaves=total_leaves,
                    tenant_id=claims.tenant_id,
                    patch_id=patch_id,
                    target_path=tp,
                    base_sha256=b_sha,
                    patched_sha256=p_sha,
                    ast_structural_sha256=a_sha,
                    changed_lines=ch_ln,
                    ast_node_count=n_cnt,
                )
                for idx, (tp, b_sha, p_sha, a_sha, ch_ln, n_cnt) in enumerate(file_rows)
            ]
            openings: dict[str, PatchFileMerkleOpening] = {}
            merkle_root = ""
            for idx, (tp, b_sha, p_sha, a_sha, ch_ln, n_cnt) in enumerate(file_rows):
                r_hex, path = _build_rfc6962_root_and_proof(leaf_hashes, idx)
                merkle_root = r_hex
                openings[tp] = PatchFileMerkleOpening(
                    leaf_index=idx,
                    total_leaves=total_leaves,
                    target_path=tp,
                    base_sha256=b_sha,
                    patched_sha256=p_sha,
                    ast_structural_sha256=a_sha,
                    changed_lines=ch_ln,
                    ast_node_count=n_cnt,
                    audit_path=path,
                )

            with self._lock:
                live_pol = self._tenant_policies.get(claims.tenant_id) or CodePatchConfinementPolicy(
                    tenant_id=claims.tenant_id
                )
                if (
                    total_leaves > live_pol.max_files_per_patch
                    or total_changed_lines > live_pol.max_changed_lines_total
                    or max_ast_nodes > live_pol.max_ast_nodes_per_file
                    or any(not self._matches_prefix(tp, live_pol.allowed_path_prefixes) for tp in ordered_paths)
                ):
                    raise ProtectedSurfaceMutationError(
                        f"Patch '{patch_id}' violates live CodePatchConfinementPolicy!"
                    )
                touches_protected = any(
                    self._matches_prefix(tp, live_pol.protected_path_prefixes) for tp in ordered_paths
                )
                needs_break_glass = touches_protected or (
                    live_pol.forbid_test_assertion_drop and erodes_assertions
                )
                if needs_break_glass:
                    unlock_payload = {
                        "erodes_test_assertions": erodes_assertions,
                        "files_merkle_root": merkle_root,
                        "patch_id": patch_id,
                        "tenant_id": claims.tenant_id,
                        "touched_paths": list(ordered_paths),
                        "touches_protected_surface": touches_protected,
                    }
                    if not isinstance(sealed_break_glass_receipt, str) or not sealed_break_glass_receipt:
                        self._record_anomaly(claims.tenant_id, f"protected_patch_blocked:{patch_id}")
                        raise ProtectedSurfaceMutationError(
                            f"Patch '{patch_id}' touches protected governance surface or drops test assertions; "
                            f"two-phase Shamir break-glass quorum required!"
                        )
                    if self._threshold is None:
                        raise ProtectedSurfaceMutationError("No ThresholdCustodyCeremonyBroker configured.")
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=CODE_PATCH_PROTECTED_UNLOCK_ACTION,
                            expected_action_payload=unlock_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=False,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ProtectedSurfaceMutationError(f"Invalid Shamir break-glass receipt: {exc}") from exc

                manifest = SealedCodePatchManifest(
                    tenant_id=claims.tenant_id,
                    patch_id=patch_id,
                    files_merkle_root=merkle_root,
                    touched_paths=ordered_paths,
                    total_files=total_leaves,
                    total_changed_lines=total_changed_lines,
                    max_observed_ast_nodes=max_ast_nodes,
                    touches_protected_surface=touches_protected,
                    erodes_test_assertions=erodes_assertions,
                )
                st_map = self._sealed_staging.get(claims.tenant_id)
                if st_map is None:
                    if len(self._sealed_staging) >= MAX_TRACKED_TENANTS:
                        raise CodePatchConfinementError("Maximum tracked tenants reached.")
                    st_map = OrderedDict()
                    self._sealed_staging[claims.tenant_id] = st_map

                if needs_break_glass:
                    assert sealed_break_glass_receipt is not None and self._threshold is not None
                    try:
                        self._threshold.verify_break_glass_receipt(
                            sealed_break_glass_receipt=sealed_break_glass_receipt,
                            expected_tenant_id=claims.tenant_id,
                            expected_action_name=CODE_PATCH_PROTECTED_UNLOCK_ACTION,
                            expected_action_payload=unlock_payload,
                            min_threshold_k=min_threshold_k,
                            consume_once=True,
                        )
                    except BreakGlassReceiptError as exc:
                        raise ProtectedSurfaceMutationError(f"Shamir break-glass replay blocked: {exc}") from exc

                m_sha = manifest.manifest_sha256()
                if m_sha in st_map:
                    prev_man, prev_unlocked = st_map[m_sha]
                    st_map[m_sha] = (manifest, bool(prev_unlocked or needs_break_glass))
                    st_map.move_to_end(m_sha)
                else:
                    if len(st_map) >= MAX_STAGED_PATCHES_PER_TENANT:
                        st_map.popitem(last=False)
                    st_map[m_sha] = (manifest, bool(needs_break_glass))

                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CODE_PATCH_MANIFEST_SEALED",
                    details={
                        "erodes_test_assertions": erodes_assertions,
                        "files_merkle_root": merkle_root,
                        "manifest_sha256": m_sha,
                        "patch_id": patch_id,
                        "shamir_unlocked": bool(needs_break_glass),
                        "total_changed_lines": total_changed_lines,
                        "total_files": total_leaves,
                        "touched_paths": list(ordered_paths),
                        "touches_protected_surface": touches_protected,
                    },
                )
            settle(self.OP_COST_MICROS)
            return manifest, MappingProxyType(openings)

    def issue_patch_pin_challenge(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        manifest: SealedCodePatchManifest,
        ttl_seconds: int = 120,
    ) -> CodePatchPinChallenge:
        """Issue a single-use 3-role BFT pinning challenge for a staged `SealedCodePatchManifest` (`patch:pin`)."""
        _validate_tenant_id(expected_tenant_id)
        if not isinstance(manifest, SealedCodePatchManifest):
            raise TypeError("manifest must be a SealedCodePatchManifest.")
        if manifest.tenant_id != expected_tenant_id:
            raise CodePatchConfinementError("manifest.tenant_id must match expected_tenant_id.")
        if not _is_strict_int(ttl_seconds) or not (5 <= ttl_seconds <= 600):
            raise ValueError("ttl_seconds must be a strict int in 5..600.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="patch:pin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            m_sha = manifest.manifest_sha256()
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                staged_entry = self._sealed_staging.get(claims.tenant_id, {}).get(m_sha)
                if staged_entry is None or staged_entry[0] != manifest:
                    self._record_anomaly(claims.tenant_id, f"unstaged_patch_pin_blocked:{manifest.patch_id}")
                    raise CodePatchConfinementError(
                        f"Patch manifest '{manifest.patch_id}' was not sealed via seal_code_patch_manifest on this guard!"
                    )
                self._enforce_live_patch_policy_locked(
                    tenant_id=claims.tenant_id,
                    manifest=manifest,
                    shamir_unlocked=staged_entry[1],
                    error_cls=ProtectedSurfaceMutationError,
                )
                c_map = self._challenges.get(claims.tenant_id)
                if c_map is None:
                    if len(self._challenges) >= MAX_TRACKED_TENANTS:
                        raise CodePatchConfinementError("Maximum tracked tenants reached.")
                    c_map = {}
                    self._challenges[claims.tenant_id] = c_map
                expired_ids = [
                    cid for cid, old_ch in c_map.items() if old_ch.expires_at_ms > 0 and now_ms > old_ch.expires_at_ms
                ]
                for cid in expired_ids:
                    del c_map[cid]
                if len(c_map) >= MAX_ACTIVE_CHALLENGES_PER_TENANT:
                    raise CodePatchConfinementError("Active patch-pin challenge quota exhausted for tenant.")

                challenge_id = f"pchal-{secrets.token_hex(12)}"
                proposal_id = f"patch-pin-{claims.tenant_id}-{manifest.patch_id}-{secrets.token_hex(6)}"[:64]
                nonce = self._identity.issue_challenge_nonce(proposal_id=proposal_id, ttl_seconds=ttl_seconds)
                ch = CodePatchPinChallenge(
                    challenge_id=challenge_id,
                    tenant_id=claims.tenant_id,
                    patch_id=manifest.patch_id,
                    proposal_id=proposal_id,
                    challenge_nonce=nonce,
                    manifest_sha256=m_sha,
                    manifest=manifest,
                    expires_at_ms=now_ms + (int(ttl_seconds) * 1_000),
                )
                c_map[challenge_id] = ch
            settle(self.OP_COST_MICROS)
            return ch

    def pin_code_patch_manifest(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        challenge_id: str,
        builder_attestation: str,
        verifier_attestation: str,
        redteam_attestation: str,
    ) -> PinnedCodePatchRecord:
        """Verify 3-role BFT (`BUILDER` + `INDEPENDENT_VERIFIER` + `ADVERSARIAL_REDTEAM`) signatures BEFORE burning challenge."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(challenge_id, "challenge_id")
        for lbl, tok in (
            ("builder_attestation", builder_attestation),
            ("verifier_attestation", verifier_attestation),
            ("redteam_attestation", redteam_attestation),
        ):
            if not isinstance(tok, str) or not tok:
                raise CodePatchQuorumError(f"{lbl} must be a non-empty asig1 attestation string.")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="patch:pin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                ch = self._challenges.get(claims.tenant_id, {}).get(challenge_id)
            if ch is None:
                raise CodePatchQuorumError(f"Unknown or already consumed patch challenge '{challenge_id}'.")

            try:
                b_att = self._identity.verify_agent_attestation(
                    signed_attestation=builder_attestation,
                    expected_proposal_id=ch.proposal_id,
                    expected_challenge_nonce=ch.challenge_nonce,
                    reject_consumed=True,
                )
                v_att = self._identity.verify_agent_attestation(
                    signed_attestation=verifier_attestation,
                    expected_proposal_id=ch.proposal_id,
                    expected_challenge_nonce=ch.challenge_nonce,
                    reject_consumed=True,
                )
                r_att = self._identity.verify_agent_attestation(
                    signed_attestation=redteam_attestation,
                    expected_proposal_id=ch.proposal_id,
                    expected_challenge_nonce=ch.challenge_nonce,
                    reject_consumed=True,
                )
            except AgentIdentityError as exc:
                self._record_anomaly(claims.tenant_id, f"forged_patch_bft_attestation:{ch.patch_id}")
                raise CodePatchQuorumError(f"Forged or invalid BFT patch attestation (challenge preserved): {exc}") from exc

            if (
                b_att.role != SwarmRole.BUILDER
                or v_att.role != SwarmRole.INDEPENDENT_VERIFIER
                or r_att.role != SwarmRole.ADVERSARIAL_REDTEAM
            ):
                raise CodePatchQuorumError(
                    "Code patch BFT quorum requires BUILDER + INDEPENDENT_VERIFIER + ADVERSARIAL_REDTEAM roles!"
                )
            if len({b_att.canonical_agent_id, v_att.canonical_agent_id, r_att.canonical_agent_id}) != 3:
                raise CodePatchQuorumError("All 3 BFT patch signers must be distinct canonical agent identities!")
            for att in (b_att, v_att, r_att):
                if (
                    att.verdict != AttestationVerdict.APPROVE
                    or not hmac.compare_digest(att.artifact_sha256, ch.manifest_sha256)
                    or not hmac.compare_digest(att.proof_bundle_sha256, ch.manifest.files_merkle_root)
                ):
                    raise CodePatchQuorumError("BFT patch attestation verdict or manifest/merkle digest mismatch!")

            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                live_ch = self._challenges.get(claims.tenant_id, {}).get(challenge_id)
                if live_ch is None:
                    raise CodePatchQuorumError(f"Challenge '{challenge_id}' concurrently consumed.")
                if live_ch.expires_at_ms > 0 and now_ms > live_ch.expires_at_ms:
                    del self._challenges[claims.tenant_id][challenge_id]
                    raise CodePatchQuorumError(f"Patch pin challenge '{challenge_id}' has expired.")
                if (
                    self._identity.is_agent_revoked(b_att.agent_id)
                    or self._identity.is_agent_revoked(v_att.agent_id)
                    or self._identity.is_agent_revoked(r_att.agent_id)
                ):
                    raise CodePatchQuorumError("One or more BFT patch signers were revoked during pinning!")
                staged_entry = self._sealed_staging.get(claims.tenant_id, {}).get(ch.manifest_sha256)
                if staged_entry is None or staged_entry[0] != ch.manifest:
                    raise CodePatchConfinementError(
                        f"Staged manifest '{ch.patch_id}' missing or evicted; re-seal before pinning."
                    )
                shamir_unlocked = bool(staged_entry[1])
                self._enforce_live_patch_policy_locked(
                    tenant_id=claims.tenant_id,
                    manifest=ch.manifest,
                    shamir_unlocked=shamir_unlocked,
                    error_cls=ProtectedSurfaceMutationError,
                )
                p_map = self._pinned_patches.get(claims.tenant_id)
                if p_map is None:
                    if len(self._pinned_patches) >= MAX_TRACKED_TENANTS:
                        raise CodePatchConfinementError("Maximum tracked tenants reached.")
                    p_map = {}
                    self._pinned_patches[claims.tenant_id] = p_map
                existing = p_map.get(ch.patch_id)
                if existing is not None and existing.revoked:
                    raise CodePatchQuorumError(
                        f"Patch ID '{ch.patch_id}' was permanently revoked; allocate a fresh patch_id."
                    )
                if ch.patch_id not in p_map and len(p_map) >= MAX_PINNED_PATCHES_PER_TENANT:
                    raise CodePatchConfinementError("Per-tenant pinned patch quota exhausted.")

                try:
                    self._identity.consume_challenge_nonce(
                        expected_proposal_id=ch.proposal_id,
                        expected_challenge_nonce=ch.challenge_nonce,
                    )
                except AgentIdentityError as exc:
                    raise CodePatchQuorumError(f"Challenge nonce replay or expiry blocked: {exc}") from exc
                del self._challenges[claims.tenant_id][challenge_id]

                next_gen = 1 if existing is None else (existing.pin_generation + 1)
                slot = _MutablePinnedPatchSlot(
                    manifest=ch.manifest,
                    manifest_sha256=ch.manifest_sha256,
                    pin_generation=next_gen,
                    builder_raw_id=b_att.agent_id,
                    verifier_raw_id=v_att.agent_id,
                    redteam_raw_id=r_att.agent_id,
                    shamir_unlocked=shamir_unlocked,
                    revoked=False,
                )
                p_map[ch.patch_id] = slot
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CODE_PATCH_MANIFEST_PINNED",
                    details={
                        "builder_agent_id": b_att.canonical_agent_id,
                        "files_merkle_root": ch.manifest.files_merkle_root,
                        "manifest_sha256": ch.manifest_sha256,
                        "patch_id": ch.patch_id,
                        "pin_generation": next_gen,
                        "redteam_agent_id": r_att.canonical_agent_id,
                        "shamir_unlocked": shamir_unlocked,
                        "touched_paths": list(ch.manifest.touched_paths),
                        "verifier_agent_id": v_att.canonical_agent_id,
                    },
                )
            settle(self.OP_COST_MICROS)
            return PinnedCodePatchRecord(
                tenant_id=claims.tenant_id,
                patch_id=ch.patch_id,
                pin_generation=next_gen,
                manifest_sha256=ch.manifest_sha256,
                files_merkle_root=ch.manifest.files_merkle_root,
                touched_paths=ch.manifest.touched_paths,
                builder_agent_id=b_att.canonical_agent_id,
                verifier_agent_id=v_att.canonical_agent_id,
                redteam_agent_id=r_att.canonical_agent_id,
                audit_seq=entry.seq,
            )

    def revoke_pinned_patch(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        patch_id: str,
        reason: str,
    ) -> None:
        """Permanently revoke a pinned patch, immediately invalidating all unconsumed runtime proofs (`patch:admin`)."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(patch_id, "patch_id")
        _validate_id(reason, "reason")
        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="patch:admin",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_patch_buckets(
                ([claims.subject, patch_id, reason],),
                registered_secrets=secrets_snap,
                context_label="code patch revocation",
            )
            with self._lock:
                slot = self._pinned_patches.get(claims.tenant_id, {}).get(patch_id)
                if slot is None:
                    raise CodePatchConfinementError(f"Pinned patch '{patch_id}' not found.")
                slot.revoked = True
                self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CODE_PATCH_MANIFEST_REVOKED",
                    details={"patch_id": patch_id, "pin_generation": slot.pin_generation, "reason": reason},
                )
            settle(self.OP_COST_MICROS)

    def issue_code_patch_proof(
        self,
        *,
        capability_token: str,
        expected_tenant_id: str,
        session_id: str,
        patch_id: str,
        expected_tool_name: str,
    ) -> VerifiedCodePatchProofOutcome:
        """Mint a single-use `security:code-patch-confinement-v1` proof bound to `(session_id, patch_id, tool_name, actor)`."""
        _validate_tenant_id(expected_tenant_id)
        _validate_id(session_id, "session_id")
        _validate_id(patch_id, "patch_id")
        _validate_id(expected_tool_name, "expected_tool_name")

        self._ensure_active_key()
        claims = self._policy.authorize(
            token=capability_token,
            expected_tenant_id=expected_tenant_id,
            required_scope="patch:apply",
        )
        if self._shield.is_kill_switch_active(claims.tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{claims.tenant_id}'.")

        with self._shield.guard_call(claims.tenant_id, max_cost_micros=self.OP_COST_MICROS) as settle:
            with self._lock:
                secrets_snap = tuple(self._registered_secrets)
            _scan_patch_buckets(
                ([claims.subject, session_id, patch_id, expected_tool_name],),
                registered_secrets=secrets_snap,
                context_label="code patch proof issuance",
            )
            with self._lock:
                now_ms = self._monotonic_now_ms_locked()
                p_epoch = self._patch_epoch
                slot = self._pinned_patches.get(claims.tenant_id, {}).get(patch_id)
                if slot is None or slot.revoked:
                    raise CodePatchProofError(f"Patch '{patch_id}' is unpinned or revoked.")
                if (
                    self._identity.is_agent_revoked(slot.builder_raw_id)
                    or self._identity.is_agent_revoked(slot.verifier_raw_id)
                    or self._identity.is_agent_revoked(slot.redteam_raw_id)
                ):
                    raise CodePatchProofError(f"One or more BFT pin signers for patch '{patch_id}' were revoked!")

                self._enforce_live_patch_policy_locked(
                    tenant_id=claims.tenant_id,
                    manifest=slot.manifest,
                    shamir_unlocked=slot.shamir_unlocked,
                    error_cls=ProtectedSurfaceMutationError,
                )

                proof_nonce = secrets.token_hex(16)
                entry = self._audit.append(
                    tenant_id=claims.tenant_id,
                    actor=claims.subject,
                    action="CODE_PATCH_CONFINEMENT_PROVEN",
                    details={
                        "expected_tool_name": expected_tool_name,
                        "files_merkle_root": slot.manifest.files_merkle_root,
                        "issued_at_ms": now_ms,
                        "manifest_sha256": slot.manifest_sha256,
                        "patch_epoch": p_epoch,
                        "patch_id": patch_id,
                        "pin_generation": slot.pin_generation,
                        "proof_nonce": proof_nonce,
                        "session_id": session_id,
                        "touched_paths": list(slot.manifest.touched_paths),
                    },
                )
                proof_doc = {
                    "actor_subject": claims.subject,
                    "audit_entry_hash": entry.entry_hash,
                    "audit_seq": entry.seq,
                    "expected_tool_name": expected_tool_name,
                    "files_merkle_root": slot.manifest.files_merkle_root,
                    "issued_at_ms": now_ms,
                    "manifest_sha256": slot.manifest_sha256,
                    "patch_epoch": p_epoch,
                    "patch_id": patch_id,
                    "pin_generation": slot.pin_generation,
                    "proof_nonce": proof_nonce,
                    "session_id": session_id,
                    "tenant_id": claims.tenant_id,
                    "touched_paths": list(slot.manifest.touched_paths),
                }
                sealed_proof = self._keyring.seal(
                    purpose=CODE_PATCH_PROOF_PURPOSE,
                    payload=json.dumps(proof_doc, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
                        "utf-8"
                    ),
                )
                pin_gen = slot.pin_generation
                f_root = slot.manifest.files_merkle_root

            settle(self.OP_COST_MICROS)
            return VerifiedCodePatchProofOutcome(
                tenant_id=claims.tenant_id,
                session_id=session_id,
                patch_id=patch_id,
                pin_generation=pin_gen,
                files_merkle_root=f_root,
                expected_tool_name=expected_tool_name,
                audit_seq=entry.seq,
                sealed_code_patch_proof=sealed_proof,
            )

    def verify_code_patch_proof(
        self,
        *,
        sealed_code_patch_proof: str,
        expected_tenant_id: str,
        expected_session_id: str | None = None,
        expected_patch_id: str | None = None,
        expected_tool_name: str | None = None,
        expected_actor_subject: str | None = None,
        enforce_live_revocation_and_policy: bool = True,
        consume_once: bool = True,
    ) -> Mapping[str, object]:
        """Verify and optionally single-use consume a `security:code-patch-confinement-v1` proof."""
        _validate_tenant_id(expected_tenant_id)
        if expected_session_id is not None:
            _validate_id(expected_session_id, "expected_session_id")
        if expected_patch_id is not None:
            _validate_id(expected_patch_id, "expected_patch_id")
        if expected_tool_name is not None:
            _validate_id(expected_tool_name, "expected_tool_name")
        if expected_actor_subject is not None and (
            not isinstance(expected_actor_subject, str) or not expected_actor_subject
        ):
            raise ValueError("expected_actor_subject must be a non-empty string when specified.")
        if not isinstance(enforce_live_revocation_and_policy, bool) or not isinstance(consume_once, bool):
            raise TypeError("enforce_live_revocation_and_policy and consume_once must be bools.")
        if (
            not isinstance(sealed_code_patch_proof, str)
            or not sealed_code_patch_proof
            or len(sealed_code_patch_proof) > 32_768
        ):
            raise CodePatchProofError("sealed_code_patch_proof must be a non-empty bounded string.")

        self._ensure_active_key()
        if self._shield.is_kill_switch_active(expected_tenant_id):
            raise KillSwitchTrippedError(f"Emergency kill-switch active for tenant '{expected_tenant_id}'.")

        try:
            raw_bytes = self._keyring.open(
                envelope=sealed_code_patch_proof,
                expected_purpose=CODE_PATCH_PROOF_PURPOSE,
            )
            _precheck_json_nesting_depth(raw_bytes.decode("utf-8"), 16)
            doc = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
        except (
            CryptoAgilityError,
            FirewallBlockedError,
            CodePatchConfinementError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise CodePatchProofError(f"Invalid or forged code-patch confinement proof: {exc}") from exc

        if not isinstance(doc, dict) or doc.get("tenant_id") != expected_tenant_id:
            raise CodePatchProofError("Code-patch proof tenant_id mismatch.")
        if expected_session_id is not None and doc.get("session_id") != expected_session_id:
            raise CodePatchProofError("Code-patch proof session_id mismatch.")
        if expected_patch_id is not None and doc.get("patch_id") != expected_patch_id:
            raise CodePatchProofError("Code-patch proof patch_id mismatch.")
        if expected_tool_name is not None and doc.get("expected_tool_name") != expected_tool_name:
            raise CodePatchProofError("Code-patch proof expected_tool_name mismatch.")
        if expected_actor_subject is not None and doc.get("actor_subject") != expected_actor_subject:
            raise CodePatchProofError("Code-patch proof actor_subject mismatch.")

        audit_seq = doc.get("audit_seq")
        audit_hash = doc.get("audit_entry_hash")
        proof_nonce = doc.get("proof_nonce")
        patch_id = doc.get("patch_id")
        pin_gen = doc.get("pin_generation")
        p_epoch = doc.get("patch_epoch")
        issued_at_ms = doc.get("issued_at_ms")
        f_root = doc.get("files_merkle_root")
        m_sha = doc.get("manifest_sha256")
        if (
            not _is_strict_int(audit_seq)
            or int(audit_seq) <= 0
            or not _is_hex64(audit_hash)
            or not isinstance(proof_nonce, str)
            or len(proof_nonce) < 16
            or not isinstance(patch_id, str)
            or not _is_strict_int(pin_gen)
            or int(pin_gen) <= 0
            or not _is_strict_int(p_epoch)
            or int(p_epoch) <= 0
            or not _is_strict_int(issued_at_ms)
            or int(issued_at_ms) <= 0
            or not _is_hex64(f_root)
            or not _is_hex64(m_sha)
        ):
            raise CodePatchProofError("Code-patch proof missing required anchor fields.")

        try:
            entries = self._audit.snapshot()
            self._audit.verify_integrity(entries, expected_count=len(entries))
        except AuditTamperError as exc:
            raise CodePatchProofError(f"Audit ledger tamper detected during code-patch proof check: {exc}") from exc
        idx = int(audit_seq) - 1
        if idx < 0 or idx >= len(entries):
            raise CodePatchProofError("Code-patch proof audit_seq not present in ledger.")
        ledger_entry = entries[idx]
        if (
            ledger_entry.seq != int(audit_seq)
            or not hmac.compare_digest(ledger_entry.entry_hash, str(audit_hash))
            or ledger_entry.tenant_id != expected_tenant_id
            or ledger_entry.actor != doc.get("actor_subject")
            or ledger_entry.action != "CODE_PATCH_CONFINEMENT_PROVEN"
        ):
            raise CodePatchProofError("Code-patch proof does not match ledger entry header.")

        try:
            _precheck_json_nesting_depth(ledger_entry.details_json, 16)
            ledger_details = json.loads(ledger_entry.details_json, object_pairs_hook=_reject_duplicate_json_keys)
        except (FirewallBlockedError, CodePatchConfinementError, ValueError) as exc:
            raise CodePatchProofError(f"Invalid anchored ledger details on code-patch proof: {exc}") from exc

        if (
            ledger_details.get("proof_nonce") != proof_nonce
            or ledger_details.get("patch_id") != patch_id
            or ledger_details.get("pin_generation") != pin_gen
            or ledger_details.get("patch_epoch") != p_epoch
            or ledger_details.get("issued_at_ms") != issued_at_ms
            or ledger_details.get("files_merkle_root") != f_root
            or ledger_details.get("manifest_sha256") != m_sha
            or ledger_details.get("session_id") != doc.get("session_id")
            or ledger_details.get("expected_tool_name") != doc.get("expected_tool_name")
            or ledger_details.get("touched_paths") != doc.get("touched_paths")
        ):
            raise CodePatchProofError("Code-patch proof details do not match anchored ledger payload.")

        seq_int = int(audit_seq)
        with self._lock:
            now_ms = self._monotonic_now_ms_locked()
            if enforce_live_revocation_and_policy:
                if int(issued_at_ms) > now_ms or (now_ms - int(issued_at_ms)) > self._max_proof_age_ms:
                    raise CodePatchProofError("Code-patch proof has expired or carries future timestamp.")
                if int(p_epoch) < self._min_valid_patch_epoch:
                    raise CodePatchProofError("Code-patch proof invalidated by patch_epoch rotation.")
                slot = self._pinned_patches.get(expected_tenant_id, {}).get(patch_id)
                if (
                    slot is None
                    or slot.revoked
                    or slot.pin_generation != int(pin_gen)
                    or not hmac.compare_digest(slot.manifest_sha256, str(m_sha))
                    or self._identity.is_agent_revoked(slot.builder_raw_id)
                    or self._identity.is_agent_revoked(slot.verifier_raw_id)
                    or self._identity.is_agent_revoked(slot.redteam_raw_id)
                ):
                    raise CodePatchProofError(
                        f"Patch '{patch_id}' or one of its BFT signers was revoked/rotated after proof issuance!"
                    )
                self._enforce_live_patch_policy_locked(
                    tenant_id=expected_tenant_id,
                    manifest=slot.manifest,
                    shamir_unlocked=slot.shamir_unlocked,
                    error_cls=CodePatchProofError,
                )

            t_consumed = self._consumed_proof_seqs_by_tenant.get(expected_tenant_id)
            t_watermark = self._evicted_proof_seq_watermark_by_tenant.get(expected_tenant_id, 0)
            if seq_int <= t_watermark or (t_consumed is not None and seq_int in t_consumed):
                raise CodePatchProofError("Replay blocked: code-patch confinement proof already consumed.")
            if consume_once:
                if t_consumed is None:
                    if len(self._consumed_proof_seqs_by_tenant) >= MAX_TRACKED_TENANTS:
                        raise CodePatchProofError("Maximum tracked tenants reached.")
                    t_consumed = {}
                    self._consumed_proof_seqs_by_tenant[expected_tenant_id] = t_consumed
                if len(t_consumed) >= 8_192:
                    evicted_seq = min(t_consumed)
                    del t_consumed[evicted_seq]
                    if evicted_seq > t_watermark:
                        self._evicted_proof_seq_watermark_by_tenant[expected_tenant_id] = evicted_seq
                t_consumed[seq_int] = now_ms

        return MappingProxyType(dict(doc))


__all__ = [
    "CODE_PATCH_POLICY_RELAX_ACTION",
    "CODE_PATCH_PROOF_PURPOSE",
    "CODE_PATCH_PROTECTED_UNLOCK_ACTION",
    "CodeFileDiffSpec",
    "CodePatchConfinementError",
    "CodePatchConfinementPolicy",
    "CodePatchPinChallenge",
    "CodePatchProofError",
    "CodePatchQuorumError",
    "CryptographicCodePatchConfinementGuard",
    "DEFAULT_PROTECTED_PREFIXES",
    "DangerousAstBackdoorError",
    "PatchFileMerkleOpening",
    "PinnedCodePatchRecord",
    "ProtectedSurfaceMutationError",
    "SealedCodePatchManifest",
    "VerifiedCodePatchProofOutcome",
    "verify_patch_file_merkle_inclusion",
]
