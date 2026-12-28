#!/usr/bin/env python3
"""Mechanical Proof-Bundle CI Gate (Anti-Hallucination & Competence Amplification).

Validates a structured `PROOF_BUNDLE.json` manifest and cross-verifies every
claimed invariant and adversarial test reference against the actual Python AST
under `tests/` — preventing rubber-stamped code dumps, hallucinated test names,
path-traversal/symlink/hardlink escapes, skipped/unexecuted test spoofing, and
hollow placeholder tests.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import json
from pathlib import Path
import sys


ALLOWED_FAIL_MODES = {"FAIL_CLOSED", "DETERMINISTIC_FALLBACK"}
PLACEHOLDER_TOKENS = {"todo", "tbd", "fixme", "n/a", "none"}


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_meaningful_text(value: object, *, min_len: int = 20) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if len(stripped) < min_len:
        return False
    if stripped.lower() in PLACEHOLDER_TOKENS:
        return False
    return True


def _is_safe_repo_relative_path(raw_path: str) -> bool:
    p = Path(raw_path)
    if p.is_absolute() or not p.parts:
        return False
    return ".." not in p.parts


@dataclass(frozen=True)
class BundleViolation:
    field: str
    detail: str


def _decorator_name(dec: ast.expr) -> tuple[str, list[ast.expr]]:
    target = dec.func if isinstance(dec, ast.Call) else dec
    args = dec.args if isinstance(dec, ast.Call) else []
    if isinstance(target, ast.Name):
        return target.id, args
    if isinstance(target, ast.Attribute):
        return target.attr, args
    return "", args


def _has_skip_decorator(decorators: list[ast.expr]) -> bool:
    for dec in decorators:
        name, args = _decorator_name(dec)
        if name == "skip":
            return True
        if name == "skipIf" and args and isinstance(args[0], ast.Constant) and bool(args[0].value) is True:
            return True
        if name == "skipUnless" and args and isinstance(args[0], ast.Constant) and bool(args[0].value) is False:
            return True
    return False


def _has_verification_logic(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Require at least one real function/method call or non-tautological `assert`."""
    for stmt in func_node.body:
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Call):
                return True
            if isinstance(sub, ast.Assert):
                # Reject trivial `assert True` / `assert 1` tautologies
                if not (isinstance(sub.test, ast.Constant) and bool(sub.test.value) is True):
                    return True
    return False


def _extract_base_names(cls_node: ast.ClassDef) -> list[str]:
    names: list[str] = []
    for base in cls_node.bases:
        if isinstance(base, ast.Name):
            names.append(base.id)
        elif isinstance(base, ast.Attribute):
            names.append(base.attr)
    return names


def _index_test_symbols(test_file: Path) -> set[str]:
    """Parse `test_file` AST and return runnable, non-skipped, non-hollow test symbols."""
    tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
    symbols: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            base_names = _extract_base_names(node)
            if not any(b.endswith("TestCase") for b in base_names):
                continue
            is_async_case = any(b.endswith("AsyncioTestCase") for b in base_names)
            for item in node.body:
                if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) or not item.name.startswith("test_"):
                    continue
                if isinstance(item, ast.AsyncFunctionDef) and not is_async_case:
                    continue
                if _has_skip_decorator(item.decorator_list):
                    continue
                if _has_verification_logic(item):
                    symbols.add(f"{node.name}.{item.name}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            if _has_skip_decorator(node.decorator_list):
                continue
            if _has_verification_logic(node):
                symbols.add(node.name)
    return symbols


def validate_proof_bundle(bundle_path: Path, repo_root: Path) -> list[BundleViolation]:
    violations: list[BundleViolation] = []
    resolved_root = repo_root.resolve()
    raw_tests_dir = resolved_root / "tests"
    resolved_tests_dir = raw_tests_dir.resolve()
    tests_dir_valid = (
        raw_tests_dir.exists()
        and not raw_tests_dir.is_symlink()
        and resolved_tests_dir.is_dir()
        and resolved_tests_dir.is_relative_to(resolved_root)
    )
    if not tests_dir_valid:
        violations.append(
            BundleViolation("tests_dir", "'tests/' must be a real directory strictly inside repo_root.")
        )

    if not bundle_path.is_file():
        return [BundleViolation("bundle_path", f"Proof bundle file not found: {bundle_path}")]

    try:
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [BundleViolation("json", f"Invalid JSON in proof bundle: {exc}")]

    if not isinstance(data, dict):
        return [BundleViolation("root", "Proof bundle root must be a JSON object.")]

    if data.get("schema_version") != "1.0":
        violations.append(BundleViolation("schema_version", "schema_version must equal '1.0'."))

    # 1. Blast-Radius Summary
    blast = data.get("blast_radius")
    if not isinstance(blast, dict):
        violations.append(BundleViolation("blast_radius", "blast_radius must be an object."))
    else:
        if not _is_meaningful_text(blast.get("summary"), min_len=30):
            violations.append(
                BundleViolation("blast_radius.summary", "summary must be a non-placeholder string (>= 30 chars).")
            )
        if blast.get("fail_mode") not in ALLOWED_FAIL_MODES:
            violations.append(
                BundleViolation(
                    "blast_radius.fail_mode",
                    f"fail_mode must be one of {sorted(ALLOWED_FAIL_MODES)}.",
                )
            )
        affected = blast.get("protected_modules")
        if (
            not isinstance(affected, list)
            or not affected
            or not all(isinstance(m, str) and bool(m.strip()) for m in affected)
        ):
            violations.append(
                BundleViolation(
                    "blast_radius.protected_modules",
                    "protected_modules must be a non-empty list of repository module paths.",
                )
            )
        else:
            for mod_rel in affected:
                if not _is_safe_repo_relative_path(mod_rel):
                    violations.append(
                        BundleViolation(
                            "blast_radius.protected_modules",
                            f"Module path must be repo-relative without '..': {mod_rel!r}",
                        )
                    )
                    continue
                candidate = (resolved_root / mod_rel).resolve()
                if not candidate.is_relative_to(resolved_root) or not candidate.is_file():
                    violations.append(
                        BundleViolation(
                            "blast_radius.protected_modules",
                            f"Referenced module does not exist inside repo_root: {mod_rel!r}",
                        )
                    )

    symbol_cache: dict[Path, set[str]] = {}

    def verify_test_refs(
        field_prefix: str,
        refs: object,
        inodes_accumulator: set[tuple[int, int]],
    ) -> None:
        if not isinstance(refs, list) or not refs:
            violations.append(
                BundleViolation(field_prefix, "verified_by_tests must be a non-empty list of 'path::Symbol' refs.")
            )
            return
        seen_refs: set[str] = set()
        for idx, ref in enumerate(refs):
            ref_field = f"{field_prefix}[{idx}]"
            if not isinstance(ref, str) or "::" not in ref:
                violations.append(
                    BundleViolation(ref_field, f"Test reference must use 'tests/file.py::Class.test_name' format: {ref!r}")
                )
                continue
            if ref in seen_refs:
                violations.append(
                    BundleViolation(ref_field, f"Duplicate test reference in verified_by_tests: {ref!r}")
                )
                continue
            seen_refs.add(ref)

            rel_file_str, symbol_name = ref.split("::", 1)
            if not rel_file_str or not symbol_name or not _is_safe_repo_relative_path(rel_file_str):
                violations.append(
                    BundleViolation(ref_field, f"Test path must be repo-relative without '..': {ref!r}")
                )
                continue

            if not tests_dir_valid:
                violations.append(BundleViolation(ref_field, "Cannot verify test reference: invalid tests/ directory."))
                continue

            raw_target = resolved_root / rel_file_str
            target_file = raw_target.resolve()
            if (
                raw_target.is_symlink()
                or not target_file.is_relative_to(resolved_tests_dir)
                or not target_file.is_relative_to(resolved_root)
                or target_file.suffix != ".py"
                or not target_file.is_file()
            ):
                violations.append(
                    BundleViolation(
                        ref_field,
                        f"Test file must be a regular '.py' file strictly inside '{resolved_tests_dir}': {rel_file_str!r}",
                    )
                )
                continue

            if target_file not in symbol_cache:
                try:
                    symbol_cache[target_file] = _index_test_symbols(target_file)
                except SyntaxError as exc:
                    violations.append(BundleViolation(ref_field, f"SyntaxError parsing {rel_file_str}: {exc}"))
                    continue

            if symbol_name not in symbol_cache[target_file]:
                violations.append(
                    BundleViolation(
                        ref_field,
                        f"Non-existent, skipped, non-TestCase, or hollow test symbol '{symbol_name}' in '{rel_file_str}'.",
                    )
                )
            else:
                st = target_file.stat()
                inodes_accumulator.add((st.st_dev, st.st_ino))

    # 2. Invariant Matrix
    invariant_inodes: set[tuple[int, int]] = set()
    invariants = data.get("invariants")
    if not isinstance(invariants, list) or not invariants:
        violations.append(BundleViolation("invariants", "invariants must be a non-empty list."))
    else:
        seen_ids: set[str] = set()
        for i, item in enumerate(invariants):
            prefix = f"invariants[{i}]"
            if not isinstance(item, dict):
                violations.append(BundleViolation(prefix, "Each invariant entry must be an object."))
                continue
            inv_id = item.get("id")
            if not isinstance(inv_id, str) or not inv_id.strip() or inv_id in seen_ids:
                violations.append(BundleViolation(f"{prefix}.id", "id must be a unique non-empty string."))
            else:
                seen_ids.add(inv_id)
            if not _is_meaningful_text(item.get("statement"), min_len=20):
                violations.append(
                    BundleViolation(f"{prefix}.statement", "statement must be a meaningful invariant (>= 20 chars).")
                )
            verify_test_refs(f"{prefix}.verified_by_tests", item.get("verified_by_tests"), invariant_inodes)

    # 3. Adversarial Red-Team Findings
    redteam_inodes: set[tuple[int, int]] = set()
    findings = data.get("adversarial_findings")
    if not isinstance(findings, list) or not findings:
        violations.append(BundleViolation("adversarial_findings", "adversarial_findings must be a non-empty list."))
    else:
        for i, item in enumerate(findings):
            prefix = f"adversarial_findings[{i}]"
            if not isinstance(item, dict):
                violations.append(BundleViolation(prefix, "Each adversarial finding must be an object."))
                continue
            if not _is_meaningful_text(item.get("attack_vector"), min_len=15):
                violations.append(
                    BundleViolation(f"{prefix}.attack_vector", "attack_vector must be >= 15 chars.")
                )
            if not _is_meaningful_text(item.get("mitigation"), min_len=20):
                violations.append(
                    BundleViolation(f"{prefix}.mitigation", "mitigation must be >= 20 chars.")
                )
            verify_test_refs(f"{prefix}.verified_by_tests", item.get("verified_by_tests"), redteam_inodes)

    # Enforce strict Separation of Powers: zero shared files/inodes between Verifier and Red-Team suites
    if invariant_inodes and redteam_inodes and not invariant_inodes.isdisjoint(redteam_inodes):
        violations.append(
            BundleViolation(
                "separation_of_powers",
                "Invariants and adversarial_findings must be verified by strictly disjoint test files/inodes.",
            )
        )

    # 4. 60-Second Rollback Plan
    rollback = data.get("rollback_plan")
    if not isinstance(rollback, dict):
        violations.append(BundleViolation("rollback_plan", "rollback_plan must be an object."))
    else:
        max_sec = rollback.get("max_recovery_seconds")
        if not _is_strict_int(max_sec) or max_sec <= 0 or max_sec > 60:
            violations.append(
                BundleViolation(
                    "rollback_plan.max_recovery_seconds",
                    "max_recovery_seconds must be an integer between 1 and 60.",
                )
            )
        commands = rollback.get("commands")
        if (
            not isinstance(commands, list)
            or not commands
            or not all(isinstance(c, str) and len(c.strip()) >= 5 for c in commands)
        ):
            violations.append(
                BundleViolation(
                    "rollback_plan.commands",
                    "commands must be a non-empty list of concrete rollback/kill-switch commands.",
                )
            )

    return violations


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print("Usage: proof_bundle_gate.py <PROOF_BUNDLE.json> [<repo_root>]", file=sys.stderr)
        return 2

    bundle_path = Path(argv[1])
    repo_root = Path(argv[2]) if len(argv) == 3 else bundle_path.resolve().parent
    violations = validate_proof_bundle(bundle_path, repo_root)
    if violations:
        for v in violations:
            print(f"[BLOCKED] {bundle_path} [{v.field}] {v.detail}", file=sys.stderr)
        return 1

    print(f"[PASS] Proof bundle '{bundle_path}' verified against live AST test symbols.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
