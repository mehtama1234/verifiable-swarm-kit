#!/usr/bin/env python3
"""Drop-In Verifiable Swarm Project Scaffolder & Commit-Zero Gate Verifier.

Bootstraps a brand-new zero-dependency Python 3.12 repository born compliant
with the North Star Verifiable Swarm Engineering standard from commit zero:
- Validates `--project-name` (`^[a-z][a-z0-9_-]{1,47}$`, blocking Python
  keywords and reserved stdlib/project collisions) and refuses any target path
  with symlinked ancestors, dangling symlinks, or pre-existing files.
- Installs standalone `scripts/policy_gate.py`, `scripts/supply_chain_gate.py`,
  `scripts/proof_bundle_gate.py`, and `scripts/drift_gate.py`, plus `AGENTS.md`,
  hardened `.github/workflows/verify.yml`, `PROOF_BUNDLE.json`, a fail-closed
  micro-dollar `src/<pkg>/budget_guard.py`, and disjoint Invariant Verifier &
  Adversarial Red-Team suites (`tests/test_invariants.py`, `tests/test_redteam.py`).
- Writes every file exclusively via `O_WRONLY | O_CREAT | O_EXCL` (`O_NOFOLLOW`)
  and mechanically verifies all four deterministic gates + live `unittest` execution.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import keyword
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from scripts.supply_chain_gate import scan_supply_chain


_PROJECT_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
_STDLIB_MODULE_NAMES_LOWER = frozenset(
    m.lower() for m in getattr(sys, "stdlib_module_names", frozenset())
)
_RESERVED_PACKAGE_SLUGS = (
    _STDLIB_MODULE_NAMES_LOWER
    | frozenset(
        {
            "scripts",
            "src",
            "test",
            "tests",
        }
    )
)


class ScaffoldError(RuntimeError):
    """Raised when project scaffolding or commit-zero verification fails."""


def _validate_project_name(project_name: object) -> tuple[str, str]:
    """Validate `project_name` and return `(project_name, python_package_slug)`."""
    if not isinstance(project_name, str) or not _PROJECT_NAME_RE.match(project_name):
        raise ScaffoldError(
            "project_name must match ^[a-z][a-z0-9_-]{1,47}$ (lowercase ASCII slug)."
        )
    pkg_slug = project_name.replace("-", "_")
    if (
        not pkg_slug.isidentifier()
        or keyword.iskeyword(pkg_slug)
        or pkg_slug.lower() in _RESERVED_PACKAGE_SLUGS
    ):
        raise ScaffoldError(f"project_name '{project_name}' collides with a Python keyword or stdlib/reserved module.")
    return project_name, pkg_slug


def _check_no_symlink_ancestors(path: Path, label: str) -> Path:
    raw = Path(path)
    cur = raw if raw.is_absolute() else (Path.cwd() / raw)
    chain: list[Path] = [cur]
    parent = cur.parent
    while parent != parent.parent:
        chain.append(parent)
        parent = parent.parent
    for candidate in reversed(chain):
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ScaffoldError(f"Refusing {label} traversing symlink: {candidate}")
    return cur


def _read_regular_template_script(template_root: Path, rel_script: str) -> bytes:
    safe_tpl_root = _check_no_symlink_ancestors(template_root, "template_root").resolve()
    script_path = _check_no_symlink_ancestors(safe_tpl_root / rel_script, rel_script)
    try:
        st = os.lstat(script_path)
    except FileNotFoundError as exc:
        raise ScaffoldError(f"Required gate script missing from template_root: {rel_script}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ScaffoldError(f"Template gate script is a symlink or non-regular file: {script_path}")
    return script_path.read_bytes()


def _write_exclusive(dest_root: Path, rel_posix: str, content: bytes, *, executable: bool = False) -> None:
    out_path = dest_root / rel_posix
    if not out_path.resolve().is_relative_to(dest_root):
        raise ScaffoldError(f"Refusing path escape outside target_dir: {rel_posix}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    # Re-verify created parent directories contain no symlinks
    _check_no_symlink_ancestors(out_path.parent, f"parent of {rel_posix}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    mode = 0o755 if executable else 0o644
    try:
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, mode)
    except OSError as exc:
        raise ScaffoldError(f"Exclusive file creation failed for '{rel_posix}': {exc}") from exc
    try:
        os.write(fd, content)
    finally:
        os.close(fd)


def _render_standalone_drift_gate() -> str:
    return '''#!/usr/bin/env python3
"""Standalone Architectural Drift Gate blocking untracked modules, symlinks, and __pycache__ backdoors."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import sys


def check_drift(repo_root: Path, bundle_path: Path) -> list[str]:
    data = json.loads(bundle_path.read_text(encoding="utf-8"))
    tracked = set(data.get("blast_radius", {}).get("protected_modules", []))
    untracked: list[str] = []
    for folder in ("src", "scripts"):
        base = repo_root / folder
        try:
            base_st = os.lstat(base)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(base_st.st_mode):
            untracked.append(f"SYMLINK_DIR:{folder}")
            continue
        for cur, dirs, files in os.walk(base, followlinks=False):
            cur_p = Path(cur)
            kept_dirs: list[str] = []
            for d in sorted(dirs):
                d_path = cur_p / d
                d_st = os.lstat(d_path)
                if stat.S_ISLNK(d_st.st_mode):
                    untracked.append(f"SYMLINK_DIR:{d_path.relative_to(repo_root).as_posix()}")
                    continue
                if d == "__pycache__":
                    for pyc_root, pyc_dirs, pyc_files in os.walk(d_path, followlinks=False):
                        p_root = Path(pyc_root)
                        for pd in sorted(pyc_dirs):
                            pd_path = p_root / pd
                            if stat.S_ISLNK(os.lstat(pd_path).st_mode):
                                untracked.append(f"SYMLINK_DIR:{pd_path.relative_to(repo_root).as_posix()}")
                        for pf in sorted(pyc_files):
                            pf_path = p_root / pf
                            pf_st = os.lstat(pf_path)
                            if stat.S_ISLNK(pf_st.st_mode) or not pf.endswith(".pyc"):
                                untracked.append(f"PYCACHE_ROGUE:{pf_path.relative_to(repo_root).as_posix()}")
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs

            for fname in sorted(files):
                fpath = cur_p / fname
                st = os.lstat(fpath)
                if stat.S_ISLNK(st.st_mode):
                    untracked.append(f"SYMLINK:{fpath.relative_to(repo_root).as_posix()}")
                elif fname.endswith(".py") and fname != "__init__.py":
                    rel = fpath.relative_to(repo_root).as_posix()
                    if rel not in tracked:
                        untracked.append(rel)
    return sorted(untracked)


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path.cwd().resolve()
    bundle = root / "PROOF_BUNDLE.json"
    drift = check_drift(root, bundle)
    if drift:
        print(f"[BLOCKED] Untracked module drift: {drift}", file=sys.stderr)
        return 1
    print("[PASS] Zero untracked module drift.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _render_budget_guard_module() -> str:
    return '''"""Atomic Denial-of-Wallet Micro-Dollar Budget Guard (Commit-Zero Protected Surface)."""

from __future__ import annotations

import threading


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class SpendLimitExceededError(PermissionError):
    """Raised when a tenant micro-dollar reservation exceeds its configured cap."""


class AtomicBudgetGuard:
    """Thread-safe integer micro-dollar pre-reservation circuit breaker."""

    def __init__(self, *, max_tenant_micros: int) -> None:
        if not _is_strict_int(max_tenant_micros) or max_tenant_micros <= 0:
            raise ValueError("max_tenant_micros must be a positive integer.")
        self._cap = max_tenant_micros
        self._lock = threading.Lock()
        self._spent: dict[str, int] = {}
        self._killed: set[str] = set()

    def trip_kill_switch(self, tenant_id: str) -> None:
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("tenant_id must be a non-empty string.")
        with self._lock:
            self._killed.add(tenant_id)

    def reserve_micros(self, *, tenant_id: str, cost_micros: int) -> int:
        if not isinstance(tenant_id, str) or not tenant_id:
            raise ValueError("tenant_id must be a non-empty string.")
        if not _is_strict_int(cost_micros) or cost_micros <= 0:
            raise ValueError("cost_micros must be a positive strict integer.")
        with self._lock:
            if tenant_id in self._killed:
                raise SpendLimitExceededError(f"Kill-switch active for '{tenant_id}'.")
            current = self._spent.get(tenant_id, 0)
            if current + cost_micros > self._cap:
                raise SpendLimitExceededError(
                    f"Budget cap ({self._cap}) exceeded for '{tenant_id}'."
                )
            updated = current + cost_micros
            self._spent[tenant_id] = updated
            return self._cap - updated
'''


def _render_invariants_test(pkg_slug: str) -> str:
    return f'''"""Independent Formal Invariant Suite for `{pkg_slug}`."""

from __future__ import annotations

import unittest

from src.{pkg_slug}.budget_guard import AtomicBudgetGuard, SpendLimitExceededError


class TestAtomicBudgetGuardInvariants(unittest.TestCase):
    """Formal micro-dollar spend cap and tenant isolation invariants."""

    def test_exact_micro_dollar_cap_and_tenant_isolation(self) -> None:
        guard = AtomicBudgetGuard(max_tenant_micros=1_000)
        rem1 = guard.reserve_micros(tenant_id="tenant-a", cost_micros=600)
        self.assertEqual(rem1, 400)
        rem2 = guard.reserve_micros(tenant_id="tenant-a", cost_micros=400)
        self.assertEqual(rem2, 0)

        with self.assertRaises(SpendLimitExceededError):
            guard.reserve_micros(tenant_id="tenant-a", cost_micros=1)

        # Healthy tenant-b remains unaffected
        self.assertEqual(guard.reserve_micros(tenant_id="tenant-b", cost_micros=250), 750)


if __name__ == "__main__":
    unittest.main()
'''


def _render_redteam_test(pkg_slug: str) -> str:
    return f'''"""Adversarial Red-Team Suite for `{pkg_slug}`."""

from __future__ import annotations

import threading
import unittest

from src.{pkg_slug}.budget_guard import AtomicBudgetGuard, SpendLimitExceededError


class RedTeamAtomicBudgetGuardTests(unittest.TestCase):
    """TOCTOU 32-thread burst, bool/negative type confusion, and kill-switch containment."""

    def test_32_thread_toctou_burst_never_exceeds_cap(self) -> None:
        guard = AtomicBudgetGuard(max_tenant_micros=1_000)
        barrier = threading.Barrier(32)
        admitted = 0
        lock = threading.Lock()

        def worker() -> None:
            nonlocal admitted
            barrier.wait(timeout=5.0)
            try:
                guard.reserve_micros(tenant_id="t-burst", cost_micros=100)
                with lock:
                    admitted += 1
            except SpendLimitExceededError:
                pass

        threads = [threading.Thread(target=worker) for _ in range(32)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(admitted, 10)

    def test_rejects_bool_negative_zero_and_enforces_kill_switch(self) -> None:
        guard = AtomicBudgetGuard(max_tenant_micros=500)
        for bad_cost in (True, False, 0, -100, 1.5):
            with self.assertRaises(ValueError):
                guard.reserve_micros(tenant_id="t1", cost_micros=bad_cost)  # type: ignore[arg-type]

        guard.trip_kill_switch("t1")
        with self.assertRaises(SpendLimitExceededError):
            guard.reserve_micros(tenant_id="t1", cost_micros=1)


if __name__ == "__main__":
    unittest.main()
'''


def _render_verify_workflow() -> str:
    return """name: Verify Invariants & Red-Team Gates

on:
  push:
    branches: ["**"]
  pull_request:
    branches: ["main"]

permissions:
  contents: read

jobs:
  verify:
    name: Deterministic AST, Supply-Chain, Proof-Bundle, Drift & Adversarial Gates
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Run deterministic AST policy gate
        run: python3 scripts/policy_gate.py src scripts tests

      - name: Run supply-chain & workflow hardening gate
        run: python3 scripts/supply_chain_gate.py .

      - name: Run mechanical Proof-Bundle AST verification gate
        run: python3 scripts/proof_bundle_gate.py PROOF_BUNDLE.json .

      - name: Run architectural module drift gate
        run: python3 scripts/drift_gate.py .

      - name: Run Invariant Verifier & Adversarial Red-Team suites
        run: python3 -m unittest discover -s tests -v
"""


def _render_agents_md(project_name: str, pkg_slug: str) -> str:
    return f"""# AGENTS.md — `{project_name}` Verifiable Swarm Engineering Rules

> **North Star:** Never let your speed of *generating* software outpace your ability to *prove how it fails*.

1. **No Custom Crypto or Unmediated Side Effects:** Use standard library / vetted primitives (`hmac.compare_digest`, `secrets`, RFC 5869 HKDF) and enforce `AtomicBudgetGuard` (`src/{pkg_slug}/budget_guard.py`) on every metered operation.
2. **Parallel Separation of Powers:** Never merge feature code tested only by the agent that wrote it; maintain disjoint `tests/test_invariants.py` (Independent Verifier) and `tests/test_redteam.py` (Adversarial Red-Team) suites.
3. **Mandatory Commit-Zero Gates:** Every module under `src/` and `scripts/` must be listed in `PROOF_BUNDLE.json` and pass `policy_gate.py`, `supply_chain_gate.py`, `proof_bundle_gate.py`, `drift_gate.py`, and `python3 -m unittest discover -s tests -v`.
"""


def scaffold_verifiable_project(
    *,
    target_dir: Path,
    project_name: str,
    template_root: Path = REPO_ROOT,
) -> Path:
    """Scaffold a new zero-dependency verifiable project into an empty or new `target_dir`."""
    clean_name, pkg_slug = _validate_project_name(project_name)
    safe_target = _check_no_symlink_ancestors(target_dir, "target_dir")

    if safe_target.exists():
        st = os.lstat(safe_target)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ScaffoldError(f"target_dir exists and is not a regular directory: {safe_target}")
        if any(safe_target.iterdir()):
            raise ScaffoldError(f"target_dir must be empty before scaffolding: {safe_target}")
    else:
        safe_target.mkdir(parents=True, exist_ok=False)

    resolved_target = _check_no_symlink_ancestors(safe_target, "target_dir").resolve()

    policy_gate_bytes = _read_regular_template_script(template_root, "scripts/policy_gate.py")
    supply_gate_bytes = _read_regular_template_script(template_root, "scripts/supply_chain_gate.py")
    proof_gate_bytes = _read_regular_template_script(template_root, "scripts/proof_bundle_gate.py")

    proof_bundle_doc = {
        "schema_version": "1.0",
        "blast_radius": {
            "summary": (
                f"Commit-zero Zero-Trust Verifiable Swarm skeleton for {clean_name}: "
                f"AtomicBudgetGuard (src/{pkg_slug}/budget_guard.py) plus deterministic AST, "
                f"Supply-Chain, Proof-Bundle, and Drift CI gates."
            ),
            "fail_mode": "FAIL_CLOSED",
            "protected_modules": [
                f"src/{pkg_slug}/budget_guard.py",
                "scripts/policy_gate.py",
                "scripts/supply_chain_gate.py",
                "scripts/proof_bundle_gate.py",
                "scripts/drift_gate.py",
            ],
        },
        "invariants": [
            {
                "id": "INV-BUDGET-01",
                "statement": "AtomicBudgetGuard enforces exact integer micro-dollar spend caps and strict tenant isolation.",
                "verified_by_tests": [
                    "tests/test_invariants.py::TestAtomicBudgetGuardInvariants.test_exact_micro_dollar_cap_and_tenant_isolation"
                ],
            }
        ],
        "adversarial_findings": [
            {
                "attack_vector": "32-thread TOCTOU concurrent budget burst, bool/float cost type confusion, and post-kill-switch spend attempts",
                "mitigation": "Atomic mutex pre-reservation, strict non-boolean positive integer validation, and per-tenant kill-switch check.",
                "verified_by_tests": [
                    "tests/test_redteam.py::RedTeamAtomicBudgetGuardTests.test_32_thread_toctou_burst_never_exceeds_cap",
                    "tests/test_redteam.py::RedTeamAtomicBudgetGuardTests.test_rejects_bool_negative_zero_and_enforces_kill_switch",
                ],
            }
        ],
        "rollback_plan": {
            "max_recovery_seconds": 30,
            "commands": [
                "guard.trip_kill_switch(tenant_id)",
                "git revert --no-edit HEAD",
            ],
        },
    }

    _write_exclusive(resolved_target, ".gitignore", b"__pycache__/\n*.py[cod]\n")
    _write_exclusive(resolved_target, "AGENTS.md", _render_agents_md(clean_name, pkg_slug).encode("utf-8"))
    _write_exclusive(
        resolved_target,
        "PROOF_BUNDLE.json",
        (json.dumps(proof_bundle_doc, indent=2, sort_keys=False) + "\n").encode("utf-8"),
    )
    _write_exclusive(resolved_target, ".github/workflows/verify.yml", _render_verify_workflow().encode("utf-8"))
    _write_exclusive(resolved_target, "src/__init__.py", b"")
    _write_exclusive(resolved_target, f"src/{pkg_slug}/__init__.py", b"")
    _write_exclusive(
        resolved_target,
        f"src/{pkg_slug}/budget_guard.py",
        _render_budget_guard_module().encode("utf-8"),
    )
    _write_exclusive(resolved_target, "scripts/policy_gate.py", policy_gate_bytes, executable=True)
    _write_exclusive(resolved_target, "scripts/supply_chain_gate.py", supply_gate_bytes, executable=True)
    _write_exclusive(resolved_target, "scripts/proof_bundle_gate.py", proof_gate_bytes, executable=True)
    _write_exclusive(
        resolved_target,
        "scripts/drift_gate.py",
        _render_standalone_drift_gate().encode("utf-8"),
        executable=True,
    )
    _write_exclusive(resolved_target, "tests/__init__.py", b"")
    _write_exclusive(
        resolved_target,
        "tests/test_invariants.py",
        _render_invariants_test(pkg_slug).encode("utf-8"),
    )
    _write_exclusive(
        resolved_target,
        "tests/test_redteam.py",
        _render_redteam_test(pkg_slug).encode("utf-8"),
    )
    return resolved_target


def verify_scaffolded_project(project_root: Path) -> dict[str, object]:
    """Run all 4 deterministic gates and live unittest suite against a scaffolded project."""
    safe_root = _check_no_symlink_ancestors(project_root, "project_root").resolve()
    bundle_path = _check_no_symlink_ancestors(safe_root / "PROOF_BUNDLE.json", "PROOF_BUNDLE.json").resolve()
    if not bundle_path.is_file():
        raise ScaffoldError("Scaffolded project is missing PROOF_BUNDLE.json.")

    ast_v = scan_paths([safe_root / "src", safe_root / "scripts", safe_root / "tests"])
    if ast_v:
        raise ScaffoldError(f"AST policy gate failed in scaffolded project: {ast_v[0]}")

    sc_v = scan_supply_chain(safe_root)
    if sc_v:
        raise ScaffoldError(f"Supply-chain gate failed in scaffolded project: {sc_v[0]}")

    pb_v = validate_proof_bundle(bundle_path, safe_root)
    if pb_v:
        raise ScaffoldError(f"Proof-Bundle gate failed in scaffolded project: {pb_v[0]}")

    drift = detect_untracked_module_drift(safe_root, bundle_path)
    if drift:
        raise ScaffoldError(f"Untracked module drift in scaffolded project: {drift}")

    scrubbed_env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=str(safe_root),
        env=scrubbed_env,
        shell=False,
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise ScaffoldError(f"Scaffolded unittest suite failed:\n{proc.stdout}\n{proc.stderr}")

    return {
        "project_root": str(safe_root),
        "protected_modules": len(json.loads(bundle_path.read_text(encoding="utf-8"))["blast_radius"]["protected_modules"]),
        "unittest_returncode": proc.returncode,
    }


def run_scaffolder_self_test(*, template_root: Path = REPO_ROOT) -> dict[str, object]:
    """Scaffold a temporary project and prove it passes every North Star gate from commit zero."""
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "sample-verifiable-service"
        created = scaffold_verifiable_project(
            target_dir=dest,
            project_name="sample-verifiable-service",
            template_root=template_root,
        )
        return verify_scaffolded_project(created)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scaffold a North Star Verifiable Swarm project.")
    parser.add_argument("--self-test", action="store_true", help="Scaffold & verify a temporary commit-zero project.")
    parser.add_argument("--target", help="Target directory for new verifiable project.")
    parser.add_argument("--project-name", default="verifiable-service", help="Lowercase project slug.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.self_test:
            summary = run_scaffolder_self_test(template_root=REPO_ROOT)
            print(
                f"[PASS] Commit-zero verifiable project scaffolder self-test clean "
                f"(protected_modules={summary['protected_modules']}, tests_rc={summary['unittest_returncode']})."
            )
            return 0

        if not args.target:
            print("[USAGE_ERROR] Provide --target <dir> (or --self-test).", file=sys.stderr)
            return 2

        created = scaffold_verifiable_project(
            target_dir=Path(str(args.target)),
            project_name=str(args.project_name),
            template_root=REPO_ROOT,
        )
        verify_scaffolded_project(created)
        print(f"[PASS] Scaffolded and verified '{args.project_name}' at '{created}'.")
        return 0
    except ScaffoldError as exc:
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
