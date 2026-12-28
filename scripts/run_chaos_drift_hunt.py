#!/usr/bin/env python3
"""Continuous Architectural Drift & Multi-Seed Chaos Hunting CLI.

Designed for both PR gates and scheduled nightly/background CI jobs to catch
long-term system entropy, unverified module drift, and latent cross-module bugs:
1. Architectural Drift Check: Every non-`__init__.py` Python module under `src/`
   and `scripts/` MUST be regular non-symlinked files explicitly covered by
   canonical repo-relative POSIX paths in `PROOF_BUNDLE.json` ->
   `blast_radius.protected_modules`.
2. Deterministic AST Policy Gate (`scripts/policy_gate.py`).
3. Mechanical Proof-Bundle AST Gate (`scripts/proof_bundle_gate.py`).
4. Multi-Seed End-to-End Chaos & Fault-Injection Campaign (`ChaosCampaignRunner`).
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import sys
import time

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from src.resilience.chaos_fuzzer import ChaosCampaignReport, ChaosCampaignRunner


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_canonical_rel_posix_path(raw: str) -> bool:
    if not raw or raw != raw.strip() or raw.startswith(("/", "./")) or "\\" in raw:
        return False
    norm = PurePosixPath(raw)
    if ".." in norm.parts or "." in norm.parts:
        return False
    return norm.as_posix() == raw


def detect_untracked_module_drift(repo_root: Path, bundle_path: Path) -> list[str]:
    """Return any untracked, symlinked, or non-canonically declared `.py` modules in `src/` or `scripts/`."""
    resolved_root = repo_root.resolve()
    if not bundle_path.is_file():
        return [f"Missing proof bundle: {bundle_path}"]

    try:
        data = json.loads(bundle_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Unparseable proof bundle JSON: {exc}"]

    if not isinstance(data, dict):
        return ["Proof bundle root is not a JSON object."]
    blast = data.get("blast_radius")
    raw_modules = blast.get("protected_modules") if isinstance(blast, dict) else None
    if not isinstance(raw_modules, list):
        return ["blast_radius.protected_modules is missing or not a list."]

    drift_issues: list[str] = []
    declared: set[str] = set()
    for item in raw_modules:
        if not isinstance(item, str) or not _is_canonical_rel_posix_path(item):
            drift_issues.append(f"Non-canonical protected_modules entry in PROOF_BUNDLE.json: {item!r}")
        else:
            declared.add(item)

    for subdir in ("src", "scripts"):
        target_dir = resolved_root / subdir
        if not target_dir.exists():
            continue
        if target_dir.is_symlink():
            drift_issues.append(f"Symlinked top-level directory forbidden: {subdir}")
            continue
        if not target_dir.is_dir():
            continue

        for cur_root_str, dirnames, filenames in os.walk(target_dir, followlinks=False):
            cur_root = Path(cur_root_str)
            dirnames.sort()
            kept_dirs: list[str] = []
            for dname in dirnames:
                dpath = cur_root / dname
                if dpath.is_symlink():
                    rel_d = dpath.relative_to(resolved_root).as_posix()
                    drift_issues.append(f"Symlinked directory forbidden under {subdir}/: {rel_d}")
                else:
                    kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                fpath = cur_root / fname
                lexical_rel = fpath.relative_to(resolved_root).as_posix()
                if fpath.is_symlink():
                    drift_issues.append(f"Symlinked Python module forbidden: {lexical_rel}")
                    continue
                if fname == "__init__.py":
                    continue
                try:
                    resolved_file = fpath.resolve()
                    if not resolved_file.is_relative_to(resolved_root):
                        drift_issues.append(f"Module resolves outside repo_root: {lexical_rel}")
                        continue
                except Exception:
                    drift_issues.append(f"Unresolvable module path: {lexical_rel}")
                    continue

                if lexical_rel not in declared:
                    drift_issues.append(lexical_rel)

    return drift_issues


def parse_seeds(raw_seeds: str, *, include_daily_seed: bool = False) -> list[int]:
    if not isinstance(raw_seeds, str):
        raise ValueError("raw_seeds must be a comma-separated string.")
    parts = [p.strip() for p in raw_seeds.split(",") if p.strip()]
    if not parts:
        raise ValueError("At least one integer seed is required.")
    seeds: list[int] = []
    for p in parts:
        val = int(p)
        if val < 0:
            raise ValueError(f"Seed must be non-negative: {val}")
        if val not in seeds:
            seeds.append(val)
    if include_daily_seed:
        daily = int(time.time() // 86_400)
        if daily not in seeds:
            seeds.append(daily)
    return seeds


def run_hunt(
    *,
    repo_root: Path,
    bundle_path: Path,
    seeds: list[int],
    steps_per_seed: int,
) -> tuple[list[str], list[ChaosCampaignReport]]:
    if not isinstance(seeds, list) or not seeds or not all(_is_strict_int(s) and s >= 0 for s in seeds):
        raise ValueError("seeds must be a non-empty list of non-negative integers.")
    if not _is_strict_int(steps_per_seed) or steps_per_seed <= 0 or steps_per_seed > 50_000:
        raise ValueError("steps_per_seed must be an integer between 1 and 50000.")

    errors: list[str] = []

    # 1. Architectural drift check
    untracked = detect_untracked_module_drift(repo_root, bundle_path)
    for mod in untracked:
        errors.append(f"[DRIFT] {mod}")

    # 2. Deterministic AST static security gate
    targets = [repo_root / d for d in ("src", "scripts", "tests") if (repo_root / d).exists()]
    for v in scan_paths(targets):
        errors.append(f"[AST_GATE] {v.path}:{v.line} [{v.rule}] {v.detail}")

    # 3. Mechanical Proof-Bundle AST verification gate
    for bv in validate_proof_bundle(bundle_path, repo_root):
        errors.append(f"[PROOF_BUNDLE] [{bv.field}] {bv.detail}")

    if errors:
        return errors, []

    # 4. Multi-seed Chaos & Fault-Injection Campaigns
    runner = ChaosCampaignRunner()
    reports: list[ChaosCampaignReport] = []
    for s in seeds:
        reports.append(runner.run_campaign(seed=s, steps=steps_per_seed))

    return errors, reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run architectural drift audit and multi-seed chaos campaigns.")
    parser.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root directory.")
    parser.add_argument("--bundle", default="PROOF_BUNDLE.json", help="Path to PROOF_BUNDLE.json (relative to repo-root or absolute).")
    parser.add_argument("--seeds", default="1,7,42,2026,9999", help="Comma-separated deterministic integer seeds.")
    parser.add_argument("--steps", type=int, default=200, help="Chaos steps per seed (1..50000).")
    parser.add_argument("--include-daily-seed", action="store_true", help="Append UTC epoch-day seed for scheduled CI drift hunts.")
    args = parser.parse_args(argv)

    try:
        seeds = parse_seeds(args.seeds, include_daily_seed=args.include_daily_seed)
        if args.steps <= 0 or args.steps > 50_000:
            raise ValueError("--steps must be between 1 and 50000.")
    except ValueError as exc:
        print(f"[USAGE_ERROR] {exc}", file=sys.stderr)
        return 2

    root = Path(args.repo_root).resolve()
    b_arg = Path(args.bundle)
    bundle_path = b_arg if b_arg.is_absolute() else (root / b_arg)

    try:
        errors, reports = run_hunt(
            repo_root=root,
            bundle_path=bundle_path,
            seeds=seeds,
            steps_per_seed=args.steps,
        )
    except Exception as exc:
        print(f"[CHAOS_FAILURE] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        return 1

    total_steps = sum(r.steps_executed for r in reports)
    total_blocked = sum(r.attacks_blocked for r in reports)
    total_audits = sum(r.audit_entries_verified for r in reports)
    print(
        f"[PASS] Drift & Chaos Hunt clean across {len(reports)} seed(s) "
        f"({total_steps} steps, {total_blocked} attacks blocked, {total_audits} audit records cryptographically verified)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
