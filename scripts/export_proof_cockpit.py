#!/usr/bin/env python3
r"""Deterministic XSS-Hardened Competence-Amplification Proof Cockpit Exporter.

Compiles a verified `PROOF_BUNDLE.json` + live `ChaosCampaignRunner` verification
metrics into a self-contained interactive HTML cockpit so human architects audit
blast radius, formal invariants, adversarial Red-Team mitigations, and <60s
rollback commands instead of rubber-stamping 20,000-line AI diffs.

Security invariants:
- Refuses to export if `policy_gate.scan_paths`, `validate_proof_bundle`, or
  `detect_untracked_module_drift` fails, or if `bundle_path` is a symlink/outside `repo_root`.
- Rejects live or dangling symlinked output files or symlinked output parent directories.
- Escapes `<`, `>`, `&`, U+2028, and U+2029 as `\uXXXX` inside embedded JSON so
  `</script>` or `<!--` payloads can NEVER break out of `<script>` tags (stored XSS guard),
  and renders dynamic fields strictly via DOM `textContent`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.policy_gate import scan_paths
from scripts.proof_bundle_gate import validate_proof_bundle
from scripts.run_chaos_drift_hunt import detect_untracked_module_drift
from src.resilience.chaos_fuzzer import ChaosCampaignRunner


class CockpitExportError(RuntimeError):
    """Raised when proof verification, AST gate, drift validation, or safe path checks fail."""


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def encode_html_safe_json(data: object) -> str:
    """Serialize `data` to JSON with `<`, `>`, `&`, U+2028, U+2029 escaped against `</script>` XSS."""
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _check_no_symlink_ancestors(target: Path, label: str) -> Path:
    probe = target if target.is_absolute() else (Path.cwd() / target)
    if probe.is_symlink():
        raise CockpitExportError(f"Refusing symlinked {label}: {target}")
    checked = Path(probe.anchor)
    for part in probe.parts[1:]:
        checked = checked / part
        if checked.is_symlink():
            raise CockpitExportError(f"Refusing {label} traversing symlinked path: {checked}")
    return probe


def _validate_safe_output_path(output_path: Path) -> Path:
    safe_probe = _check_no_symlink_ancestors(output_path, "output path")
    if safe_probe.exists() and safe_probe.is_dir():
        raise CockpitExportError(f"Output path is a directory, expected file: {output_path}")
    return safe_probe


def _validate_safe_bundle_path(repo_root: Path, bundle_path: Path) -> Path:
    safe_bundle = _check_no_symlink_ancestors(bundle_path, "proof bundle")
    resolved_root = repo_root.resolve()
    resolved_bundle = safe_bundle.resolve()
    if not resolved_bundle.is_relative_to(resolved_root) or not resolved_bundle.is_file():
        raise CockpitExportError(f"Proof bundle must be a regular file inside repo_root: {bundle_path}")
    return resolved_bundle


def build_cockpit_html(
    *,
    repo_root: Path,
    bundle_path: Path,
    chaos_seed: int = 42,
    chaos_steps: int = 150,
) -> str:
    if not isinstance(repo_root, Path) or not isinstance(bundle_path, Path):
        raise TypeError("repo_root and bundle_path must be Path instances.")
    if not _is_strict_int(chaos_seed) or chaos_seed < 0:
        raise ValueError("chaos_seed must be a non-negative integer.")
    if not _is_strict_int(chaos_steps) or chaos_steps <= 0 or chaos_steps > 10_000:
        raise ValueError("chaos_steps must be an integer between 1 and 10000.")

    resolved_root = repo_root.resolve()
    verified_bundle_path = _validate_safe_bundle_path(resolved_root, bundle_path)

    # 1. Deterministic AST Policy Gate across src/, scripts/, tests/
    ast_targets = [resolved_root / d for d in ("src", "scripts", "tests") if (resolved_root / d).exists()]
    ast_violations = scan_paths(ast_targets)
    if ast_violations:
        v0 = ast_violations[0]
        raise CockpitExportError(f"AST policy gate failed at {v0.path}:{v0.line} [{v0.rule}]: {v0.detail}")

    # 2. Proof-Bundle live AST verification gate
    bundle_violations = validate_proof_bundle(verified_bundle_path, resolved_root)
    if bundle_violations:
        first = bundle_violations[0]
        raise CockpitExportError(f"Proof bundle failed verification [{first.field}]: {first.detail}")

    # 3. Architectural untracked module drift check
    drift = detect_untracked_module_drift(resolved_root, verified_bundle_path)
    if drift:
        raise CockpitExportError(f"Untracked or invalid module drift detected: {drift[0]}")

    raw_bundle_bytes = verified_bundle_path.read_bytes()
    bundle_sha256 = hashlib.sha256(raw_bundle_bytes).hexdigest()
    bundle_doc = json.loads(raw_bundle_bytes.decode("utf-8"))

    chaos_report = ChaosCampaignRunner().run_campaign(seed=chaos_seed, steps=chaos_steps)

    cockpit_model = {
        "bundle": bundle_doc,
        "bundle_sha256": bundle_sha256,
        "chaos_telemetry": {
            "attacks_blocked": chaos_report.attacks_blocked,
            "audit_entries_verified": chaos_report.audit_entries_verified,
            "canaries_tripped": chaos_report.canaries_tripped,
            "faults_injected": chaos_report.faults_injected,
            "final_health_state": chaos_report.final_health_state.value,
            "key_rotations": chaos_report.key_rotations,
            "seed": chaos_report.seed,
            "steps_executed": chaos_report.steps_executed,
            "valid_calls_admitted": chaos_report.valid_calls_admitted,
        },
    }
    safe_json = encode_html_safe_json(cockpit_model)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>North Star Proof &amp; Blast-Radius Cockpit</title>
  <script src="https://www.gstatic.com/antigravity/web/dev/tailwindcss.min.js"></script>
</head>
<body class="bg-[var(--background)] text-[var(--foreground)] antialiased p-4 sm:p-6">
  <div class="max-w-5xl mx-auto space-y-4 min-w-0">
    <header class="bg-[var(--card)] border border-[var(--border)] rounded-lg p-4 space-y-2">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <h1 class="text-base sm:text-lg font-semibold">North Star Competence-Amplification Cockpit</h1>
        <span id="fail-mode-badge" class="text-xs font-mono px-2 py-1 rounded border border-[var(--border)] bg-[var(--secondary)] text-[var(--secondary-foreground)]"></span>
      </div>
      <p id="blast-summary" class="text-xs sm:text-sm text-[var(--muted-foreground)]"></p>
      <p id="bundle-digest" class="text-xs font-mono text-[var(--muted-foreground)] break-all"></p>
    </header>

    <section id="kpi-grid" class="grid grid-cols-2 sm:grid-cols-4 gap-3"></section>

    <div class="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] pb-2">
      <nav id="tabs" class="flex gap-2 overflow-x-auto whitespace-nowrap text-xs"></nav>
      <input id="filter-input" type="search" placeholder="Filter evidence..." class="text-xs px-2.5 py-1.5 rounded bg-[var(--card)] border border-[var(--border)] text-[var(--foreground)] placeholder-[var(--placeholder)] min-w-0 w-full sm:w-56" />
    </div>

    <main id="panel-root" class="space-y-3 min-w-0"></main>
  </div>

  <script id="cockpit-data" type="application/json">{safe_json}</script>
  <script>
    (function () {{
      "use strict";
      const model = JSON.parse(document.getElementById("cockpit-data").textContent);
      const bundle = model.bundle;
      const chaos = model.chaos_telemetry;

      function el(tag, cls, text) {{
        const node = document.createElement(tag);
        if (cls) node.className = cls;
        if (text !== undefined) node.textContent = String(text);
        return node;
      }}

      document.getElementById("fail-mode-badge").textContent = "FAIL MODE: " + bundle.blast_radius.fail_mode;
      document.getElementById("blast-summary").textContent = bundle.blast_radius.summary;
      document.getElementById("bundle-digest").textContent = "PROOF_BUNDLE SHA-256: " + model.bundle_sha256;

      const kpis = [
        ["Protected Modules", bundle.blast_radius.protected_modules.length],
        ["Formal Invariants", bundle.invariants.length],
        ["Red-Team Mitigations", bundle.adversarial_findings.length],
        ["Chaos Attacks Blocked", chaos.attacks_blocked + " / " + chaos.steps_executed + " steps"]
      ];
      const kpiGrid = document.getElementById("kpi-grid");
      kpis.forEach(function (pair) {{
        const card = el("div", "bg-[var(--card)] border border-[var(--border)] rounded-lg p-3");
        card.appendChild(el("div", "text-xs text-[var(--muted-foreground)]", pair[0]));
        card.appendChild(el("div", "text-sm sm:text-base font-semibold font-mono tabular-nums mt-1", pair[1]));
        kpiGrid.appendChild(card);
      }});

      const tabDefs = [
        ["invariants", "Formal Invariants (" + bundle.invariants.length + ")"],
        ["redteam", "Adversarial Mitigations (" + bundle.adversarial_findings.length + ")"],
        ["modules", "Protected Surfaces (" + bundle.blast_radius.protected_modules.length + ")"],
        ["rollback", "<=60s Rollback & Chaos Telemetry"]
      ];
      let activeTab = "invariants";
      let query = "";

      function renderTabs() {{
        const nav = document.getElementById("tabs");
        nav.replaceChildren();
        tabDefs.forEach(function (def) {{
          const active = def[0] === activeTab;
          const btn = el(
            "button",
            active
              ? "px-3 py-1.5 rounded font-medium bg-[var(--primary)] text-[var(--primary-foreground)]"
              : "px-3 py-1.5 rounded border border-[var(--border)] bg-[var(--card)] text-[var(--muted-foreground)]",
            def[1]
          );
          btn.type = "button";
          btn.addEventListener("click", function () {{
            activeTab = def[0];
            renderTabs();
            renderPanel();
          }});
          nav.appendChild(btn);
        }});
      }}

      function matchesQuery(text) {{
        return !query || String(text).toLowerCase().indexOf(query) !== -1;
      }}

      function renderPanel() {{
        const root = document.getElementById("panel-root");
        root.replaceChildren();

        if (activeTab === "invariants") {{
          bundle.invariants.forEach(function (inv) {{
            const blob = inv.id + " " + inv.statement + " " + inv.verified_by_tests.join(" ");
            if (!matchesQuery(blob)) return;
            const card = el("div", "bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-2");
            const top = el("div", "flex items-center justify-between gap-2");
            top.appendChild(el("span", "text-xs font-mono font-semibold text-[var(--primary)]", inv.id));
            top.appendChild(el("span", "text-xs font-mono text-[var(--success)]", inv.verified_by_tests.length + " AST-verified test(s)"));
            card.appendChild(top);
            card.appendChild(el("p", "text-xs sm:text-sm", inv.statement));
            const list = el("div", "space-y-1 pt-1 border-t border-[var(--border)]");
            inv.verified_by_tests.forEach(function (ref) {{
              list.appendChild(el("div", "text-xs font-mono text-[var(--muted-foreground)] break-all", "• " + ref));
            }});
            card.appendChild(list);
            root.appendChild(card);
          }});
        }} else if (activeTab === "redteam") {{
          bundle.adversarial_findings.forEach(function (finding, idx) {{
            const blob = finding.attack_vector + " " + finding.mitigation + " " + finding.verified_by_tests.join(" ");
            if (!matchesQuery(blob)) return;
            const card = el("div", "bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-2");
            card.appendChild(el("div", "text-xs font-mono font-semibold text-[var(--warning)]", "RED-TEAM VECTOR #" + (idx + 1)));
            card.appendChild(el("p", "text-xs sm:text-sm font-medium", finding.attack_vector));
            card.appendChild(el("p", "text-xs text-[var(--muted-foreground)]", "Mitigation: " + finding.mitigation));
            const list = el("div", "space-y-1 pt-1 border-t border-[var(--border)]");
            finding.verified_by_tests.forEach(function (ref) {{
              list.appendChild(el("div", "text-xs font-mono text-[var(--muted-foreground)] break-all", "• " + ref));
            }});
            card.appendChild(list);
            root.appendChild(card);
          }});
        }} else if (activeTab === "modules") {{
          const card = el("div", "bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-2");
          bundle.blast_radius.protected_modules.forEach(function (mod) {{
            if (!matchesQuery(mod)) return;
            const row = el("div", "flex items-center justify-between gap-2 py-1 border-b border-[var(--border)] last:border-b-0 text-xs font-mono");
            row.appendChild(el("span", "break-all", mod));
            row.appendChild(el("span", "text-[var(--success)] shrink-0", "TRACKED & GATED"));
            card.appendChild(row);
          }});
          root.appendChild(card);
        }} else {{
          const rb = el("div", "bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-2");
          rb.appendChild(el("div", "text-xs font-semibold", "Deterministic Rollback Plan (Max Recovery: " + bundle.rollback_plan.max_recovery_seconds + "s)"));
          bundle.rollback_plan.commands.forEach(function (cmd) {{
            rb.appendChild(el("pre", "text-xs font-mono p-2 rounded bg-[var(--background)] border border-[var(--border)] overflow-x-auto", cmd));
          }});
          root.appendChild(rb);

          const ch = el("div", "bg-[var(--card)] border border-[var(--border)] rounded-lg p-3.5 space-y-1.5 text-xs font-mono");
          ch.appendChild(el("div", "font-sans font-semibold text-xs pb-1", "Live Deterministic Chaos Telemetry (Seed " + chaos.seed + ")"));
          ch.appendChild(el("div", "", "Valid Calls Admitted: " + chaos.valid_calls_admitted));
          ch.appendChild(el("div", "", "Adversarial Attacks Blocked: " + chaos.attacks_blocked));
          ch.appendChild(el("div", "", "Faults Injected & Contained: " + chaos.faults_injected));
          ch.appendChild(el("div", "", "Canary Honey-Tokens Tripped & Isolated: " + chaos.canaries_tripped));
          ch.appendChild(el("div", "", "Zero-Downtime Key Rotations: " + chaos.key_rotations));
          ch.appendChild(el("div", "", "HMAC-SHA256 Audit Entries Verified: " + chaos.audit_entries_verified));
          ch.appendChild(el("div", "", "Final Self-Healing Health State: " + chaos.final_health_state));
          root.appendChild(ch);
        }}
      }}

      document.getElementById("filter-input").addEventListener("input", function (e) {{
        query = e.target.value.trim().toLowerCase();
        renderPanel();
      }});

      renderTabs();
      renderPanel();
    }})();
  </script>
</body>
</html>
"""


def export_cockpit_file(
    *,
    repo_root: Path,
    bundle_path: Path,
    output_path: Path,
    chaos_seed: int = 42,
    chaos_steps: int = 150,
) -> Path:
    safe_target = _validate_safe_output_path(output_path)
    html = build_cockpit_html(
        repo_root=repo_root,
        bundle_path=bundle_path,
        chaos_seed=chaos_seed,
        chaos_steps=chaos_steps,
    )
    try:
        safe_target.parent.mkdir(parents=True, exist_ok=True)
        if safe_target.is_symlink():
            raise CockpitExportError(f"Refusing to overwrite symlinked output file: {safe_target}")
        safe_target.write_text(html, encoding="utf-8")
    except CockpitExportError:
        raise
    except OSError as exc:
        raise CockpitExportError(f"Failed writing cockpit output '{output_path}': {exc}") from exc
    return safe_target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export XSS-safe North Star Proof & Blast-Radius HTML Cockpit.")
    parser.add_argument("--repo-root", default=str(REPO_ROOT), help="Repository root directory.")
    parser.add_argument("--bundle", default="PROOF_BUNDLE.json", help="Path to PROOF_BUNDLE.json.")
    parser.add_argument("--output", required=True, help="Destination HTML file path.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic chaos seed.")
    parser.add_argument("--steps", type=int, default=150, help="Chaos steps (1..10000).")
    args = parser.parse_args(argv)

    if args.seed < 0 or args.steps <= 0 or args.steps > 10_000:
        print("[USAGE_ERROR] --seed must be >= 0 and --steps between 1 and 10000.", file=sys.stderr)
        return 2

    root = Path(args.repo_root).resolve()
    b_arg = Path(args.bundle)
    bundle_path = b_arg if b_arg.is_absolute() else (root / b_arg)
    out_path = Path(args.output)

    try:
        written = export_cockpit_file(
            repo_root=root,
            bundle_path=bundle_path,
            output_path=out_path,
            chaos_seed=args.seed,
            chaos_steps=args.steps,
        )
    except (CockpitExportError, ValueError, TypeError) as exc:
        print(f"[BLOCKED] {exc}", file=sys.stderr)
        return 1

    print(f"[PASS] Exported verified North Star Proof Cockpit to '{written}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
