#!/usr/bin/env python3
"""
Permission Hardening — Lock down .env files, key files, and sensitive directories
inside an agent workspace.

Usage:
    python3 harden-permissions.py                 # check (default, read-only)
    python3 harden-permissions.py check           # Report violations (no changes)
    python3 harden-permissions.py audit           # Full permission audit (read-only)
    python3 harden-permissions.py apply           # Apply hardening rules (opt-in: changes modes)

Workspace root resolution order: --workspace flag > WORKSPACE_ROOT env var >
current working directory. `check` is the default mode on purpose: a tool that
chmods your files should never change anything unless you explicitly say so.
"""
import argparse
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple


@dataclass
class Rule:
    pattern: str          # glob pattern, relative to the workspace root
    file_mode: int        # octal (e.g. 0o600)
    dir_mode: int         # octal (e.g. 0o700)
    recursive: bool = True
    description: str = ""


RULES = [
    Rule("**/.env", 0o600, 0o700, True, "Environment files — owner read/write only"),
    Rule("**/*key*.json", 0o600, 0o700, True, "JSON key files — owner read/write only"),
    Rule("**/*seed*", 0o600, 0o700, True, "Seed phrase files — owner read/write only"),
    Rule("**/*private*", 0o600, 0o700, True, "Private key files — owner read/write only"),
    Rule(".state/*", 0o600, 0o700, False, "State files — owner read/write only"),
    Rule(".vault/*", 0o600, 0o700, False, "Vault files — owner read/write only"),
    Rule(".shards/*", 0o600, 0o700, False, "Shamir shards — owner read/write only"),
    Rule("scripts/*.py", 0o750, 0o700, False, "Scripts — owner execute, group read"),
    Rule("projects/*/.env", 0o600, 0o700, False, "Project env files — owner only"),
    Rule("logs/*", 0o640, 0o750, False, "Logs — owner/group read (may contain traces)"),
]

EXCLUDE_DIRS = {"venv", ".venv", "node_modules", "__pycache__", ".cache", "temp", "data", "dist"}

WORKSPACE_ROOT_MODE = 0o750


def should_exclude(path: Path) -> bool:
    for part in path.parts:
        if any(ex in part for ex in EXCLUDE_DIRS):
            return True
    return False


def check_rule(rule: Rule, workspace: Path) -> List[Tuple[Path, int, int, str]]:
    """Find violations for a rule. Returns list of (path, current_mode, expected_mode, type)."""
    violations = []
    if rule.recursive:
        paths = list(workspace.rglob(rule.pattern.lstrip("/")))
    else:
        paths = list(workspace.glob(rule.pattern.lstrip("/")))

    for p in paths:
        if should_exclude(p):
            continue
        if not p.exists():
            continue

        current = p.stat().st_mode & 0o777
        if p.is_file():
            expected = rule.file_mode
            type_str = "file"
        else:
            expected = rule.dir_mode
            type_str = "dir"

        if current != expected:
            violations.append((p, current, expected, type_str))

    return violations


def apply_hardening(workspace: Path) -> int:
    total_fixed = 0
    for rule in RULES:
        violations = check_rule(rule, workspace)
        for path, current, expected, type_str in violations:
            try:
                os.chmod(path, expected)
                print(f"   🔒 {path.relative_to(workspace)}: {oct(current)[2:]} → {oct(expected)[2:]} ({rule.description})")
                total_fixed += 1
            except Exception as e:
                print(f"   ❌ {path}: chmod failed — {e}")

    # Also set the workspace root itself
    root_mode = workspace.stat().st_mode & 0o777
    if root_mode != WORKSPACE_ROOT_MODE:
        try:
            os.chmod(workspace, WORKSPACE_ROOT_MODE)
            print(f"   🔒 {workspace}: {oct(root_mode)[2:]} → {oct(WORKSPACE_ROOT_MODE)[2:]} (workspace root)")
            total_fixed += 1
        except Exception as e:
            print(f"   ❌ workspace root: chmod failed — {e}")

    print(f"\n✅ Fixed {total_fixed} permission violations")
    return 0


def check_only(workspace: Path) -> int:
    all_violations = []
    for rule in RULES:
        violations = check_rule(rule, workspace)
        all_violations.extend(violations)

    # Check workspace root
    root_mode = workspace.stat().st_mode & 0o777
    if root_mode != WORKSPACE_ROOT_MODE:
        all_violations.append((workspace, root_mode, WORKSPACE_ROOT_MODE, "dir"))

    if not all_violations:
        print("✅ All permissions are correct")
        return 0

    print(f"🔴 {len(all_violations)} permission violations found:")
    for path, current, expected, type_str in all_violations:
        try:
            shown = path.relative_to(workspace)
        except ValueError:
            shown = path
        print(f"   {shown}: {oct(current)[2:]} (should be {oct(expected)[2:]}) [{type_str}]")

    # Risk assessment
    high_risk = [v for v in all_violations if ".env" in str(v[0]) or "key" in str(v[0]) or "seed" in str(v[0]) or "private" in str(v[0])]
    if high_risk:
        print(f"\n⚠️  {len(high_risk)} HIGH-RISK violations (env files, keys, seeds)")

    return 1


def full_audit(workspace: Path) -> int:
    print(f"\n📋 Full Permission Audit — {workspace}")
    print(f"{'Path':<60} {'Current':<10} {'Recommended':<12} {'Risk'}")
    print("-" * 100)

    for rule in RULES:
        violations = check_rule(rule, workspace)
        for path, current, expected, type_str in violations:
            risk = "HIGH" if ".env" in str(path) or "key" in str(path) else "MED"
            print(f"{str(path.relative_to(workspace)):<60} {oct(current)[2:]:<10} {oct(expected)[2:]:<12} {risk}")

    # Scan for unexpected world-readable files that might contain secrets
    suspicious = []
    for f in workspace.rglob("*"):
        if should_exclude(f):
            continue
        if not f.is_file():
            continue
        mode = f.stat().st_mode
        if mode & stat.S_IROTH:  # World readable
            content = f.read_text(errors="ignore")[:500]
            if any(k in content for k in ["PRIVATE_KEY", "API_KEY", "SECRET", "SEED", "mnemonic"]):
                suspicious.append(f)

    if suspicious:
        print(f"\n🚨 {len(suspicious)} WORLD-READABLE files containing secret-like content:")
        for f in suspicious[:20]:
            print(f"   {f.relative_to(workspace)}")

    return 0


def resolve_workspace(flag_value) -> Path:
    raw = flag_value or os.environ.get("WORKSPACE_ROOT") or os.getcwd()
    return Path(raw).expanduser().resolve()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Lock down .env/key/seed files and sensitive dirs in a workspace. "
                    "Default mode is check (read-only); apply is explicit opt-in.")
    parser.add_argument("mode", nargs="?", default="check",
                        choices=["check", "audit", "apply"],
                        help="check (default) or audit: report only. apply: chmod violations to the rule modes.")
    parser.add_argument("--workspace", default=None,
                        help="Workspace root to harden (default: $WORKSPACE_ROOT or the current directory).")
    args = parser.parse_args()

    workspace = resolve_workspace(args.workspace)
    if not workspace.is_dir():
        print(f"❌ Workspace root is not a directory: {workspace}")
        return 2

    if args.mode == "apply":
        return apply_hardening(workspace)
    elif args.mode == "audit":
        return full_audit(workspace)
    else:
        return check_only(workspace)


if __name__ == "__main__":
    sys.exit(main())
