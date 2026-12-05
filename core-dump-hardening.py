#!/usr/bin/env python3
"""
Core Dump / Swap Hardening — Prevent sensitive key data from leaking to disk
via core dumps or swap.

Usage:
    python3 core-dump-hardening.py                 # check (default, read-only)
    python3 core-dump-hardening.py check           # Report current status
    python3 core-dump-hardening.py audit           # Full security audit (read-only)
    python3 core-dump-hardening.py apply           # Apply system-wide hardening (opt-in, needs root)

`check` is the default mode on purpose: `apply` edits /etc files, sets a
sysctl and disables apport — system-wide changes that must be explicit opt-in
and run as root.
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path


def run_cmd(cmd: list) -> tuple:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return r.returncode, r.stdout, r.stderr
    except Exception as e:
        return -1, "", str(e)


def find_sysctl():
    for path in ["/sbin/sysctl", "/usr/sbin/sysctl", "sysctl"]:
        if os.path.exists(path) or path == "sysctl":
            return path
    return None


def check_core_dumps():
    """Check if core dumps are enabled."""
    # Check ulimit
    rc, out, _ = run_cmd(["bash", "-c", "ulimit -c"])
    ulimit = out.strip()

    # Check sysctl
    pattern = "unknown"
    sysctl_cmd = find_sysctl()
    if sysctl_cmd:
        rc2, out2, _ = run_cmd([sysctl_cmd, "-n", "kernel.core_pattern"])
        if rc2 == 0:
            pattern = out2.strip()

    # Check if apport is running
    rc3, _, _ = run_cmd(["systemctl", "is-active", "apport"])
    apport = rc3 == 0

    return {
        "ulimit": ulimit,
        "pattern": pattern,
        "apport_active": apport,
        "safe": ulimit == "0" and pattern in ["|/bin/false", "|/dev/null", "", "core"] and not apport,
    }


def check_swap_encryption():
    """Check if swap is encrypted."""
    rc, out, _ = run_cmd(["swapon", "--show=NAME,TYPE"])
    swaps = []
    for line in out.strip().split("\n")[1:]:
        parts = line.split()
        if len(parts) >= 2:
            swaps.append({"device": parts[0], "type": parts[1]})

    # Check cryptsetup
    encrypted = False
    for swap in swaps:
        rc2, _, _ = run_cmd(["cryptsetup", "status", swap["device"]])
        if rc2 == 0:
            encrypted = True

    return {"swaps": swaps, "encrypted": encrypted}


def check_memlock():
    """Check if process can mlock memory (prevents swapping of key material)."""
    # ulimit is a shell builtin — it must go through bash, not exec directly.
    rc, out, _ = run_cmd(["bash", "-c", "ulimit -l"])
    memlock = out.strip()
    unlimited = memlock in ["unlimited", "-1"]
    return {"memlock_limit": memlock, "unlimited": unlimited}


def default_marker_file() -> Path:
    return Path.home() / ".local" / "state" / "core-dump-hardened"


def apply_hardening(marker_file: Path):
    changes = []

    # 1. Disable core dumps via ulimit in profile
    profile_paths = [
        "/etc/security/limits.conf",
        "/etc/profile",
    ]
    limit_line = "* soft core 0\n"
    for path in profile_paths:
        p = Path(path)
        if p.exists():
            content = p.read_text()
            if limit_line.strip() not in content:
                with open(path, "a") as f:
                    f.write(f"\n# Disable core dumps for security\n{limit_line}")
                changes.append(f"   Disabled core dumps in {path}")

    # 2. Set sysctl core_pattern to /dev/null
    sysctl_path = Path("/etc/sysctl.d/99-security.conf")
    sysctl_content = "kernel.core_pattern = |/dev/null\n"
    if sysctl_path.exists():
        existing = sysctl_path.read_text()
        if "core_pattern" not in existing:
            with open(sysctl_path, "a") as f:
                f.write(sysctl_content)
            changes.append("   Set sysctl kernel.core_pattern = /dev/null")
    else:
        sysctl_path.write_text(sysctl_content)
        changes.append("   Created /etc/sysctl.d/99-security.conf")

    # Apply sysctl
    sysctl_cmd = find_sysctl()
    if sysctl_cmd:
        run_cmd([sysctl_cmd, "-p", str(sysctl_path)])

    # 3. Disable apport if active
    rc, _, _ = run_cmd(["systemctl", "is-active", "apport"])
    if rc == 0:
        run_cmd(["systemctl", "stop", "apport"])
        run_cmd(["systemctl", "disable", "apport"])
        changes.append("   Stopped and disabled apport crash reporting")

    # 4. Set memlock unlimited for current user in limits.conf
    memlock_line = "* soft memlock unlimited\n* hard memlock unlimited\n"
    limits = Path("/etc/security/limits.conf")
    if limits.exists():
        content = limits.read_text()
        if "memlock" not in content:
            with open(limits, "a") as f:
                f.write(f"\n# Allow mlock for key security\n{memlock_line}")
            changes.append("   Set memlock unlimited in limits.conf")

    # 5. Drop a marker recording that hardening ran (path is configurable —
    #    it is just a receipt, it does not need to live in any workspace).
    try:
        marker_file.parent.mkdir(parents=True, exist_ok=True)
        pattern_now = Path("/proc/sys/kernel/core_pattern").read_text().strip()
        marker_file.write_text("core dumps disabled " + pattern_now)
        changes.append(f"   Wrote marker file {marker_file}")
    except Exception as e:
        print(f"   ⚠️  Could not write marker file {marker_file}: {e}")

    if changes:
        print(f"✅ Applied {len(changes)} hardening changes:")
        for c in changes:
            print(c)
    else:
        print("✅ All hardening already applied")

    print("\n⚠️  NOTE: Some changes require logout/login or reboot to fully take effect.")
    return 0


def check_status():
    core = check_core_dumps()
    swap = check_swap_encryption()
    memlock = check_memlock()

    print(f"\n📊 Core Dump / Swap Security Status")
    print(f"{'Setting':<30} {'Value':<20} {'Safe'}")
    print("-" * 65)

    core_safe = core["ulimit"] == "0"
    print(f"{'Core dump ulimit':<30} {core['ulimit']:<20} {'✅' if core_safe else '🔴'}")

    pattern_safe = core["pattern"] in ["|/dev/null", "|/bin/false", "", "core"]
    print(f"{'Core pattern':<30} {core['pattern']:<20} {'✅' if pattern_safe else '🔴'}")

    print(f"{'Apport active':<30} {str(core['apport_active']):<20} {'✅' if not core['apport_active'] else '🔴'}")

    print(f"{'Swap encrypted':<30} {str(swap['encrypted']):<20} {'✅' if swap['encrypted'] else '⚠️'}")

    print(f"{'Memlock limit':<30} {memlock['memlock_limit']:<20} {'✅' if memlock['unlimited'] else '⚠️'}")

    all_safe = core_safe and pattern_safe and not core["apport_active"]
    if all_safe:
        print(f"\n✅ Core dump protection is active")
    else:
        print(f"\n🔴 Core dump protection INCOMPLETE — run 'apply' (as root) to fix")
    return 0 if all_safe else 1


def audit():
    print(f"\n🔍 Full Memory Security Audit")
    check_status()

    # Check for running processes that might have keys in memory
    print(f"\n   Running processes with 'python' and 'env' in cmdline:")
    rc, out, _ = run_cmd(["bash", "-c", "ps aux | grep -E 'python.*env|env.*python' | grep -v grep | awk '{print $2, $11}'"])
    if out.strip():
        for line in out.strip().split("\n")[:5]:
            print(f"      {line}")

    # Check /tmp for core dumps
    tmp_cores = list(Path("/tmp").glob("core.*"))
    if tmp_cores:
        print(f"\n   🚨 {len(tmp_cores)} core dump files in /tmp:")
        for f in tmp_cores[:5]:
            print(f"      {f}")

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check or apply core-dump / swap hardening so key material "
                    "cannot leak to disk. Default mode is check (read-only); "
                    "apply is explicit opt-in and needs root.")
    parser.add_argument("mode", nargs="?", default="check",
                        choices=["check", "audit", "apply"],
                        help="check (default) or audit: report only. apply: make the system changes.")
    parser.add_argument("--marker-file", default=None,
                        help="Where apply writes its receipt marker "
                             "(default: $CORE_DUMP_MARKER_FILE or ~/.local/state/core-dump-hardened).")
    args = parser.parse_args()

    if args.mode == "apply":
        raw = args.marker_file or os.environ.get("CORE_DUMP_MARKER_FILE")
        marker = Path(raw).expanduser() if raw else default_marker_file()
        return apply_hardening(marker)
    elif args.mode == "audit":
        return audit()
    else:
        return check_status()


if __name__ == "__main__":
    sys.exit(main())
