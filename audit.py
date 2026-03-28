#!/usr/bin/env python3
"""
audit.py -- Comprehensive Android device security audit
Usage: python3 audit.py [--json output.json] [--deep]
"""
import subprocess, json, sys, argparse, re
from collections import defaultdict

SUSPICIOUS_KEYWORDS = ["root", "magisk", "hook", "crack", "mod"]

def adb(cmd):
    r = subprocess.run(f"adb shell {cmd}", shell=True, capture_output=True, text=True)
    return r.stdout.strip()

def audit_permissions():
    dangerous = ["ACCESS_FINE_LOCATION", "READ_CONTACTS", "RECORD_AUDIO", "CAMERA", "READ_SMS"]
    out = adb("dumpsys package")
    apps_with_perms = defaultdict(list)
    for line in out.splitlines():
        for perm in dangerous:
            if perm in line and "granted=true" in line:
                pkg_m = re.search(r"(\S+\.[\w.]+)", line)
                if pkg_m:
                    apps_with_perms[pkg_m.group(1)].append(perm)
    return dict(apps_with_perms)

def audit_processes():
    suspicious = []
    out = adb("ps -A")
    for line in out.splitlines():
        for kw in SUSPICIOUS_KEYWORDS:
            if kw in line.lower():
                suspicious.append(line.strip())
    return suspicious

def audit_network():
    out = adb("netstat -tuln 2>/dev/null || ss -tuln 2>/dev/null")
    return [l.strip() for l in out.splitlines() if l.strip()]

def audit_device_info():
    return {
        "device": adb("getprop ro.product.model"),
        "android": adb("getprop ro.build.version.release"),
        "bootloader": adb("getprop ro.boot.verifiedbootstate"),
        "selinux": adb("getenforce 2>/dev/null || echo unknown"),
        "root": "yes" if adb("which su 2>/dev/null") else "no",
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", help="Save to JSON file")
    args = parser.parse_args()

    print("\n🔎 Android Device Audit\n")
    report = {
        "device": audit_device_info(),
        "permissions": audit_permissions(),
        "suspicious_processes": audit_processes(),
        "network_connections": audit_network(),
    }

    dev = report['device']
    print(f"Device: {dev['device']} (Android {dev['android']})")
    print(f"Root: {dev['root']}")
    print(f"SELinux: {dev['selinux']}")
    print(f"\nFindings:")
    print(f"  Dangerous permissions: {len(report['permissions'])} apps")
    print(f"  Suspicious processes: {len(report['suspicious_processes'])}")
    print(f"  Active connections: {len(report['network_connections'])}")

    if args.json:
        with open(args.json, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n✅ Report saved to {args.json}")

if __name__ == "__main__":
    main()
