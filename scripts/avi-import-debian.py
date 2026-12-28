#!/usr/bin/env python3
"""Normalize an operator-acquired Debian Security Tracker JSON file.
Run on the appliance; never sends inventory outside the appliance.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tracker", type=Path, help="Local copy of Debian Security Tracker data/json")
    parser.add_argument("--retrieved-at", type=int, required=True, help="Unix timestamp of the actual download")
    parser.add_argument("--output", type=Path, default=Path("/var/lib/aegis/avi/advisories.json"))
    args = parser.parse_args()
    if args.retrieved_at <= 0 or args.retrieved_at > int(time.time()):
        parser.error("invalid retrieval time")
    os_release = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    if os_release.get("ID", "").strip('"') != "debian":
        parser.error("Debian required")
    suite = os_release.get("VERSION_CODENAME", "").strip('"')
    if not suite:
        parser.error("unknown Debian suite")
    if args.tracker.stat().st_size > 256 * 1024 * 1024:
        parser.error("tracker input exceeds size limit")
    tracker = json.loads(args.tracker.read_text())
    raw = subprocess.check_output(["dpkg-query", "-W", "-f=${db:Status-Status}\t${db:Status-Eflag}\t${source:Package}\t${source:Version}\n"], text=True, env={**os.environ, "LC_ALL": "C"})
    installed = {}
    for line in raw.splitlines():
        status, flag, source, ver = line.split("\t")
        if status == "installed" and flag == "ok" and source and ver:
            installed.setdefault(source, set()).add(ver)
    advisories = []
    comparisons = {}
    for source, versions in sorted(installed.items()):
        for cve, info in sorted(tracker.get(source, {}).items()):
            if not cve.startswith("CVE-"):
                continue
            release = info.get("releases", {}).get(suite)
            if not isinstance(release, dict):
                continue
            status = release.get("status", "unknown")
            fixed = release.get("fixed_version", "")
            if not isinstance(fixed, str):
                fixed = ""
            # Keep actionable and unresolved records; do not pretend this is a complete CVE history.
            if status == "resolved":
                if fixed == "0":
                    continue
                if fixed:
                    for version in versions:
                        key = (version, fixed)
                        if key not in comparisons:
                            comparisons[key] = subprocess.run(["dpkg", "--compare-versions", version, "lt", fixed], capture_output=True).returncode
                    if all(comparisons[(v, fixed)] == 1 for v in versions):
                        continue
            advisories.append({"cve": cve, "source": source, "status": status, "fixed_version": fixed})
    snapshot = {"origin": "https://security-tracker.debian.org/tracker/data/json", "suite": suite,
                "retrieved_at": args.retrieved_at, "advisories": advisories}
    payload = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=True).encode()
    if len(payload) > 1024 * 1024:
        parser.error("normalized snapshot exceeds limit; previous snapshot preserved")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
            os.fchmod(out.fileno(), 0o644)
            os.replace(temporary, args.output)
        finally:
            temporary.unlink(missing_ok=True)
    print(f"Imported {len(advisories)} advisory records for {suite}")
if __name__ == "__main__":
    main()
