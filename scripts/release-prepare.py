#!/usr/bin/env python3
"""Prepare an immutable AGP release for an offline signing operator.

This tool never reads a private key, signs data, publishes a channel, or deploys.
The seal step verifies the operator's detached manifest signature using a public key.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
from pathlib import Path

BINARIES = (
    "aegis", "aegis-agent", "aegis-cluster", "aegis-clusterd", "aegis-connect",
    "aegis-console", "aegis-dns-bench", "aegis-dns-proxy", "aegis-fw-agent",
    "aegis-nft-lab", "aegis-pkg", "aegis-protocol", "aegis-update-server",
    "aegis-updater", "aglc",
)
VERSION_PATTERN = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$")
CHANNELS = ("nightly", "alpha", "beta", "rc", "stable", "lts", "security")

def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected regular file: {path}")
    return path

def digest(path):
    with regular(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def source_version(root):
    version = json.loads(regular(root / "web/package.json").read_text())["version"]
    if not VERSION_PATTERN.fullmatch(version):
        raise ValueError("Invalid project version")
    source = regular(root / "src/lib.rs").read_text()
    match = re.search(r'pub const BUILD_VERSION:.*?None\s*=>\s*"([^"]+)"', source, re.S)
    if not match or match[1] != version:
        raise ValueError("Backend and frontend versions do not agree")
    return version

def protocol_version(root):
    source = regular(root / "src/agp.rs").read_text()
    match = re.search(r'pub const AGP_VERSION: &str = "([0-9.]+)"', source)
    if not match:
        raise ValueError("AGP protocol version not found")
    return match[1]

def require_elf(path):
    with regular(path).open("rb") as f:
        h = f.read(64)
    if len(h) != 64 or h[:6] != b"\x7fELF\x02\x01" or h[18:20] != b"\x3e\x00":
        raise ValueError(f"Not an AMD64 ELF executable: {path}")
    if not path.stat().st_mode & 0o111:
        raise ValueError(f"Not executable: {path}")

def validate_channel(version, channel):
    if channel not in CHANNELS:
        raise ValueError("Invalid channel")
    if "-" in version and channel in ("stable", "lts", "security"):
        raise ValueError("Prereleases cannot target stable, LTS or security")
    if channel == "rc" and not re.search(r"-rc(?:[.-]|$)", version):
        raise ValueError("RC channel requires an RC version")

def prepare(root, binaries, output, notes, channel, key_id, minimum_version,
            commit, lifetime_days=30, requires_reboot=False, now=None):
    version = source_version(root)
    validate_channel(version, channel)
    if not VERSION_PATTERN.fullmatch(minimum_version):
        raise ValueError("Invalid minimum version")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", key_id):
        raise ValueError("Invalid public trust key identifier")
    if not re.fullmatch(r"[0-9a-f]{7,40}", commit):
        raise ValueError("Invalid build commit")
    if not 1 <= lifetime_days <= 90:
        raise ValueError("Manifest lifetime must be between 1 and 90 days")
    note_text = regular(notes).read_text(encoding="utf-8").strip()
    if not note_text:
        raise ValueError("Release notes are mandatory")
    now = int(time.time()) if now is None else now
    for name in BINARIES:
        require_elf(binaries / name)
    # Never overwrite a release directory or update channel metadata.
    if output.exists() or output.is_symlink():
        raise ValueError(f"Release directory already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".release-stage-", dir=output.parent) as tmp:
        stage = Path(tmp) / "candidate"
        stage.mkdir()
        artifacts = stage / "artifacts"
        artifacts.mkdir()
        entries = []
        for name in BINARIES:
            dst = artifacts / name
            shutil.copyfile(binaries / name, dst)
            dst.chmod(0o755)
            require_elf(dst)
            entries.append({"name": name, "type": "bin", "component": "core",
                            "sha256": digest(dst), "size": dst.stat().st_size})
        manifest = {
            "schema_version": 1, "product": "aegis-firewall", "version": version,
            "channel": channel, "architecture": "amd64",
            "protocol_version": protocol_version(root), "minimum_version": minimum_version,
            "published_at": now, "expires_at": now + lifetime_days * 86400,
            "requires_reboot": requires_reboot, "key_id": key_id, "revoked": False,
            "release_notes": note_text, "security_advisories": [],
            "components": list(BINARIES), "artifacts": entries,
            "rollback_procedure": "Use Update Center rollback; if recovery_required use verified recovery media.",
        }
        write_json(stage / "manifest.json", manifest)
        write_json(stage / "build-input.json", {"version": version, "commit": commit,
                   "manifest_sha256": digest(stage / "manifest.json"),
                   "signature_state": "awaiting_offline_manifest_signature"})
        (stage / "RELEASE_NOTES.md").write_text(note_text + "\n", encoding="utf-8")
        stage.rename(output)
    return manifest

def load_verified(stage, public_key, now=None):
    manifest_path = regular(stage / "manifest.json")
    sig = regular(stage / "manifest.sig")
    regular(public_key)
    subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_key),
                    "-rawin", "-in", str(manifest_path), "-sigfile", str(sig)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("schema_version") != 1 or manifest.get("product") != "aegis-firewall" or manifest.get("architecture") != "amd64":
        raise ValueError("Invalid release manifest")
    version = manifest["version"]
    if not VERSION_PATTERN.fullmatch(version):
        raise ValueError("Invalid manifest version")
    validate_channel(version, manifest["channel"])
    now = int(time.time()) if now is None else now
    if manifest.get("revoked") is not False or not manifest["published_at"] <= now < manifest["expires_at"]:
        raise ValueError("Manifest revoked, expired or not yet valid")
    entries = manifest["artifacts"]
    if [a["name"] for a in entries] != list(BINARIES) or manifest["components"] != list(BINARIES):
        raise ValueError("Unexpected or incomplete artifact inventory")
    for a in entries:
        path = stage / "artifacts" / a["name"]
        require_elf(path)
        if a["type"] != "bin" or path.stat().st_size != a["size"] or digest(path) != a["sha256"]:
            raise ValueError(f"Artifact does not match signed manifest: {path.name}")
    return manifest

def seal(stage, public_key, output, now=None):
    # The detached signature must already exist and verify. No private-key access.
    manifest = load_verified(stage, public_key, now)
    version = manifest["version"]
    build = json.loads(regular(stage / "build-input.json").read_text())
    if build["version"] != version or build["manifest_sha256"] != digest(stage / "manifest.json"):
        raise ValueError("Build input does not match signed manifest")
    if not re.fullmatch(r"[0-9a-f]{7,40}", build["commit"]):
        raise ValueError("Invalid build commit")
    if output.exists() or output.is_symlink():
        raise ValueError(f"Output directory already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".release-output-", dir=output.parent) as tmp:
        dest = Path(tmp) / "candidate"
        dest.mkdir()
        archive = dest / f"AEGIS-{version}-amd64.agp"
        with tarfile.open(archive, "w:gz", format=tarfile.PAX_FORMAT) as tar:
            for name in ("manifest.json", "manifest.sig"):
                tar.add(regular(stage / name), arcname=name, recursive=False)
            for name in BINARIES:
                tar.add(regular(stage / "artifacts" / name), arcname=f"artifacts/{name}", recursive=False)
        # Revalidate the actual archive against the signed manifest before returning it.
        with tarfile.open(archive, "r:gz") as tar:
            expected = ["manifest.json", "manifest.sig"] + [f"artifacts/{n}" for n in BINARIES]
            if tar.getnames() != expected or any(not member.isfile() for member in tar.getmembers()):
                raise ValueError("Unexpected bundle structure")
            for a in manifest["artifacts"]:
                with tar.extractfile(f"artifacts/{a['name']}") as member:
                    if hashlib.file_digest(member, "sha256").hexdigest() != a["sha256"]:
                        raise ValueError("Bundle digest mismatch")
        sha = digest(archive)
        (dest / f"{archive.name}.sha256").write_text(f"{sha}  {archive.name}\n")
        write_json(dest / f"AEGIS-{version}-SBOM.json", {"bomFormat": "CycloneDX",
                   "specVersion": "1.5", "version": 1, "metadata": {"component":
                    {"name": "aegis-firewall", "type": "application", "version": version}},
                   "components": [{"name": a["name"], "type": "application", "version": version,
                                   "hashes": [{"alg": "SHA-256", "content": a["sha256"]}]}
                                  for a in manifest["artifacts"]]})
        write_json(dest / f"AEGIS-{version}-provenance.json", {"product": "aegis-firewall",
                   "version": version, "commit": build["commit"], "agp_sha256": sha,
                   "manifest_sha256": digest(stage / "manifest.json"),
                   "artifacts_count": len(BINARIES), "signature_state": "awaiting_offline_package_signature"})
        for name in ("manifest.json", "manifest.sig"):
            shutil.copyfile(regular(stage / name), dest / name)
        (dest / "RELEASE_NOTES.md").write_text(manifest["release_notes"] + "\n", encoding="utf-8")
        files = sorted(p for p in dest.iterdir() if p.is_file())
        (dest / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in files))
        dest.rename(output)
    return output / archive.name

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    stage = sub.add_parser("prepare")
    stage.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    stage.add_argument("--binaries", type=Path, required=True)
    stage.add_argument("--output", type=Path, required=True)
    stage.add_argument("--notes", type=Path, required=True)
    stage.add_argument("--channel", choices=CHANNELS, required=True)
    stage.add_argument("--key-id", required=True)
    stage.add_argument("--minimum-version", required=True)
    stage.add_argument("--build-commit", required=True)
    stage.add_argument("--lifetime-days", type=int, default=30)
    stage.add_argument("--requires-reboot", action="store_true")
    final = sub.add_parser("seal")
    final.add_argument("--stage", type=Path, required=True)
    final.add_argument("--public-key", type=Path, required=True)
    final.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            head = subprocess.check_output(["git", "-C", str(args.root), "rev-parse", "HEAD"], text=True).strip()
            if not head.startswith(args.build_commit):
                raise ValueError("Build commit must match the checkout")
            manifest = prepare(args.root, args.binaries, args.output, args.notes, args.channel,
                               args.key_id, args.minimum_version, args.build_commit,
                               args.lifetime_days, args.requires_reboot)
            print(f"{manifest['version']}: manifest prepared; offline signature required")
        else:
            archive = seal(args.stage, args.public_key, args.output)
            print(f"{archive}: offline package signature required; NOT published")
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Release preparation failed: {exc}\n")

if __name__ == "__main__":
    main()
