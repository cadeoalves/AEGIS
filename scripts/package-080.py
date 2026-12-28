#!/usr/bin/env python3
import hashlib
import json
import pathlib
import shutil
import subprocess
import tarfile
import time

VER = "0.9.1-rc.2"
root = pathlib.Path("/opt/projects/aegis")
bin_dir = root / "dist/bin-091-rc2"
agp_path = root / f"dist/AEGIS-{VER}-amd64.agp"
repo_rel = root / f"dist/aegis-update-repository/releases/{VER}"
art_dir = repo_rel / "artifacts"
notes_dir = repo_rel / "release-notes"
art_dir.mkdir(parents=True, exist_ok=True)
notes_dir.mkdir(parents=True, exist_ok=True)

bins = sorted([p.name for p in bin_dir.iterdir() if p.is_file()])
assert len(bins) == 15, f"Expected 15 binaries, got {len(bins)}"

with tarfile.open(agp_path, "w:gz") as tf:
    for b in bins:
        tf.add(bin_dir / b, arcname=f"usr/local/bin/{b}")
        shutil.copy2(bin_dir / b, art_dir / b)
    for u in (root / "packaging/systemd").iterdir():
        if u.is_file():
            tf.add(u, arcname=f"etc/systemd/system/{u.name}")
    deb_path = root / f"dist/aegis-connect_{VER}_amd64.deb"
    if deb_path.is_file():
        tf.add(deb_path, arcname=f"var/lib/aegis/downloads/{deb_path.name}")
    for sh_name in ("install-linux.sh", "uninstall-linux.sh"):
        sh_path = root / "clients/aegis-connect" / sh_name
        if sh_path.is_file():
            tf.add(sh_path, arcname=f"var/lib/aegis/downloads/{sh_name}")

agp_sha = hashlib.sha256(agp_path.read_bytes()).hexdigest()
(root / f"dist/AEGIS-{VER}-amd64.agp.sha256").write_text(f"{agp_sha}  {agp_path.name}\n")

def sign_file(src_rel, sig_rel):
    subprocess.run([
        "openssl", "pkeyutl", "-sign",
        "-inkey", "/opt/projects/.aegis-keys/public/root.key",
        "-rawin", "-in", str(root / src_rel), "-out", str(root / sig_rel),
    ], check=True)
    subprocess.run([
        "openssl", "pkeyutl", "-verify", "-pubin",
        "-inkey", "/opt/projects/.aegis-keys/public/root.pub",
        "-rawin", "-in", str(root / src_rel), "-sigfile", str(root / sig_rel),
    ], check=True)

sign_file(f"dist/AEGIS-{VER}-amd64.agp", f"dist/AEGIS-{VER}-amd64.agp.sig")

artifacts = []
for b in bins:
    data = (art_dir / b).read_bytes()
    artifacts.append({
        "name": b, "type": "bin", "component": b,
        "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
    })

now = int(time.time())
git_commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], text=True).strip()
manifest = {
    "schema_version": 1, "product": "aegis-firewall", "version": VER,
    "channel": "rc", "architecture": "amd64", "protocol_version": "1.2",
    "minimum_version": "0.6.0", "published_at": now, "expires_at": now + 30 * 86400,
    "requires_reboot": False, "key_id": "public-root-2026", "revoked": False,
    "release_notes": "AEGIS v0.8.0-rc.1: macOS-inspired dark theme, default-collapsed sidebar, Offline Help & FAQ, CSV formula-injection guard, AEGIS Threat Exchange public IP sanitizer, AST control-plane profile.",
    "security_advisories": [], "components": bins, "artifacts": artifacts,
}
manifest_path = repo_rel / "manifest.json"
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
sign_file(f"dist/aegis-update-repository/releases/{VER}/manifest.json", f"dist/aegis-update-repository/releases/{VER}/manifest.sig")

sbom = {
    "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
    "metadata": {"component": {"name": "aegis-firewall", "version": VER}},
    "components": [{"name": b, "type": "application", "version": VER} for b in bins],
}
(root / f"dist/AEGIS-{VER}-SBOM.json").write_text(json.dumps(sbom, indent=2) + "\n")
prov = {
    "product": "aegis-firewall", "version": VER, "commit": git_commit,
    "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
    "rust_profile": "release --locked", "external_crates": 0,
    "artifacts_count": len(bins), "agp_sha256": agp_sha,
}
(root / f"dist/AEGIS-{VER}-provenance.json").write_text(json.dumps(prov, indent=2) + "\n")
print("PACKAGED_080_OK", agp_sha, agp_path.stat().st_size)
