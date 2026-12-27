#!/usr/bin/env python3
import hashlib
import json
import pathlib
import shutil
import subprocess
import tarfile
import time

root = pathlib.Path("/opt/projects/aegis")
bin_dir = root / "dist/bin-070"
agp_path = root / "dist/AEGIS-0.7.0-amd64.agp"
repo_rel = root / "dist/aegis-update-repository/releases/0.7.0"
art_dir = repo_rel / "artifacts"
notes_dir = repo_rel / "release-notes"
art_dir.mkdir(parents=True, exist_ok=True)
notes_dir.mkdir(parents=True, exist_ok=True)

bins = sorted([p.name for p in bin_dir.iterdir() if p.is_file()])
assert len(bins) == 14, f"Expected 14 binaries, got {len(bins)}"

with tarfile.open(agp_path, "w:gz") as tf:
    for b in bins:
        tf.add(bin_dir / b, arcname=f"usr/local/bin/{b}")
        shutil.copy2(bin_dir / b, art_dir / b)
    for u in (root / "packaging/systemd").iterdir():
        if u.is_file():
            tf.add(u, arcname=f"etc/systemd/system/{u.name}")

agp_sha = hashlib.sha256(agp_path.read_bytes()).hexdigest()
(root / "dist/AEGIS-0.7.0-amd64.agp.sha256").write_text(f"{agp_sha}  {agp_path.name}\n")

def sign_file(src_rel, sig_rel):
    subprocess.run([
        "openssl", "pkeyutl", "-sign",
        "-inkey", "/tmp/aegis-lab-signing-key/root.key",
        "-rawin",
        "-in", str(root / src_rel),
        "-out", str(root / sig_rel),
    ], check=True)
    subprocess.run([
        "openssl", "pkeyutl", "-verify", "-pubin",
        "-inkey", "/tmp/aegis-lab-signing-key/root.pub",
        "-rawin",
        "-in", str(root / src_rel),
        "-sigfile", str(root / sig_rel),
    ], check=True)

sign_file("dist/AEGIS-0.7.0-amd64.agp", "dist/AEGIS-0.7.0-amd64.agp.sig")

artifacts = []
for b in bins:
    data = (art_dir / b).read_bytes()
    artifacts.append({
        "name": b,
        "type": "bin",
        "component": b,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    })

now = int(time.time())
git_commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], text=True).strip()
manifest = {
    "schema_version": 1,
    "product": "aegis-firewall",
    "version": "0.7.0",
    "channel": "rc",
    "architecture": "amd64",
    "protocol_version": "1.2",
    "minimum_version": "0.6.0",
    "published_at": now,
    "expires_at": now + 30 * 86400,
    "requires_reboot": False,
    "key_id": "lab-root-2026",
    "revoked": False,
    "release_notes": "AEGIS v0.7.0-rc: Performance Profiles (5 modes), systemd Resource Protection slices, 6 AI Operational Modes, Multi-format Enterprise Reports (PDF/CSV/JSON), Supply Chain SBOM & Provenance.",
    "security_advisories": [],
    "components": bins,
    "artifacts": artifacts,
}
manifest_path = repo_rel / "manifest.json"
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
sign_file("dist/aegis-update-repository/releases/0.7.0/manifest.json", "dist/aegis-update-repository/releases/0.7.0/manifest.sig")

notes_by_loc = {
    "en-US": {
        "new_features": [
            "Five configurable Performance Profiles (Essential, Balanced, Advanced Security, High Throughput, Enterprise Protection) with explicit trade-offs and rollback.",
            "Systemd Resource Protection slices (aegis-dataplane.slice, aegis-control.slice, aegis-background.slice) prioritizing packet forwarding.",
            "Six AI Operational Modes (Disabled, Monitoring, Advisory, Assisted, Explicit Autonomous, High Security) with protected-target invariants.",
            "Multi-format Enterprise Reporting (PDF, CSV, JSON) across 14 report types in 6 languages."
        ],
        "improvements": ["Updated SBOM (CycloneDX 1.5) and build provenance for v0.7.0."],
        "bug_fixes": ["Preserved clean cargo workspace test execution and i18n zero-hardcoded-string gate."],
        "security_fixes": ["Enforced non-bypassable protected targets for AI containment and verified zero unsafe Rust / zero external CDN."],
        "migration_requirements": ["Automatic in-place binary and configuration preservation."],
        "reboot_requirements": ["No mandatory reboot required; systemd slice reload recommended."]
    },
    "pt-BR": {
        "new_features": [
            "Cinco Perfis de Desempenho configuráveis (Essential, Balanced, Advanced Security, High Throughput, Enterprise Protection) com trade-offs explícitos e rollback.",
            "Slices systemd de Proteção de Recursos priorizando o encaminhamento de pacotes.",
            "Seis Modos Operacionais de IA com invariantes de alvos protegidos.",
            "Relatórios Corporativos multiformato (PDF, CSV, JSON) em 14 tipos e 6 idiomas."
        ],
        "improvements": ["SBOM (CycloneDX 1.5) e proveniência de build atualizados para v0.7.0."],
        "bug_fixes": ["Validação limpa de workspace Rust e gate i18n sem strings fixas."],
        "security_fixes": ["Alvos protegidos obrigatórios para contenção autônoma e auditoria zero-unsafe."],
        "migration_requirements": ["Preservação automática de binários e configurações."],
        "reboot_requirements": ["Reinicialização não obrigatória; recarga de slices systemd recomendada."]
    },
    "pt-PT": {
        "new_features": [
            "Cinco Perfis de Desempenho configuráveis com trade-offs explícitos e rollback.",
            "Slices systemd de Proteção de Recursos com prioridade para o encaminhamento de pacotes.",
            "Seis Modos Operacionais de IA com invariantes de alvos protegidos.",
            "Relatórios Empresariais multiformato (PDF, CSV, JSON) em 14 tipos e 6 idiomas."
        ],
        "improvements": ["SBOM (CycloneDX 1.5) e proveniência de compilação atualizados para v0.7.0."],
        "bug_fixes": ["Execução limpa dos testes do workspace Rust e verificação i18n."],
        "security_fixes": ["Alvos protegidos obrigatórios para contenção autónoma e auditoria zero-unsafe."],
        "migration_requirements": ["Preservação automática de binários e configurações."],
        "reboot_requirements": ["Reinício não obrigatório; recarga de slices systemd recomendada."]
    },
    "es-ES": {
        "new_features": [
            "Cinco Perfiles de Rendimiento configurables con compromisos explícitos y reversión.",
            "Slices systemd de Protección de Recursos que priorizan el reenvío de paquetes.",
            "Seis Modos Operacionales de IA con invariantes de objetivos protegidos.",
            "Informes Empresariales multiformato (PDF, CSV, JSON) en 14 tipos y 6 idiomas."
        ],
        "improvements": ["SBOM (CycloneDX 1.5) y procedencia de compilación actualizados para v0.7.0."],
        "bug_fixes": ["Pruebas limpias del workspace Rust y puerta i18n verificada."],
        "security_fixes": ["Objetivos protegidos obligatorios para contención autónoma y auditoría zero-unsafe."],
        "migration_requirements": ["Preservación automática de binarios y configuración."],
        "reboot_requirements": ["Reinicio no obligatorio; recarga de slices systemd recomendada."]
    },
    "de-DE": {
        "new_features": [
            "Fünf konfigurierbare Leistungsprofile mit expliziten Zielkonflikten und Rollback.",
            "Systemd-Ressourcenschutz-Slices mit Priorität für Paketweiterleitung.",
            "Sechs KI-Betriebsmodi mit geschützten Ziel-Invarianten.",
            "Multiformat-Unternehmensberichte (PDF, CSV, JSON) in 14 Typen und 6 Sprachen."
        ],
        "improvements": ["SBOM (CycloneDX 1.5) und Build-Provenienz für v0.7.0 aktualisiert."],
        "bug_fixes": ["Saubere Rust-Workspace-Tests und i18n-Gate verifiziert."],
        "security_fixes": ["Verbindliche geschützte Ziele für autonome Eindämmung und Zero-Unsafe-Audit."],
        "migration_requirements": ["Automatische Beibehaltung von Binärdateien und Konfiguration."],
        "reboot_requirements": ["Kein Neustart erforderlich; Neuladen der systemd-Slices empfohlen."]
    },
    "fr-FR": {
        "new_features": [
            "Cinq Profils de Performance configurables avec compromis explicites et retour arrière.",
            "Slices systemd de Protection des Ressources priorisant le transfert de paquets.",
            "Six Modes Opérationnels d IA avec invariants de cibles protégées.",
            "Rapports Entreprise multiformats (PDF, CSV, JSON) sur 14 types et 6 langues."
        ],
        "improvements": ["SBOM (CycloneDX 1.5) et provenance de compilation mis à jour pour v0.7.0."],
        "bug_fixes": ["Tests propres du workspace Rust et contrôle i18n vérifiés."],
        "security_fixes": ["Cibles protégées obligatoires pour le confinement autonome et audit zero-unsafe."],
        "migration_requirements": ["Préservation automatique des binaires et de la configuration."],
        "reboot_requirements": ["Redémarrage non obligatoire ; rechargement des slices systemd recommandé."]
    }
}
notes = {
    "version": "0.7.0",
    "release_date": "2026-12-22",
    "commit": git_commit,
    "architectures": ["amd64"],
    "minimum_version": "0.6.0",
    "requires_reboot": False,
    "categories": notes_by_loc["en-US"],
    "categories_by_locale": notes_by_loc,
}
(notes_dir / "notes.json").write_text(json.dumps(notes, indent=2, ensure_ascii=False) + "\n")

rc_dir = root / "dist/aegis-update-repository/channels/rc"
rc_dir.mkdir(parents=True, exist_ok=True)
(rc_dir / "amd64.json").write_text(json.dumps({
    "version": "0.7.0",
    "latest_version": "0.7.0",
    "channel": "rc",
    "architecture": "amd64",
    "published_at": now,
    "expires_at": now + 30 * 86400,
    "commit": git_commit,
    "minimum_version": "0.6.0",
    "requires_reboot": False,
    "manifest_url": "/releases/0.7.0/manifest.json",
    "signature_url": "/releases/0.7.0/manifest.sig",
    "release_notes": manifest["release_notes"],
}, indent=2) + "\n")

sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {"component": {"name": "aegis-firewall", "version": "0.7.0"}},
    "components": [{"name": b, "type": "application", "version": "0.7.0"} for b in bins],
}
(root / "dist/AEGIS-0.7.0-SBOM.json").write_text(json.dumps(sbom, indent=2) + "\n")
prov = {
    "product": "aegis-firewall",
    "version": "0.7.0",
    "commit": git_commit,
    "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
    "rust_profile": "release --locked",
    "external_crates": 0,
    "artifacts_count": len(bins),
    "agp_sha256": agp_sha,
}
(root / "dist/AEGIS-0.7.0-provenance.json").write_text(json.dumps(prov, indent=2) + "\n")
print("PACKAGED_070_OK", agp_sha, agp_path.stat().st_size)
