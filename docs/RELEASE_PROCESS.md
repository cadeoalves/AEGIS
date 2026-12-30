# Processo de Release — AEGIS

Canais suportados: `nightly` → `alpha` → `beta` → `rc` → `stable` → `lts` (e `security`).

1. Validate (`fmt`, `clippy`, secret scan) e Build (`--release --locked`).
2. Testes unitários, integração e suíte de segurança do atualizador.
3. Geração do SBOM (`CycloneDX 1.5`) e manifesto versionado (`schema_version = 1`).
4. Assinatura **Ed25519 offline** do manifesto e metadados TUF (`root`, `targets`, `snapshot`, `timestamp`).
5. Publicação em staging, teste real de atualização + rollback em VM dedicada.
6. Promoção explícita para o canal autorizado (nunca automática para `stable`).

## Empacotador parametrizado (candidatos AGP binários)

O script `scripts/release-prepare.py` substitui a necessidade de copiar os scripts
históricos com versões fixas. Não modifica os scripts de releases anteriores.
Ele **não assina, não publica e não instala**. A chave privada fica exclusivamente
com o operador de assinatura offline. O script valida a combinação de versões
do backend e frontend, o canal, o conjunto explícito de 15 executáveis AMD64 e
os hashes de todos os artefatos. Nunca sobrescreve diretórios de releases.

1. Compile o checkout de release com a versão e commit corretos; execute os testes.
   O commit declarado deve corresponder ao checkout. O operador precisa confirmar
   que os executáveis pertencem a esse build (o cabeçalho ELF não comprova proveniência).
2. Consulte `python3 scripts/release-prepare.py prepare --help`. Informe o diretório
   dos binários, um diretório de staging novo, notas de release, canal, identificador
   da chave pública, versão mínima e commit de build. O resultado contém apenas
   o manifesto ainda não assinado e os artefatos verificados por hash.
3. O operador de assinatura offline revisa o manifesto e fornece a assinatura
   destacada `manifest.sig` pelo procedimento de gerenciamento de chaves aprovado.
4. Consulte `python3 scripts/release-prepare.py seal --help`. Com um manifesto
   assinado e a chave **pública** de confiança, o script verifica a assinatura,
   a validade temporal e os hashes, e monta o AGP com manifesto e assinatura
   interna. O resultado ainda exige assinatura destacada do AGP e de `SHA256SUMS`
   pelo operador offline. Este estado **não é um release publicado**.
5. Confirme ambas as assinaturas externas, confira os hashes e execute homologação
   nativa online e offline em QA, incluindo rollback. Só então publique a release
   e os metadados do canal autorizado. Não promova um RC para stable.

Escopo: pacote dos 15 binários atualizáveis pelo AGP. ISO, clientes adicionais,
componentes do SO, unidades systemd, migrações e demais arquivos de instalação
precisam do fluxo de empacotamento e testes apropriado quando forem modificados.
O SBOM gerado inventaria os binários e seus hashes; não é uma análise completa
transitiva das dependências Rust, JavaScript ou do Debian. Os testes usam apenas
executáveis sintéticos e uma chave efêmera de teste, nunca chaves de release.

Teste: `PYTHONDONTWRITEBYTECODE=1 python3 tests/lab/test-release-prepare.py -v`.
