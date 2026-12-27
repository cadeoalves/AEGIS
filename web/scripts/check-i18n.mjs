#!/usr/bin/env node
/**
 * AEGIS i18n validator (release-blocking).
 *  1. Base dictionaries: valid JSON, zero missing/extra keys, matching {placeholders}.
 *  2. Per-view fragments (src/i18n/views/*.json): all 6 locales present, identical key sets,
 *     matching placeholders, no empty values, plural pairs (.one/.other) complete,
 *     non-English locales not left identical to English for long prose (untranslated detection).
 *  3. Key usage: every t('key') / tp('key') referenced in src/ exists in en-US (base or fragments).
 *  4. Hardcoded user-facing strings in src/views/*.vue + App.vue templates and notify()/err literals.
 *     Strict mode (default) fails the build; `--report` only prints.
 */
import fs from 'node:fs'
import path from 'node:path'

const root = process.cwd()
const dir = path.resolve(root, 'src/i18n')
const locales = ['en-US', 'pt-BR', 'pt-PT', 'es-ES', 'de-DE', 'fr-FR']
const REPORT_ONLY = process.argv.includes('--report')
const JSON_OUT = process.argv.includes('--json')
const placeholders = s => [...String(s).matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',')

let errors = 0
const err = (...a) => { console.error('[i18n]', ...a); errors++ }

// ---- 1. base dictionaries
const dicts = {}
for (const code of locales) dicts[code] = JSON.parse(fs.readFileSync(path.join(dir, `${code}.json`), 'utf8'))
const baseKeys = Object.keys(dicts['en-US']).sort()
for (const code of locales) {
  const keys = Object.keys(dicts[code])
  const missing = baseKeys.filter(k => !(k in dicts[code]))
  const extra = keys.filter(k => !(k in dicts['en-US']))
  if (missing.length) err(`${code} missing keys:`, missing)
  if (extra.length) err(`${code} extra keys:`, extra)
  for (const k of baseKeys) if (k in dicts[code] && placeholders(dicts['en-US'][k]) !== placeholders(dicts[code][k])) err(`${code} placeholder mismatch on ${k}`)
}

// ---- 2. fragments
const allEn = { ...dicts['en-US'] }
const fragDir = path.join(dir, 'views')
const fragFiles = fs.existsSync(fragDir) ? fs.readdirSync(fragDir).filter(f => f.endsWith('.json')).sort() : []
let fragKeyCount = 0
const seenKeys = new Map()
for (const f of fragFiles) {
  let frag
  try { frag = JSON.parse(fs.readFileSync(path.join(fragDir, f), 'utf8')) } catch (e) { err(`${f} invalid JSON: ${e.message}`); continue }
  for (const code of locales) if (!frag[code] || typeof frag[code] !== 'object') err(`${f} missing locale ${code}`)
  const en = frag['en-US'] || {}
  const enKeys = Object.keys(en).sort()
  fragKeyCount += enKeys.length
  for (const k of enKeys) {
    if (k in dicts['en-US']) err(`${f} key ${k} collides with base dictionary`)
    if (seenKeys.has(k)) err(`${f} key ${k} duplicated in ${seenKeys.get(k)}`)
    seenKeys.set(k, f)
    allEn[k] = en[k]
    if (k.endsWith('.one') && !(k.replace(/\.one$/, '.other') in en)) err(`${f} plural ${k} lacks .other`)
  }
  for (const code of locales) {
    const d = frag[code] || {}
    const missing = enKeys.filter(k => !(k in d))
    const extra = Object.keys(d).filter(k => !(k in en))
    if (missing.length) err(`${f} ${code} missing:`, missing)
    if (extra.length) err(`${f} ${code} extra:`, extra)
    for (const k of enKeys) {
      if (!(k in d)) continue
      if (String(d[k]).trim() === '') err(`${f} ${code} empty value for ${k}`)
      if (placeholders(en[k]) !== placeholders(d[k])) err(`${f} ${code} placeholder mismatch on ${k}`)
      // untranslated prose detection: >= 3 words of letters, identical to English, in a non-English locale (skip proper product/protocol names)
      const CLEAN_BRANDS = /^(?:AEGIS\s+(?:Active Defense|Browser Shield|Content Shield|Defense Fabric|Open Threat Network(?:\s*\(Opt-In\))?|Update Agent\s*\(AGP\))|Cloudflare DNS Sync|Open Threat Network|Unbound DNS Resolver|Wake-on-LAN \(Magic Packet UDP\/9\)|Application Policy Graph \(APG\)|Via journald dnsmasq)$/
      if (code !== 'en-US' && d[k] === en[k] && !CLEAN_BRANDS.test(String(en[k])) && /[a-z]{3,}\s+[a-z]{2,}\s+[a-z]{2,}/i.test(String(en[k]).replace(/\{\w+\}/g, ''))) {
        err(`${f} ${code} appears untranslated for ${k}: "${en[k]}"`)
      }
    }
  }
}

// ---- 3. key usage
const srcFiles = []
const walk = p => { for (const e of fs.readdirSync(p, { withFileTypes: true })) { const fp = path.join(p, e.name); if (e.isDirectory()) walk(fp); else if (/\.(vue|ts)$/.test(e.name)) srcFiles.push(fp) } }
walk(path.resolve(root, 'src'))
const usedMissing = new Set()
for (const fp of srcFiles) {
  const txt = fs.readFileSync(fp, 'utf8')
  for (const m of txt.matchAll(/\bt\(\s*'([a-z0-9_.-]+)'/gi)) if (!(m[1] in allEn)) usedMissing.add(`${path.relative(root, fp)}: ${m[1]}`)
  for (const m of txt.matchAll(/\btp\(\s*'([a-z0-9_.-]+)'/gi)) if (!(`${m[1]}.other` in allEn)) usedMissing.add(`${path.relative(root, fp)}: ${m[1]}.other`)
}
for (const u of usedMissing) err(`referenced key missing in en-US: ${u}`)

// ---- 4. hardcoded user-facing strings
// Technical tokens that are legitimately identical across languages (protocols, products, units, identifiers).
const TECH = /^(?:[A-Z0-9][A-Za-z0-9+./:_#@-]*|[a-z0-9_.:/@#-]+|[-–—&·•|:/()%#*+→←↑↓✓✗×…,;!?=<>\[\]{}'"\s\d.]+)$/
const ALLOW_WORDS = new Set(['AEGIS', 'InManager', 'OPNsense', 'pfSense', 'WireGuard', 'OpenVPN', 'IPsec', 'Suricata', 'Unbound', 'dnsmasq', 'Chrony', 'Zabbix', 'Grafana', 'Prometheus', 'Cloudflare', 'OpenTelemetry', 'SNMPv3', 'Syslog', 'nftables', 'conntrack', 'Kea', 'ECharts', 'Apache', 'TPM', 'UEFI', 'HWRNG', 'ClamAV', 'YARA', 'XML', 'WAN', 'LAN', 'MGMT', 'RBAC', 'mTLS', 'ATG', 'ASCE', 'Conntrack', 'Connection', 'States', 'Reconciliation', 'State', 'Application', 'Nginx', 'File', 'Guardian', 'avg', 'IPS', 'NFQUEUE'])
function isTechnical(s) {
  if (/\/dev\/|@\d+#|^avg\(/.test(s)) return true
  const words = s.split(/\s+/).filter(Boolean)
  if (words.every(w => ALLOW_WORDS.has(w.replace(/[^A-Za-z0-9]/g, '')) || TECH.test(w))) return true
  return false
}
function stripTemplate(vue) {
  const m = vue.match(/<template>([\s\S]*)<\/template>\s*(?:<style[\s\S]*)?$/)
  return m ? m[1] : ''
}
const viewFiles = fs.readdirSync(path.resolve(root, 'src/views')).filter(f => f.endsWith('.vue')).map(f => path.resolve(root, 'src/views', f))
viewFiles.push(path.resolve(root, 'src/App.vue'))
const compDir = path.resolve(root, 'src/components')
if (fs.existsSync(compDir)) for (const f of fs.readdirSync(compDir)) if (f.endsWith('.vue')) viewFiles.push(path.join(compDir, f))
const inventory = []
let hardcodedTotal = 0
for (const fp of viewFiles) {
  const raw = fs.readFileSync(fp, 'utf8')
  const tpl = stripTemplate(raw).replace(/<!--[\s\S]*?-->/g, '').replace(/<pre[\s\S]*?<\/pre>/g, '').replace(/<code[\s\S]*?<\/code>/g, '').replace(/\{\{[\s\S]*?\}\}/g, ' ')
  const hits = []
  // text nodes
  for (const m of tpl.matchAll(/>([^<>]+)</g)) {
    const txt = m[1].replace(/&[a-z]+;/g, ' ').trim()
    if (!txt || !/[A-Za-zÀ-ÿ]{2,}/.test(txt) || isTechnical(txt)) continue
    hits.push(txt)
  }
  // static user-facing attributes
  for (const m of tpl.matchAll(/\s(?:title|subtitle|placeholder|label|aria-label|alt|status-label|empty|confirm-text|hint|description|heading)="([^"]+)"/g)) {
    const txt = m[1].trim()
    if (!/[A-Za-zÀ-ÿ]{2,}/.test(txt) || isTechnical(txt)) continue
    hits.push(txt)
  }
  // script literals in notify()/error assignment/confirm()
  const script = (raw.match(/<script[^>]*>([\s\S]*?)<\/script>/) || [, ''])[1]
  for (const m of script.matchAll(/\b(?:notify|confirm|alert)\(\s*(['`])((?:(?!\1).)*)\1/g)) {
    const txt = m[2].replace(/\$\{[^}]*\}/g, ' ').trim()
    if (!/[A-Za-zÀ-ÿ]{2,}/.test(txt) || isTechnical(txt)) continue
    hits.push(txt)
  }
  const usesT = /\bt\(\s*'/.test(raw)
  hardcodedTotal += hits.length
  inventory.push({ view: path.relative(path.resolve(root, 'src'), fp), uses_i18n: usesT, hardcoded: hits.length, samples: hits.slice(0, 8) })
}
const offenders = inventory.filter(i => i.hardcoded > 0)
if (JSON_OUT) fs.writeFileSync(path.resolve(root, 'i18n-audit.json'), JSON.stringify({ base_keys: baseKeys.length, fragment_files: fragFiles.length, fragment_keys: fragKeyCount, hardcoded_total: hardcodedTotal, files: inventory }, null, 2))
if (offenders.length) {
  for (const o of offenders) console.error(`[i18n] hardcoded (${o.hardcoded}) ${o.view}: ${o.samples.map(s => JSON.stringify(s)).join(' | ')}`)
  if (!REPORT_ONLY) errors++
}
if (errors > 0) { console.error(`[i18n] FAILED with ${errors} error group(s); hardcoded strings: ${hardcodedTotal} in ${offenders.length} file(s)`); process.exit(1) }
console.log(`[i18n] OK: ${locales.length} locales x ${baseKeys.length} base keys + ${fragKeyCount} fragment keys in ${fragFiles.length} view fragments; hardcoded user-facing strings: ${hardcodedTotal}`)
