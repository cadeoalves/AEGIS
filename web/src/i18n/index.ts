import { ref } from 'vue'
import enUS from './en-US.json'
import ptBR from './pt-BR.json'
import ptPT from './pt-PT.json'
import esES from './es-ES.json'
import deDE from './de-DE.json'
import frFR from './fr-FR.json'

export type LocaleCode = 'en-US' | 'pt-BR' | 'pt-PT' | 'es-ES' | 'de-DE' | 'fr-FR'

export const LOCALES: { code: LocaleCode; label: string; short: string }[] = [
  { code: 'en-US', label: 'English (US)', short: 'EN' },
  { code: 'pt-BR', label: 'Português (BR)', short: 'PT-BR' },
  { code: 'pt-PT', label: 'Português (PT)', short: 'PT-PT' },
  { code: 'es-ES', label: 'Español (ES)', short: 'ES' },
  { code: 'de-DE', label: 'Deutsch (DE)', short: 'DE' },
  { code: 'fr-FR', label: 'Français (FR)', short: 'FR' },
]

const DICTS: Record<LocaleCode, Record<string, string>> = {
  'en-US': { ...enUS },
  'pt-BR': { ...ptBR },
  'pt-PT': { ...ptPT },
  'es-ES': { ...esES },
  'de-DE': { ...deDE },
  'fr-FR': { ...frFR },
}

// Per-view locale fragments: web/src/i18n/views/<View>.json = { "en-US": {...}, "pt-BR": {...}, ... }
// Keeps each view's translations isolated (no shared-file conflicts) and is validated by scripts/check-i18n.mjs.
const FRAGMENTS = import.meta.glob('./views/*.json', { eager: true, import: 'default' }) as Record<string, Partial<Record<LocaleCode, Record<string, string>>>>
for (const frag of Object.values(FRAGMENTS)) {
  for (const code of Object.keys(DICTS) as LocaleCode[]) {
    Object.assign(DICTS[code], frag[code] || {})
  }
}

/** Plural helper: picks `${key}.one` / `${key}.other` using Intl.PluralRules for the active locale. */
export function tp(key: string, count: number, params?: Record<string, string | number>): string {
  let cat = 'other'
  try { cat = new Intl.PluralRules(currentLocale.value).select(count) } catch { /* default */ }
  const k = cat === 'one' ? `${key}.one` : `${key}.other`
  return t(k, { count, ...(params || {}) })
}

function detectInitialLocale(): LocaleCode {
  try {
    const saved = localStorage.getItem('aegis_locale') as LocaleCode | null
    if (saved && DICTS[saved]) return saved
  } catch {
    // ignore storage access errors
  }
  const nav = (typeof navigator !== 'undefined' && (navigator.language || (navigator.languages && navigator.languages[0]))) || 'en-US'
  const low = nav.toLowerCase()
  if (low.startsWith('pt-br')) return 'pt-BR'
  if (low.startsWith('pt')) return 'pt-PT'
  if (low.startsWith('es')) return 'es-ES'
  if (low.startsWith('de')) return 'de-DE'
  if (low.startsWith('fr')) return 'fr-FR'
  return 'en-US'
}

export const currentLocale = ref<LocaleCode>(detectInitialLocale())
document.documentElement.setAttribute('lang', currentLocale.value)

export function setLocale(code: LocaleCode) {
  const valid: LocaleCode = DICTS[code] ? code : 'en-US'
  currentLocale.value = valid
  document.documentElement.setAttribute('lang', valid)
  try {
    localStorage.setItem('aegis_locale', valid)
  } catch {
    // ignore storage access errors
  }
}

export function t(key: string, params?: Record<string, string | number>): string {
  let msg = DICTS[currentLocale.value]?.[key] ?? DICTS['en-US']?.[key] ?? key
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      msg = msg.replaceAll(`{${k}}`, String(v))
    }
  }
  return msg
}

export function fmtLocaleNumber(n: number | null | undefined, digits = 0): string {
  if (n === null || n === undefined || Number.isNaN(n)) return t('common.na')
  try {
    return new Intl.NumberFormat(currentLocale.value, { maximumFractionDigits: digits }).format(n)
  } catch {
    return String(n)
  }
}

export function fmtLocaleDate(ts?: number | string | null): string {
  if (!ts) return t('common.never')
  const d = typeof ts === 'string' ? new Date(ts) : new Date(ts * 1000)
  if (Number.isNaN(d.getTime())) return String(ts)
  try {
    return new Intl.DateTimeFormat(currentLocale.value, { dateStyle: 'short', timeStyle: 'medium' }).format(d)
  } catch {
    return d.toISOString()
  }
}
