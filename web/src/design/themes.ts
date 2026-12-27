import { ref } from 'vue'

export type ThemePref = 'light' | 'dark' | 'system'

function readPref(): ThemePref {
  try {
    const v = localStorage.getItem('aegis_theme_pref') as ThemePref | null
    if (v === 'light' || v === 'dark' || v === 'system') return v
  } catch {}
  return 'light'
}

export const themePref = ref<ThemePref>(readPref())
export const resolvedTheme = ref<'light' | 'dark'>('light')

function computeEffective(p: ThemePref): 'light' | 'dark' {
  if (p === 'system' && typeof window !== 'undefined' && window.matchMedia) {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  }
  return p === 'dark' ? 'dark' : 'light'
}

export function applyTheme(p: ThemePref) {
  themePref.value = p
  const eff = computeEffective(p)
  resolvedTheme.value = eff
  document.documentElement.setAttribute('data-theme', eff)
  try {
    localStorage.setItem('aegis_theme_pref', p)
    localStorage.setItem('aegis_theme', eff)
  } catch {}
}

export function initTheme() {
  applyTheme(themePref.value)
  if (typeof window !== 'undefined' && window.matchMedia) {
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    mq.addEventListener?.('change', () => {
      if (themePref.value === 'system') applyTheme('system')
    })
  }
}
