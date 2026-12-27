/** Centralized InManager Corporate Chart Theme (no neon, no purple/pink). */
export function getChartTheme(dark = false) {
  return {
    colors: ['#0891b2', '#2563eb', '#059669', '#d97706', '#dc2626', '#475569'],
    background: dark ? '#1e293b' : '#ffffff',
    gridLine: dark ? '#334155' : '#e2e8f0',
    axisText: dark ? '#94a3b8' : '#64748b',
    tooltipBg: dark ? '#0f172a' : '#ffffff',
    tooltipBorder: dark ? '#475569' : '#cbd5e1',
    tooltipText: dark ? '#f1f5f9' : '#0f172a',
  }
}
