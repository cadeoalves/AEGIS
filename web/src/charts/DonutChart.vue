<script setup lang="ts">
import { computed } from 'vue'
const props = defineProps<{ value: number; max?: number; label: string; color?: string }>()
const pct = computed(() => Math.max(0, Math.min(100, (props.value / (props.max || 100)) * 100)))
const r = 42
const circ = 2 * Math.PI * r
const offset = computed(() => circ - (pct.value / 100) * circ)
</script>
<template>
  <div style="display:flex;flex-direction:column;align-items:center;gap:6px">
    <svg width="110" height="110" viewBox="0 0 110 110">
      <circle cx="55" cy="55" :r="r" fill="none" stroke="var(--bg-hover)" stroke-width="11" />
      <circle cx="55" cy="55" :r="r" fill="none" :stroke="color || 'var(--accent)'" stroke-width="11"
        stroke-linecap="round" :stroke-dasharray="circ" :stroke-dashoffset="offset" transform="rotate(-90 55 55)" />
      <text x="55" y="54" text-anchor="middle" dominant-baseline="central" font-size="20" font-weight="700" fill="var(--text-primary)">{{ Math.round(pct) }}%</text>
    </svg>
    <span style="font-size:12px;color:var(--text-muted);font-weight:600">{{ label }}</span>
  </div>
</template>
