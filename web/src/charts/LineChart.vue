<script setup lang="ts">
import { computed } from 'vue'
const props = defineProps<{
  values: number[]
  labels?: string[]
  color?: string
  unit?: string
  height?: number
  maxOverride?: number
}>()
const w = 640
const h = computed(() => props.height || 180)
const pad = { l: 44, r: 16, t: 16, b: 26 }
const maxVal = computed(() => props.maxOverride ?? Math.max(10, ...props.values, 1))
const points = computed(() => {
  if (!props.values.length) return []
  const iw = w - pad.l - pad.r
  const ih = h.value - pad.t - pad.b
  return props.values.map((v, i) => {
    const x = pad.l + (props.values.length === 1 ? iw / 2 : (i / (props.values.length - 1)) * iw)
    const y = pad.t + ih - (Math.max(0, Math.min(v, maxVal.value)) / maxVal.value) * ih
    return { x, y, v }
  })
})
const linePath = computed(() => points.value.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' '))
const areaPath = computed(() => {
  if (!points.value.length) return ''
  const base = h.value - pad.b
  const last = points.value[points.value.length - 1]
  const first = points.value[0]
  return `${linePath.value} L${last.x.toFixed(1)},${base} L${first.x.toFixed(1)},${base} Z`
})
</script>
<template>
  <svg :viewBox="`0 0 ${w} ${h}`" style="width:100%;height:auto;display:block" role="img">
    <g v-for="t in 4" :key="t">
      <line :x1="pad.l" :x2="w - pad.r" :y1="pad.t + ((h - pad.t - pad.b) * (t - 1)) / 3" :y2="pad.t + ((h - pad.t - pad.b) * (t - 1)) / 3" stroke="var(--border)" stroke-dasharray="3,3" />
      <text :x="pad.l - 6" :y="pad.t + ((h - pad.t - pad.b) * (t - 1)) / 3 + 4" text-anchor="end" font-size="10" fill="var(--text-muted)">
        {{ ((maxVal * (4 - t)) / 3).toFixed(maxVal <= 10 ? 1 : 0) }}{{ unit || '' }}
      </text>
    </g>
    <path v-if="areaPath" :d="areaPath" :fill="color || 'var(--accent)'" fill-opacity="0.14" />
    <path v-if="linePath" :d="linePath" fill="none" :stroke="color || 'var(--accent)'" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round" />
    <circle v-for="(p, idx) in points" :key="idx" :cx="p.x" :cy="p.y" r="3" :fill="color || 'var(--accent)'">
      <title>{{ (labels && labels[idx]) || idx }}: {{ p.v }}{{ unit || '' }}</title>
    </circle>
    <text v-if="!values.length" :x="w / 2" :y="h / 2" text-anchor="middle" font-size="12" fill="var(--text-muted)">Sem amostras históricas coletadas ainda</text>
  </svg>
</template>
