<script setup lang="ts">
import { computed } from 'vue'
export interface BarDatum { label: string; value: number; color?: string }
const props = defineProps<{ data: BarDatum[]; maxOverride?: number; unit?: string }>()
const maxVal = computed(() => props.maxOverride ?? Math.max(1, ...props.data.map(d => d.value)))
</script>
<template>
  <div v-if="data.length" style="display:flex;flex-direction:column;gap:9px">
    <div v-for="d in data" :key="d.label" style="display:grid;grid-template-columns:150px 1fr 56px;gap:10px;align-items:center;font-size:12.2px">
      <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--text-secondary)" :title="d.label">{{ d.label }}</span>
      <div style="height:10px;background:var(--bg-hover);border-radius:999px;overflow:hidden">
        <div :style="{ width: Math.max(2, (d.value / maxVal) * 100) + '%', height: '100%', background: d.color || 'var(--accent)', borderRadius: '999px' }"></div>
      </div>
      <strong style="text-align:right;font-variant-numeric:tabular-nums">{{ d.value }}{{ unit || '' }}</strong>
    </div>
  </div>
  <div v-else class="empty">Sem dados disponíveis para exibir no gráfico.</div>
</template>
