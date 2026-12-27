<script setup lang="ts">
import AppIcon from './AppIcon.vue'
defineProps<{
  label: string
  value: string | number
  hint?: string
  icon?: string
  tone?: 'accent' | 'ok' | 'warn' | 'err' | 'info' | 'muted'
}>()
</script>
<template>
  <div class="kpi">
    <div class="kpi-top">
      <span class="kpi-label">{{ label }}</span>
      <span v-if="icon" class="kpi-ico" :class="tone || 'accent'"><AppIcon :name="icon" :size="16" /></span>
    </div>
    <div class="kpi-val">{{ value }}</div>
    <div v-if="hint" class="kpi-hint">{{ hint }}</div>
  </div>
</template>
