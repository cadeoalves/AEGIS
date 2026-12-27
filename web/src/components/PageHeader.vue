<script setup lang="ts">
import AppIcon from './AppIcon.vue'
import StatusPill from './StatusPill.vue'
defineProps<{
  title: string
  subtitle?: string
  statusLabel?: string
  statusTone?: 'ok' | 'warn' | 'err' | 'info' | 'accent' | 'muted'
  loading?: boolean
}>()
defineEmits<{ (e: 'refresh'): void }>()
</script>
<template>
  <div class="pg-hdr">
    <div>
      <h1>
        {{ title }}
        <StatusPill v-if="statusLabel" :label="statusLabel" :tone="statusTone" />
      </h1>
      <div v-if="subtitle" class="pg-sub">{{ subtitle }}</div>
    </div>
    <div class="pg-actions">
      <slot name="actions" />
      <button class="btn btn-sec" :disabled="loading" @click="$emit('refresh')">
        <AppIcon name="refresh" :size="14" /> {{ loading ? 'Atualizando…' : 'Atualizar' }}
      </button>
    </div>
  </div>
</template>
