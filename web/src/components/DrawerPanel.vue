<script setup lang="ts">
import AppIcon from './AppIcon.vue'
defineProps<{ open: boolean; title: string; subtitle?: string }>()
defineEmits<{ (e: 'close'): void }>()
</script>
<template>
  <div v-if="open" class="drawer-bg" @click.self="$emit('close')">
    <div class="drawer" role="dialog" :aria-label="title">
      <div class="modal-hdr">
        <div>
          <h3>{{ title }}</h3>
          <div v-if="subtitle" class="card-sub">{{ subtitle }}</div>
        </div>
        <button class="btn-icon" @click="$emit('close')" aria-label="Fechar"><AppIcon name="x" :size="15" /></button>
      </div>
      <div class="modal-body" style="flex:1"><slot /></div>
    </div>
  </div>
</template>
