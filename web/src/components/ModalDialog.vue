<script setup lang="ts">
import AppIcon from './AppIcon.vue'
defineProps<{ open: boolean; title: string }>()
defineEmits<{ (e: 'close'): void }>()
</script>
<template>
  <div v-if="open" class="overlay" @click.self="$emit('close')">
    <div class="modal" role="dialog" :aria-label="title">
      <div class="modal-hdr">
        <h3>{{ title }}</h3>
        <button class="btn-icon" @click="$emit('close')" aria-label="Fechar"><AppIcon name="x" :size="15" /></button>
      </div>
      <div class="modal-body"><slot /></div>
      <div v-if="$slots.footer" class="modal-foot"><slot name="footer" /></div>
    </div>
  </div>
</template>
