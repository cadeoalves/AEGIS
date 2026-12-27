<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { ALL_ITEMS } from '../router/menu'
import { t } from '../i18n'
import AppIcon from './AppIcon.vue'
const props = defineProps<{ open: boolean }>()
const emit = defineEmits<{ (e: 'close'): void; (e: 'select', id: string): void }>()
const q = ref('')
watch(() => props.open, (v) => { if (v) q.value = '' })
const results = computed(() => {
  const s = q.value.trim().toLowerCase()
  return ALL_ITEMS.filter(i => !s || i.label.toLowerCase().includes(s) || i.group.toLowerCase().includes(s) || i.desc.toLowerCase().includes(s)).slice(0, 14)
})
</script>
<template>
  <div v-if="open" class="overlay" @click.self="emit('close')">
    <div class="modal palette" role="dialog" :aria-label="t('vw_cmdpalette.aria_label')">
      <div class="modal-body">
        <div class="flex">
          <AppIcon name="search" :size="16" />
          <input v-model="q" class="input" :placeholder="t('vw_cmdpalette.search_placeholder')" autofocus @keydown.esc="emit('close')" />
        </div>
        <div class="palette-list">
          <button v-for="r in results" :key="r.id" class="palette-item" @click="emit('select', r.id); emit('close')">
            <div>
              <strong>{{ r.label }}</strong>
              <div class="card-sub">{{ r.desc }}</div>
            </div>
            <span class="pill muted">{{ r.group }}</span>
          </button>
          <div v-if="!results.length" class="empty">{{ t('vw_cmdpalette.empty') }}</div>
        </div>
      </div>
    </div>
  </div>
</template>
