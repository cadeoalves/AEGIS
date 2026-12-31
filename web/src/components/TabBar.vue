<script setup lang="ts">
export interface TabItem { id: string; label: string; count?: number }
defineProps<{ tabs: TabItem[]; modelValue: string }>()
defineEmits<{ (e: 'update:modelValue', id: string): void }>()
</script>
<template>
  <div class="tabs" role="tablist">
    <button
      v-for="t in tabs"
      :key="t.id"
      type="button"
      role="tab"
      :aria-selected="modelValue === t.id"
      class="tab"
      :class="{ active: modelValue === t.id }"
      @click="$emit('update:modelValue', t.id)"
    >
      {{ t.label }}
      <span v-if="t.count !== undefined" class="tab-cnt">{{ t.count }}</span>
    </button>
  </div>
</template>
