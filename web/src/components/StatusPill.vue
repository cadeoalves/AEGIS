<script setup lang="ts">
defineProps<{ tone?: 'ok' | 'warn' | 'err' | 'info' | 'accent' | 'muted'; label: string }>()
</script>
<template>
  <span class="pill" :class="tone || 'muted'"><span class="pill-dot"></span>{{ label }}</span>
</template>
