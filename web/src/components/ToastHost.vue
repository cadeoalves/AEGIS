<script setup lang="ts">
import { toasts } from '../api/client'
</script>
<template>
  <div class="toast-host" aria-live="polite">
    <div v-for="t in toasts" :key="t.id" class="toast-item" :class="t.kind">{{ t.text }}</div>
  </div>
</template>
