<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n'
const props = withDefaults(defineProps<{ modelValue: string; label?: string; allowEmpty?: boolean; includeLoopback?: boolean; disabled?: boolean }>(), { allowEmpty: false, includeLoopback: false, disabled: false })
const emit = defineEmits<{ (e: 'update:modelValue', value: string): void }>()
const rows = ref<{ name: string; role?: string }[]>([])
const loading = ref(true)
const error = ref('')
const options = computed(() => rows.value.filter(r => props.includeLoopback || r.name !== 'lo'))
const unavailable = computed(() => !!props.modelValue && !options.value.some(r => r.name === props.modelValue))
async function load() {
  loading.value = true; error.value = ''
  try {
    const r = await api('/api/v1/interfaces')
    if (!Array.isArray(r?.interfaces)) throw new Error(t('vw_network.logical_load_error'))
    rows.value = r.interfaces.filter((i: any) => typeof i?.name === 'string' && i.name)
  } catch (e: any) { rows.value = []; error.value = e.message || t('vw_network.logical_load_error') }
  finally { loading.value = false }
}
onMounted(load)
</script>
<template>
  <select class="select mono" :aria-label="label || t('vw_network.col_interface')" :value="modelValue" :title="error || undefined"
    :disabled="disabled || loading || !!error" @change="emit('update:modelValue', ($event.target as HTMLSelectElement).value)">
    <option value="" :disabled="!allowEmpty">{{ error ? t('vw_network.logical_load_error') : allowEmpty ? t('vw_network.any_interface') : t('vw_network.select_interface') }}</option>
    <option v-if="unavailable" :value="modelValue">{{ modelValue }} — {{ t('vw_network.interface_not_observed') }}</option>
    <option v-for="i in options" :key="i.name" :value="i.name">{{ i.name }}{{ i.role ? ' — ' + i.role : '' }}</option>
  </select>
</template>
