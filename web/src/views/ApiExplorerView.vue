<script setup lang="ts">
import { ref } from 'vue'
import { api } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'

const path = ref('/api/v1/system/status')
const out = ref('')
const err = ref('')
const presets = ['/api/v1/system/status', '/api/v1/telemetry/snapshot', '/api/v1/active-defense', '/api/v1/cloudflare', '/api/v1/security/layers', '/api/v1/openapi.json']

async function exec() {
  err.value = ''; out.value = ''
  try { out.value = JSON.stringify(await api(path.value), null, 2) }
  catch (e: any) { err.value = e.message }
}
</script>
<template>
  <div>
    <PageHeader :title="t('vw_apiexplorer.title')" :subtitle="t('vw_apiexplorer.subtitle')" :status-label="t('vw_apiexplorer.status_label')" status-tone="muted" @refresh="exec" />
    <div class="card">
      <div class="flex flex-wrap mb-2">
        <button v-for="p in presets" :key="p" class="chip" @click="path = p; exec()">{{ p }}</button>
      </div>
      <div class="flex">
        <input v-model="path" class="input mono" @keydown.enter="exec" />
        <button class="btn btn-primary" @click="exec">GET</button>
      </div>
      <div v-if="err" class="notice err mt-2">{{ err }}</div>
      <pre v-if="out" class="raw-code mt-2">{{ out }}</pre>
    </div>
  </div>
</template>
