<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'

const loading = ref(false)
const data = ref<any>(null)
const form = reactive({ enabled: false, server_url: '', datasource_name: 'AEGIS Prometheus', org_id: 1, api_token: '' })

async function load() {
  loading.value = true
  try {
    const r = await api('/api/v1/integrations/grafana')
    data.value = r
    Object.assign(form, { enabled: !!r.enabled, server_url: r.server_url || '', datasource_name: r.datasource_name || 'AEGIS Prometheus', org_id: r.org_id || 1, api_token: '' })
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function save() {
  try {
    await api('/api/v1/integrations/grafana/config', 'POST', { ...form })
    notify(t('vw_grafana.saved'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader title="Grafana" :subtitle="t('vw_grafana.subtitle')" :status-label="data?.enabled ? t('vw_grafana.configured') : t('vw_grafana.not_configured')" :status-tone="data?.enabled ? 'info' : 'muted'" :loading="loading" @refresh="load" />
    <div class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_grafana.conn_title') }}</h2><StatusPill :label="data?.token_configured ? t('vw_grafana.token_stored') : t('vw_grafana.no_token')" :tone="data?.token_configured ? 'ok' : 'warn'" /></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_grafana.url_label') }}</label><input v-model="form.server_url" class="input" placeholder="https://grafana.empresa.local" /></div>
        <div class="field"><label>{{ t('vw_grafana.token_label') }}</label><input v-model="form.api_token" type="password" class="input" :placeholder="data?.token_configured ? t('vw_grafana.token_saved_ph') : 'glsa_...'" /></div>
        <div class="field"><label>{{ t('vw_grafana.ds_name') }}</label><input v-model="form.datasource_name" class="input" /></div>
        <div class="field"><label>{{ t('vw_grafana.org_id') }}</label><input v-model.number="form.org_id" type="number" min="1" class="input" /></div>
      </div>
      <div class="switch-row mt-2"><div><strong>{{ t('vw_grafana.enable_title') }}</strong><span>{{ t('vw_grafana.enable_hint') }}</span></div><input type="checkbox" class="toggle" v-model="form.enabled" /></div>
      <div class="mt-2"><button class="btn btn-primary" @click="save">{{ t('vw_grafana.save_config') }}</button></div>
    </div>
    <div class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_grafana.dashboards_title') }}</h2></div>
      <div class="grid g-2">
        <div v-for="d in data?.dashboards || []" :key="d.file" class="switch-row">
          <div><strong>{{ d.title }}</strong><span class="mono">{{ d.file }}</span></div>
          <a class="btn btn-sm btn-sec" :href="d.download_url" :download="d.file">{{ t('vw_grafana.download_json') }}</a>
        </div>
      </div>
    </div>
  </div>
</template>
