<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import TabBar from '../components/TabBar.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('overview')
const loading = ref(false)
const cfg = ref<any>(null)
const rawMetrics = ref('')
const search = ref('')
const form = reactive({ enabled: true, scrape_interval_secs: 15, auth_mode: 'session_or_token' })

const tabs = computed(() => [
  { id: 'overview', label: t('vw_prometheus.tab_overview') },
  { id: 'catalog', label: t('vw_prometheus.tab_catalog') },
  { id: 'raw', label: t('vw_prometheus.tab_raw') },
])

async function load() {
  loading.value = true
  try {
    const [c, m] = await Promise.all([api('/api/v1/integrations/prometheus'), api('/api/v1/monitoring/prometheus')])
    cfg.value = c
    Object.assign(form, { enabled: !!c.enabled, scrape_interval_secs: c.scrape_interval_secs || 15, auth_mode: c.auth_mode || 'session_or_token' })
    rawMetrics.value = m.metrics || ''
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function save() {
  try {
    await api('/api/v1/integrations/prometheus/config', 'POST', { ...form })
    notify(t('vw_prometheus.saved'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

const parsedMetrics = computed(() => {
  const rows: { name: string; type: string; help: string; value: string }[] = []
  let lastHelp = ''; let lastType = 'gauge'
  for (const line of rawMetrics.value.split('\n')) {
    if (line.startsWith('# HELP ')) lastHelp = line.slice(7).split(' ').slice(1).join(' ')
    else if (line.startsWith('# TYPE ')) lastType = line.slice(7).split(' ')[1] || 'gauge'
    else if (line && !line.startsWith('#')) {
      const idx = line.lastIndexOf(' ')
      if (idx > 0) rows.push({ name: line.slice(0, idx), type: lastType, help: lastHelp, value: line.slice(idx + 1) })
    }
  }
  const q = search.value.trim().toLowerCase()
  return rows.filter(r => !q || r.name.toLowerCase().includes(q) || r.help.toLowerCase().includes(q))
})

onMounted(load)
</script>
<template>
  <div>
    <PageHeader
      title="Prometheus / OpenMetrics"
      :subtitle="t('vw_prometheus.subtitle')"
      :status-label="form.enabled ? t('vw_prometheus.active') : t('vw_prometheus.disabled')"
      :status-tone="form.enabled ? 'ok' : 'muted'"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <a class="btn btn-sec" href="/api/v1/integrations/prometheus/scrape.yml" download="aegis-prometheus.yml">{{ t('vw_prometheus.download_scrape') }}</a>
      </template>
    </PageHeader>

    <div class="grid g-3 mb-2">
      <MetricCard :label="t('vw_prometheus.mc_endpoint')" value="/metrics" :hint="t('vw_prometheus.mc_endpoint_hint')" icon="database" tone="ok" />
      <MetricCard :label="t('vw_prometheus.mc_series')" :value="parsedMetrics.length" :hint="t('vw_prometheus.mc_series_hint')" icon="activity" tone="accent" />
      <MetricCard :label="t('vw_prometheus.mc_interval')" :value="`${form.scrape_interval_secs}s`" :hint="t('vw_prometheus.mc_interval_hint')" icon="trending" tone="accent" />
    </div>

    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'overview'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_prometheus.exporter_title') }}</h2></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_prometheus.scrape_interval') }}</label><input v-model.number="form.scrape_interval_secs" type="number" min="5" max="300" class="input" /></div>
        <div class="field"><label>{{ t('vw_prometheus.auth_label') }}</label><select v-model="form.auth_mode" class="select"><option value="session_or_token">{{ t('vw_prometheus.auth_session') }}</option><option value="mtls">{{ t('vw_prometheus.auth_mtls') }}</option></select></div>
      </div>
      <div class="switch-row mt-2"><div><strong>{{ t('vw_prometheus.enable_exporter') }}</strong><span>{{ t('vw_prometheus.enable_exporter_hint') }}</span></div><input type="checkbox" class="toggle" v-model="form.enabled" /></div>
      <div class="mt-2"><button class="btn btn-primary" @click="save">{{ t('vw_prometheus.save_config') }}</button></div>
    </div>

    <div v-else-if="tab === 'catalog'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_prometheus.structured_title') }}</h2><input v-model="search" class="input" style="max-width:280px" :placeholder="t('vw_prometheus.filter_ph')" /></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_prometheus.col_metric') }}</th><th>{{ t('vw_prometheus.col_type') }}</th><th>{{ t('vw_prometheus.col_value') }}</th><th>{{ t('vw_prometheus.col_desc') }}</th></tr></thead><tbody>
        <tr v-for="(r, i) in parsedMetrics" :key="i"><td class="mono">{{ r.name }}</td><td><StatusPill :label="r.type" tone="info" /></td><td class="mono"><strong>{{ r.value }}</strong></td><td>{{ r.help }}</td></tr>
      </tbody></table></div>
    </div>

    <div v-else class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_prometheus.raw_title') }}</h2></div>
      <pre class="raw-code">{{ rawMetrics }}</pre>
    </div>
  </div>
</template>
