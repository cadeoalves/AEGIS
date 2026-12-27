<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, fmtBytes, fmtEpoch, notify } from '../api/client'
import { currentLocale, t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'

const loading = ref(false)
const generating = ref(false)
const reports = ref<any[]>([])
const form = reactive({ type: 'executive_summary', period: '7d', format: 'pdf' })

async function load() {
  loading.value = true
  try {
    const r = await api('/api/v1/reports')
    reports.value = r.reports || []
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function generate() {
  generating.value = true
  try {
    const r = await api('/api/v1/reports', 'POST', { type: form.type, period: form.period, format: form.format, locale: currentLocale.value })
    notify(t('vw_reports.generated', { id: r.id || 'ok' }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
  finally { generating.value = false }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_reports.title')" :subtitle="t('vw_reports.subtitle')" :status-label="tp('vw_reports.files_count', reports.length)" status-tone="ok" :loading="loading" @refresh="load" />
    <div class="grid g-3 mb-2">
      <MetricCard :label="t('vw_reports.mc_saved')" :value="reports.length" icon="file-text" tone="ok" />
      <MetricCard :label="t('vw_reports.mc_engine')" value="%PDF-1.4" :hint="t('vw_reports.mc_engine_hint')" icon="cpu" tone="accent" />
      <MetricCard :label="t('vw_reports.mc_storage')" :value="t('vw_reports.protected')" hint="/var/lib/aegis/reports/" icon="lock" tone="ok" />
    </div>
    <div class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_reports.builder_title') }}</h2></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_reports.report_type') }}</label>
          <select v-model="form.type" class="select">
            <option value="executive_summary">{{ t('vw_reports.type_executive') }}</option>
            <option value="firewall_performance">{{ t('vw_reports.type_performance') }}</option>
            <option value="dns_intelligence">{{ t('vw_reports.type_dns') }}</option>
            <option value="threat_detection">{{ t('vw_reports.type_active_defense') }}</option>
            <option value="ai_defense">{{ t('vw_reports.type_ai') }}</option>
            <option value="quantum_ready">{{ t('vw_reports.type_quantum') }}</option>
            <option value="high_availability">{{ t('vw_reports.type_ha') }}</option>
            <option value="wan_availability">{{ t('vw_reports.type_wan') }}</option>
            <option value="app_load_balancing">{{ t('vw_reports.type_lb') }}</option>
            <option value="autonomous_recovery">{{ t('vw_reports.type_recovery') }}</option>
            <option value="kernel_lifecycle">{{ t('vw_reports.type_kernel') }}</option>
            <option value="competitive_benchmark">{{ t('vw_reports.type_benchmark') }}</option>
            <option value="stability_72h">{{ t('vw_reports.type_stability') }}</option>
            <option value="phase18_acceptance">{{ t('vw_reports.type_compliance') }}</option>
          </select>
        </div>
        <div class="field"><label>{{ t('vw_reports.format') }}</label>
          <select v-model="form.format" class="select">
            <option value="pdf">PDF</option>
            <option value="csv">CSV</option>
            <option value="json">JSON</option>
          </select>
        </div>
        <div class="field"><label>{{ t('vw_reports.period') }}</label>
          <select v-model="form.period" class="select">
            <option value="24h">{{ t('vw_reports.period_24h') }}</option>
            <option value="7d">{{ t('vw_reports.period_7d') }}</option>
            <option value="30d">{{ t('vw_reports.period_30d') }}</option>
          </select>
        </div>
      </div>
      <div class="mt-2"><button class="btn btn-primary" :disabled="generating" @click="generate">{{ generating ? t('vw_reports.generating') : t('vw_reports.generate_now') }}</button></div>
    </div>
    <div class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_reports.history_title') }}</h2></div>
      <div v-if="reports.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>ID</th><th>{{ t('vw_reports.col_size') }}</th><th>{{ t('vw_reports.col_created') }}</th><th>SHA-256</th><th>{{ t('vw_reports.col_download') }}</th></tr></thead><tbody>
        <tr v-for="r in reports" :key="r.id">
          <td class="mono"><strong>{{ r.id }}</strong></td>
          <td>{{ fmtBytes(r.size_bytes ?? r.size) }}</td>
          <td>{{ fmtEpoch(r.created_at) }}</td>
          <td class="mono" style="max-width:180px;overflow:hidden;text-overflow:ellipsis">{{ (r.sha256 || '').slice(0, 16) }}…</td>
          <td><a class="btn btn-sm btn-primary" :href="r.download_url || `/api/v1/reports/${r.id}/download`" target="_blank">{{ t('vw_reports.download_pdf') }}</a></td>
        </tr>
      </tbody></table></div>
      <div v-else class="empty"><strong>{{ t('vw_reports.empty_title') }}</strong>{{ t('vw_reports.empty_desc') }}</div>
    </div>
  </div>
</template>
