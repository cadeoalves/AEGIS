<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, downloadText, fmtEpoch, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('overview')
const loading = ref(false)
const data = ref<any>(null)
const newToken = ref('')

const tabs = computed(() => [
  { id: 'overview', label: t('vw_labmonitor.tab_overview') },
  { id: 'history', label: t('vw_labmonitor.tab_history') },
  { id: 'failures', label: t('vw_labmonitor.tab_failures') },
  { id: 'token', label: t('vw_labmonitor.tab_token') },
])

const checkRows = computed(() => {
  const c = data.value?.checks || {}
  return ['gateway', 'internet', 'dns', 'https', 'dhcp', 'firewall', 'nat', 'isolation'].map((k) => ({
    key: k,
    ...(c[k] || { status: 'no_data' }),
  }))
})

function tone(st: string) {
  if (st === 'pass' || st === 'blocked') return 'ok'
  if (st === 'warn') return 'warn'
  if (st === 'fail') return 'err'
  return 'muted'
}

async function load() {
  loading.value = true
  try {
    data.value = await api('/api/v1/lab/monitor')
  } catch (e: any) {
    notify(e.message, 'err')
  } finally {
    loading.value = false
  }
}

async function rotateToken() {
  try {
    const r = await api('/api/v1/lab/token', 'POST', {})
    newToken.value = r.token || ''
    notify(t('vw_labmonitor.token_rotated'), 'ok')
    await load()
  } catch (e: any) {
    notify(e.message, 'err')
  }
}

function downloadJson() {
  downloadText('aegis-lab-monitor.json', JSON.stringify(data.value || {}, null, 2), 'application/json')
}

async function downloadCsv() {
  try {
    const res = await fetch('/api/v1/lab/monitor/csv', { credentials: 'include' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    downloadText('aegis-lab-monitor.csv', await res.text(), 'text/csv;charset=utf-8')
  } catch (e: any) {
    notify(e.message, 'err')
  }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      :title="t('vw_labmonitor.title')"
      :subtitle="t('vw_labmonitor.subtitle')"
      :status-label="data?.online ? t('vw_labmonitor.status_online') : t('vw_labmonitor.status_awaiting')"
      :status-tone="data?.online ? 'ok' : 'warn'"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-sec" @click="downloadJson">{{ t('vw_labmonitor.btn_export_json') }}</button>
        <button class="btn btn-sec" @click="downloadCsv">{{ t('vw_labmonitor.btn_export_csv') }}</button>
        <button class="btn btn-primary" @click="load">{{ t('vw_labmonitor.btn_refresh') }}</button>
      </template>
    </PageHeader>

    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_labmonitor.metric_client_status')" :value="data?.online ? t('vw_labmonitor.val_online') : t('vw_labmonitor.val_offline')" :hint="data?.client_ip || t('vw_labmonitor.no_ip_reported')" icon="activity" :tone="data?.online ? 'ok' : 'warn'" />
      <MetricCard label="Gateway / DNS" :value="data?.gateway || '—'" :hint="`DNS: ${data?.dns || '—'}`" icon="network" />
      <MetricCard :label="t('vw_labmonitor.metric_passed')" :value="data?.passed ?? 0" :hint="t('vw_labmonitor.metric_total_hint', { count: data?.total_results ?? 0 })" icon="shield" tone="ok" />
      <MetricCard :label="t('vw_labmonitor.metric_failed')" :value="data?.failed ?? 0" :hint="`CPU ${Number(data?.cpu_pct ?? 0).toFixed(1)}% · RAM ${Number(data?.mem_pct ?? 0).toFixed(1)}%`" icon="list" :tone="(data?.failed ?? 0) > 0 ? 'err' : 'ok'" />
    </div>

    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'overview'" class="card">
      <div class="card-head">
        <strong>{{ t('vw_labmonitor.overview_title') }}</strong>
        <span class="muted" style="font-size:12px">{{ t('vw_labmonitor.last_contact', { time: data?.last_seen_epoch ? fmtEpoch(data.last_seen_epoch) : t('vw_labmonitor.never') }) }}</span>
      </div>
      <div class="tbl-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>{{ t('vw_labmonitor.col_category') }}</th>
              <th>{{ t('vw_labmonitor.col_status') }}</th>
              <th>{{ t('vw_labmonitor.col_latency_ms') }}</th>
              <th>{{ t('vw_labmonitor.col_loss_pct') }}</th>
              <th>{{ t('vw_labmonitor.col_observed') }}</th>
              <th>{{ t('vw_labmonitor.col_updated') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in checkRows" :key="r.key">
              <td style="text-transform:uppercase;font-weight:600">{{ r.key }}</td>
              <td><StatusPill :label="r.status" :tone="tone(r.status)" /></td>
              <td>{{ r.latency_ms != null ? Number(r.latency_ms).toFixed(1) : '—' }}</td>
              <td>{{ r.packet_loss_pct != null ? Number(r.packet_loss_pct).toFixed(1) : '—' }}</td>
              <td class="mono" style="font-size:12px">{{ r.actual || '—' }}</td>
              <td>{{ r.timestamp_epoch ? fmtEpoch(r.timestamp_epoch) : '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-else-if="tab === 'history'" class="card">
      <div class="card-head"><strong>{{ t('vw_labmonitor.history_title') }}</strong></div>
      <div class="tbl-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>{{ t('vw_labmonitor.col_timestamp') }}</th>
              <th>{{ t('vw_labmonitor.col_test_id') }}</th>
              <th>{{ t('vw_labmonitor.col_category') }}</th>
              <th>{{ t('vw_labmonitor.col_status') }}</th>
              <th>{{ t('vw_labmonitor.col_destination') }}</th>
              <th>{{ t('vw_labmonitor.col_latency') }}</th>
              <th>{{ t('vw_labmonitor.col_result') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(h, idx) in (data?.history || [])" :key="idx">
              <td>{{ fmtEpoch(h.timestamp_epoch) }}</td>
              <td class="mono">{{ h.test_id }}</td>
              <td>{{ h.category }}</td>
              <td><StatusPill :label="h.status" :tone="tone(h.status)" /></td>
              <td class="mono">{{ h.destination }}</td>
              <td>{{ Number(h.latency_ms || 0).toFixed(1) }} ms</td>
              <td class="mono" style="font-size:11.5px">{{ h.actual || h.error || '—' }}</td>
            </tr>
            <tr v-if="!(data?.history || []).length">
              <td colspan="7" class="muted" style="text-align:center;padding:18px">{{ t('vw_labmonitor.empty_history') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-else-if="tab === 'failures'" class="card">
      <div class="card-head"><strong>{{ t('vw_labmonitor.failures_title') }}</strong></div>
      <div class="tbl-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>{{ t('vw_labmonitor.col_timestamp') }}</th>
              <th>{{ t('vw_labmonitor.col_test_id') }}</th>
              <th>{{ t('vw_labmonitor.col_category') }}</th>
              <th>{{ t('vw_labmonitor.col_destination') }}</th>
              <th>{{ t('vw_labmonitor.col_error') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(f, idx) in (data?.failures || [])" :key="idx">
              <td>{{ fmtEpoch(f.timestamp_epoch) }}</td>
              <td class="mono">{{ f.test_id }}</td>
              <td>{{ f.category }}</td>
              <td class="mono">{{ f.destination }}</td>
              <td style="color:#dc2626">{{ f.error || f.actual || 'fail' }}</td>
            </tr>
            <tr v-if="!(data?.failures || []).length">
              <td colspan="5" class="muted" style="text-align:center;padding:18px">{{ t('vw_labmonitor.empty_failures') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-else-if="tab === 'token'" class="card">
      <div class="card-head"><strong>{{ t('vw_labmonitor.token_title') }}</strong></div>
      <div style="padding:14px">
        <p class="muted" style="margin-top:0">{{ t('vw_labmonitor.token_desc') }}</p>
        <p><strong>{{ t('vw_labmonitor.token_state_label') }}</strong> {{ data?.token?.configured ? t('vw_labmonitor.token_configured', { prefix: data.token.prefix }) : t('vw_labmonitor.token_not_configured') }}</p>
        <button class="btn btn-primary" @click="rotateToken">{{ t('vw_labmonitor.btn_rotate_token') }}</button>
        <div v-if="newToken" class="alert-ok" style="margin-top:12px;padding:10px;border:1px solid #0891b2;border-radius:6px;background:rgba(8,145,178,0.08)">
          <div><strong>{{ t('vw_labmonitor.copy_once') }}</strong></div>
          <code style="word-break:break-all">{{ newToken }}</code>
        </div>
      </div>
    </div>
  </div>
</template>
