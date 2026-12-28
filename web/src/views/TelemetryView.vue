<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { api, downloadText, fmtBytes, notify } from '../api/client'
import { t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import LineChart from '../charts/LineChart.vue'

const loading = ref(false)
const snap = ref<any>(null)
const hist = ref<any[]>([])
const catalog = ref<any[]>([])
const autoRefresh = ref(true)
let timer: any = null

async function load() {
  loading.value = true
  try {
    const [s, h, c] = await Promise.all([api('/api/v1/telemetry/snapshot'), api('/api/v1/telemetry/history'), api('/api/v1/telemetry/catalog')])
    snap.value = s; hist.value = h.samples || []; catalog.value = c.metrics || []
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

function toggleAuto() {
  autoRefresh.value = !autoRefresh.value
  if (autoRefresh.value) timer = setInterval(load, 10000)
  else if (timer) { clearInterval(timer); timer = null }
}

function exportCsv() {
  const lines = ['timestamp,cpu_percent,mem_used_bytes,loadavg_1m']
  for (const x of hist.value) lines.push(`${x.ts ?? ''},${x.cpu_percent ?? ''},${x.mem_used_bytes ?? ''},${x.loadavg_1m ?? ''}`)
  downloadText('aegis-telemetry-history.csv', lines.join('\n'), 'text/csv')
}

const cpuVals = computed(() => hist.value.map(x => Number(x.cpu_percent ?? 0)))
const memVals = computed(() => hist.value.map(x => Number(x.mem_percent ?? (x.mem_used_bytes && snap.value?.memory || { total_bytes: snap.value?.mem_total_bytes, available_bytes: (snap.value?.mem_total_bytes && snap.value?.mem_used_bytes != null) ? (snap.value.mem_total_bytes - snap.value.mem_used_bytes) : null }?.total_bytes ? (x.mem_used_bytes / snap.value.memory.total_bytes) * 100 : 0))))
const nicRows = computed(() => {
  const nics = snap.value?.network?.interfaces || snap.value?.interfaces || []
  return Array.isArray(nics) ? nics : Object.entries(nics).map(([name, v]: any) => ({ name, ...v }))
})

onMounted(() => { load(); timer = setInterval(load, 5000) })
onUnmounted(() => { if (timer) clearInterval(timer) })
</script>
<template>
  <div>
    <PageHeader :title="t('vw_telemetry.title')" :subtitle="t('vw_telemetry.subtitle')" :status-label="tp('vw_telemetry.samples_count', hist.length)" status-tone="ok" :loading="loading" @refresh="load">
      <template #actions>
        <button class="btn" :class="autoRefresh ? 'btn-ok' : 'btn-sec'" @click="toggleAuto">{{ autoRefresh ? t('vw_telemetry.auto_on') : t('vw_telemetry.auto_off') }}</button>
        <button class="btn btn-sec" @click="exportCsv">{{ t('common.export_csv') }}</button>
      </template>
    </PageHeader>
    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_telemetry.mc_load')" :value="snap?.system?.load_1m ?? t('common.na')" icon="cpu" tone="accent" />
      <MetricCard :label="t('vw_telemetry.mc_mem')" :value="fmtBytes(snap?.system?.memory_total_bytes)" :hint="t('vw_telemetry.free_hint', { size: fmtBytes((snap?.system?.memory_total_bytes && snap?.system?.memory_used_bytes != null) ? (snap.system.memory_total_bytes - snap.system.memory_used_bytes) : null) })" icon="database" tone="ok" />
      <MetricCard :label="t('vw_telemetry.mc_conntrack')" :value="snap?.firewall?.conntrack_entries ?? t('common.na')" :hint="t('vw_telemetry.max_hint', { max: snap?.firewall?.conntrack_max ?? t('common.na') })" icon="flame" tone="accent" />
      <MetricCard :label="t('vw_telemetry.mc_catalog')" :value="catalog.length" icon="trending" tone="info" />
    </div>
    <div class="grid g-2">
      <div class="card"><div class="card-hdr"><h2 class="card-title">{{ t('vw_telemetry.cpu_chart') }}</h2></div><LineChart :values="cpuVals" unit="%" :max-override="100" color="var(--accent)" /></div>
      <div class="card"><div class="card-hdr"><h2 class="card-title">{{ t('vw_telemetry.ram_chart') }}</h2></div><LineChart :values="memVals" unit="%" :max-override="100" color="var(--ok)" /></div>
    </div>
    <div class="card mt-2">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_telemetry.nic_counters') }}</h2></div>
      <div v-if="nicRows.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_telemetry.col_iface') }}</th><th>RX Bytes</th><th>TX Bytes</th><th>RX Packets</th><th>TX Packets</th></tr></thead><tbody>
        <tr v-for="n in nicRows" :key="n.name || n.interface"><td class="mono"><strong>{{ n.name || n.interface }}</strong></td><td>{{ fmtBytes(n.rx_bytes) }}</td><td>{{ fmtBytes(n.tx_bytes) }}</td><td>{{ n.rx_packets ?? t('common.na') }}</td><td>{{ n.tx_packets ?? t('common.na') }}</td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_telemetry.no_ifaces') }}</div>
    </div>
  </div>
</template>
