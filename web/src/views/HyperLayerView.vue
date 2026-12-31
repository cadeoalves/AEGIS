<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { api, notify, authUser } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import BarChart from '../charts/BarChart.vue'
import DrawerPanel from '../components/DrawerPanel.vue'
import { findMenuItem } from '../router/menu'

const emit=defineEmits<{(e:'navigate',id:string,interfaceTab?:string):void}>()
const controls: Record<string,string[]> = {
  L1:['interfaces','os-kernel','diagnostics'],
  L2:['interfaces','zones','nac','devices'],
  L3:['firewall','nat','routing','sdwan'],
  L4:['firewall','connections','qos','adaptive-defense'],
  L5:['session-security','vpn','users'],
  L6:['certificates','quantum','protocol-center'],
  L7:['dns-shield','content-shield','ids','haproxy-lb'],
  L8:['devices','threatintel','active-defense','adaptive-defense'],
  L9:['users','nac','certificates','ha'],
  L10:['ai','audit','updates','backup','protocol-center'],
}
const state=(l:any)=>l?.state||l?.status||'unknown'
const stateLabel=(l:any)=>t(`vw_hyperlayer.state_`+(['active','healthy','partial','degraded','observed','limited','unknown'].includes(state(l)) ? state(l) : 'unknown'))
const tone=(l:any): 'ok'|'warn'|'muted' => ['active','healthy'].includes(state(l))?'ok':['partial','degraded','limited'].includes(state(l))?'warn':'muted'
function modules(l:any){return (controls[l?.id]||[]).map(id=>findMenuItem(id)).filter(m=>m && (!m.adminOnly || authUser.value?.role==='Administrator'))}
function moduleLabel(id:string, fallback:string){const key=`nav.${id}`;const label=t(key);return label===key?fallback:label}
function navigate(id:string){const tab=id==='interfaces' && selected.value?.id==='L2'?'vlans':undefined;selected.value=null;emit('navigate',id,tab)}
const loading = ref(false)
const data = ref<any>(null)
const selected = ref<any>(null)
const monitor = ref<any>(null)
const monitorLayers = ref<string[]>([])
const monitorInterval = ref(3600)
const monitorSaving = ref(false)
const monitorError = ref('')
let monitorTimer: ReturnType<typeof setInterval> | undefined
const layerIds = Array.from({ length: 10 }, (_, i) => 'L' + (i + 1))
const admin = computed(() => authUser.value?.role === 'Administrator')
const monitorStatus = computed(() => {
  const state = String(monitor.value?.state || 'idle')
  const known = ['idle','disabled','waiting_provider','budget_paused','storage_error','running','completed','provider_error']
  const key = 'vw_hyperlayer.monitor_state_' + (known.includes(state) ? state : 'idle')
  return t(key)
})
async function loadMonitor(resetDraft = true) {
  try {
    monitor.value = await api('/api/v1/security/layers/monitor')
    if (resetDraft) {
      monitorLayers.value = [...(monitor.value.config?.layers || [])]
      monitorInterval.value = monitor.value.config?.interval_secs || 3600
    }
    monitorError.value = ''
  } catch (e: any) { monitorError.value = e.message }
}
async function saveMonitor() {
  if (!admin.value || monitorSaving.value) return
  monitorSaving.value = true
  try {
    monitor.value = await api('/api/v1/security/layers/monitor', 'POST', { layers: monitorLayers.value, interval_secs: monitorInterval.value })
    monitorLayers.value = [...monitor.value.config.layers]
    monitorError.value = ''
    notify(t('vw_hyperlayer.monitor_saved'), 'ok')
  } catch (e: any) { monitorError.value = e.message; notify(e.message, 'err') }
  finally { monitorSaving.value = false }
}
function toggleMonitor(id: string, event: Event) {
  const checked = (event.target as HTMLInputElement).checked
  monitorLayers.value = checked ? [...new Set([...monitorLayers.value, id])] : monitorLayers.value.filter(x => x !== id)
}


async function load() {
  loading.value = true
  try { data.value = await api('/api/v1/security/layers') }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

const bars = computed(() => (data.value?.layers || []).map((l: any) => ({
  label: `${l.id} ${l.name}`,
  value: l.coverage_score ?? l.score ?? 0,
  color: tone(l)==='ok'?'var(--ok)':tone(l)==='warn'?'var(--warn)':'var(--text-muted)',
})))

onMounted(() => { load(); loadMonitor(); monitorTimer = setInterval(() => { if (!monitorSaving.value) loadMonitor(false) }, 15000) })
onUnmounted(() => { if (monitorTimer) clearInterval(monitorTimer) })
</script>
<template>
  <div>
    <PageHeader :title="t('vw_hyperlayer.title')" :subtitle="t('vw_hyperlayer.subtitle')" :status-label="t('vw_hyperlayer.score_badge', { score: data?.deterministic_score ?? data?.score ?? 0 })" :status-tone="(data?.deterministic_score || data?.score || 0) >= 70 ? 'ok' : 'warn'" :loading="loading" @refresh="() => { load(); loadMonitor() }" />
    <div class="card mb-2"><div class="card-hdr"><h2 class="card-title">{{ t('vw_hyperlayer.chart_title') }}</h2></div><BarChart :data="bars" :max-override="100" unit="%" /></div>
    <div class="card mb-2">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_hyperlayer.monitor_title') }}</h2><StatusPill :label="monitorStatus" :tone="monitor?.state === 'completed' ? 'ok' : 'muted'" /></div>
      <p class="card-sub">{{ t('vw_hyperlayer.monitor_notice') }}</p>
      <div v-if="monitorError" class="notice warn">{{ monitorError }}</div>
      <div v-if="monitor" class="flex flex-wrap" style="gap:12px;align-items:center">
        <label>{{ t('vw_hyperlayer.monitor_interval') }} <input v-model.number="monitorInterval" type="number" min="900" max="86400" step="900" class="input" style="max-width:130px" :disabled="!admin || monitorSaving" /></label>
        <span>{{ t('vw_hyperlayer.monitor_selected', { count: monitorLayers.length }) }}</span>
        <button v-if="admin" class="btn btn-sec" :disabled="monitorSaving" @click="monitorLayers = [...layerIds]">{{ t('vw_hyperlayer.monitor_all') }}</button>
        <button v-if="admin" class="btn btn-sec" :disabled="monitorSaving" @click="monitorLayers = []">{{ t('vw_hyperlayer.monitor_none') }}</button>
        <button v-if="admin" class="btn btn-primary" @click="saveMonitor" :disabled="monitorSaving || monitorInterval < 900 || monitorInterval > 86400">{{ t('vw_hyperlayer.monitor_save') }}</button>
      </div>
      <div v-if="monitor?.last_report?.ok" class="mt-2">
        <strong>{{ t('vw_hyperlayer.monitor_last') }} — {{ (monitor.last_report.layers || []).join(', ') }}</strong>
        <div class="card-sub">{{ new Date(monitor.last_report.timestamp * 1000).toLocaleString() }} · {{ monitor.last_report.model }}</div>
        <p style="white-space:pre-wrap">{{ monitor.last_report.reply }}</p>
      </div>
    </div>
    <div class="card mb-2">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_hyperlayer.interface_monitor_title') }}</h2><StatusPill v-if="monitor?.interface_sample" :label="stateLabel(monitor.interface_sample)" :tone="tone(monitor.interface_sample)" /></div>
      <p class="card-sub">{{ t('vw_hyperlayer.interface_monitor_hint') }}</p>
      <div v-if="monitor?.interface_sample?.timestamp" class="card-sub">{{ t('vw_hyperlayer.interface_last_sample') }}: {{ new Date(monitor.interface_sample.timestamp * 1000).toLocaleString() }}</div>
      <div v-if="monitor?.interface_sample?.rows?.length" class="tbl-wrap">
        <table class="tbl"><thead><tr><th>{{ t('vw_network.col_interface') }}</th><th>{{ t('vw_network.col_type') }}</th><th>{{ t('vw_network.col_role') }}</th><th>{{ t('vw_network.col_state') }}</th><th>RX / TX ({{ t('vw_network.col_errors') }})</th><th>{{ t('vw_hyperlayer.interface_dropped') }}</th></tr></thead>
          <tbody><tr v-for="i in monitor.interface_sample.rows" :key="i.kind + ':' + i.name">
            <td class="mono">{{ i.name }}</td><td>{{ i.kind }}</td><td>{{ i.role || '—' }}</td>
            <td><StatusPill :label="i.state" :tone="i.state === 'up' || i.state === 'observed' ? 'ok' : i.state === 'down' || i.state === 'not_observed' ? 'warn' : 'muted'" /></td>
            <td class="mono">{{ i.rx_errors ?? '—' }} / {{ i.tx_errors ?? '—' }}</td><td class="mono">{{ i.rx_dropped ?? '—' }} / {{ i.tx_dropped ?? '—' }}</td>
          </tr></tbody>
        </table>
      </div>
      <div v-else class="empty">{{ t('vw_hyperlayer.interface_no_sample') }}</div>
    </div>
    <div class="grid g-2">
      <div v-for="l in data?.layers || []" :key="l.id" class="card" style="cursor:pointer;margin:0" @click="selected = l">
        <div class="flex between">
          <strong>{{ l.id }} — {{ l.name }}</strong>
          <StatusPill :label="`${l.coverage_score == null ? '—' : l.coverage_score + '%'} · ${stateLabel(l)}`" :tone="tone(l)" />
        </div>
        <div class="card-sub mt-1">{{ l.evidence || l.summary || l.description || t('vw_hyperlayer.click_details') }}</div>
        <div class="card-sub mt-1">{{ l.limitations }}</div>
        <div v-if="monitor?.config?.layers?.includes(l.id)" class="card-sub mt-1">{{ t('vw_hyperlayer.monitor_layer_enabled') }}</div>
        <div class="flex flex-wrap mt-2" style="gap:6px"><button class="btn btn-sec btn-sm" @click.stop="selected = l">{{ t('vw_hyperlayer.configure') }}</button></div>
      </div>
    </div>
    <DrawerPanel :open="!!selected" :title="selected ? `${selected.id} — ${selected.name}` : ''" @close="selected = null">
      <div v-if="selected">
        <div class="tbl-wrap"><table class="tbl"><tbody>
          <tr><td>{{ t('vw_hyperlayer.drawer_layer') }}</td><td class="mono">{{ selected.id }}</td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_status') }}</td><td><StatusPill :label="stateLabel(selected)" :tone="tone(selected)" /></td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_score') }}</td><td><strong>{{ selected.coverage_score == null ? '—' : selected.coverage_score + '/100' }}</strong></td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_summary') }}</td><td>{{ selected.evidence || selected.summary || selected.description || '-' }}</td></tr>
          <tr><td>{{ t('vw_hyperlayer.limitations') }}</td><td>{{ selected.limitations || '—' }}</td></tr>
        </tbody></table></div>
        <div class="card mt-2"><h2 class="card-title">{{ t('vw_hyperlayer.configure') }}</h2><p class="card-sub">{{ t('vw_hyperlayer.configure_hint') }}</p>
          <div v-if="monitor" class="switch-row mb-2">
            <div><strong>{{ t('vw_hyperlayer.monitor_layer') }}</strong><span>{{ t('vw_hyperlayer.monitor_notice') }}</span></div>
            <input type="checkbox" class="toggle" :aria-label="t('vw_hyperlayer.monitor_layer')" :checked="monitorLayers.includes(selected.id)" @change="toggleMonitor(selected.id, $event)" :disabled="!admin || monitorSaving" />
          </div>
          <button v-if="monitor && admin" class="btn btn-primary btn-sm mb-2" @click="saveMonitor" :disabled="monitorSaving || monitorInterval < 900 || monitorInterval > 86400">{{ t('vw_hyperlayer.monitor_save') }}</button>
          <div class="flex flex-wrap" style="gap:8px"><button v-for="m in modules(selected)" :key="m!.id" class="btn btn-sec" @click="navigate(m!.id)">{{ moduleLabel(m!.id,m!.label) }}</button></div>
        </div>
      </div>
    </DrawerPanel>
  </div>
</template>
