<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { apiPoll, authUser, fmtBytes, fmtDuration } from '../api/client'
import { fmtLocaleDate, fmtLocaleNumber, t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'
import EChartBox from '../components/EChartBox.vue'

const emit = defineEmits<{ (e: 'navigate', id: string): void }>()
const snap = ref<any>(null)
const loading = ref(false)
const err = ref('')
const autoRefresh = ref(true)
const updStatus = ref<any>(null)
const aptSummary = ref<any>(null)
const aviSummary = ref<any>(null)
const dnsSummary = ref<any>(null)
const layerSummary = ref<any>(null)
let timer: number | null = null
const definitions = [
  { id: 'updates', label: 'vw_dash.upd_center_btn', w: 12, h: 2 },
  { id: 'status', label: 'common.status', w: 12, h: 1 },
  { id: 'wan', label: 'dashboard.wan_status', w: 3, h: 2 },
  { id: 'management', label: 'dashboard.mgmt_status', w: 3, h: 2 },
  { id: 'drops', label: 'dashboard.fw_drops', w: 3, h: 2 },
  { id: 'connections', label: 'dashboard.active_conns', w: 3, h: 2 },
  { id: 'traffic', label: 'vw_dash.iface_traffic', w: 12, h: 4 },
  { id: 'interfaces', label: 'vw_dash.interfaces_title', w: 12, h: 4 },
  { id: 'resources', label: 'vw_dash.sys_resources', w: 6, h: 4 },
  { id: 'dhcp', label: 'dashboard.dhcp_leases', w: 6, h: 4 },
  { id: 'services', label: 'vw_dash.catalog', w: 12, h: 3 },
  { id: 'dns', label: 'nav.dns-shield', w: 4, h: 2 },
  { id: 'ai', label: 'nav.ai', w: 4, h: 2 },
  { id: 'cve', label: 'vw_system.avi_unique_cves', w: 4, h: 2 },
  { id: 'layers', label: 'vw_hyperlayer.title', w: 4, h: 2 },
]
type Widget = { id: string; w: number; h: number }
const widths = [3, 4, 6, 8, 9, 12]
const defaultLayout = (): Widget[] => definitions.filter(d=>!['dns','ai','cve','layers'].includes(d.id)).map(({id,w,h}) => ({id,w,h}))
const storageKey = computed(() => 'aegis.dashboard.v1.' + (authUser.value?.username || 'local'))
function readLayout(): Widget[] {
  try {
    const raw = localStorage.getItem(storageKey.value)
    if (!raw) return defaultLayout()
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return defaultLayout()
    const seen = new Set<string>()
    return parsed.filter((v): v is Widget => !!v && definitions.some(d => d.id === v.id) && widths.includes(v.w) && Number.isInteger(v.h) && v.h >= 1 && v.h <= 8 && !seen.has(v.id) && !!seen.add(v.id))
  } catch { return defaultLayout() }
}
const layout = ref<Widget[]>(readLayout())
const editing = ref(false)
const editBackup = ref<Widget[]>([])
const adding = ref('')
const dragId = ref('')
const gridEl = ref<HTMLElement|null>(null)
const hiddenWidgets = computed(() => definitions.filter(d => !layout.value.some(w => w.id === d.id)))
function widgetLabel(id: string) { return t(definitions.find(d => d.id === id)?.label || 'dashboard.title') }
function startEdit() { editBackup.value = layout.value.map(w => ({...w})); editing.value = true }
function cancelEdit() { layout.value = editBackup.value; editing.value = false; adding.value = '' }
function saveLayout() { try { localStorage.setItem(storageKey.value, JSON.stringify(layout.value)) } catch { err.value = t('vw_dash.layout_error'); return }; editing.value = false; adding.value = '' }
function addWidget() {
  const d=hiddenWidgets.value.find(d=>d.id===adding.value)
  if (d) layout.value.push({id:d.id,w:d.w,h:d.h})
  adding.value=''
  void load()
}
function removeWidget(id: string){layout.value=layout.value.filter(w=>w.id!==id)}
function moveWidget(id: string, offset: number) {
  const i=layout.value.findIndex(w=>w.id===id), j=i+offset
  if(i<0 || j<0 || j>=layout.value.length)return
  const w=layout.value.splice(i,1)[0]; if(w)layout.value.splice(j,0,w)
}
function dropWidget(target: string) {
  const id=dragId.value; dragId.value=''
  const i=layout.value.findIndex(w=>w.id===id), j=layout.value.findIndex(w=>w.id===target)
  if(i<0 || j<0 || i===j)return
  const w=layout.value.splice(i,1)[0]; if(w)layout.value.splice(j,0,w)
}


function beginResize(ev: PointerEvent, widget: Widget) {
  if (!editing.value || !gridEl.value) return
  const el=ev.currentTarget as HTMLElement
  const col=gridEl.value.clientWidth/12
  const start={x:ev.clientX,y:ev.clientY,w:widget.w,h:widget.h}
  el.setPointerCapture(ev.pointerId)
  const move=(e:PointerEvent)=>{
    const ideal=start.w+(e.clientX-start.x)/col
    widget.w=widths.reduce((best,w)=>Math.abs(w-ideal)<Math.abs(best-ideal)?w:best,widths[0])
    widget.h=Math.max(1,Math.min(8,Math.round(start.h+(e.clientY-start.y)/70)))
  }
  const done=()=>{el.removeEventListener('pointermove',move);el.removeEventListener('pointerup',done);el.removeEventListener('pointercancel',done)}
  el.addEventListener('pointermove',move);el.addEventListener('pointerup',done);el.addEventListener('pointercancel',done)
}
function openUpdates(tab: string) {
  try { sessionStorage.setItem('aegis_upd_tab', tab) } catch {}
  emit('navigate', 'updates')
}

async function load() {
  loading.value = true
  err.value = ''
  try {
    const [s, u, apt, avi, dns, layers] = await Promise.all([
      apiPoll('/api/v1/asce/snapshot'),
      apiPoll('/api/v1/updates/status').catch(() => null),
      apiPoll('/api/v1/system/apt/upgradable').catch(() => null),
      apiPoll('/api/v1/avi/findings?limit=1').catch(() => null),
      layout.value.some(w=>w.id==='dns'||w.id==='ai') ? apiPoll('/api/v1/dns-shield').catch(()=>null) : null,
      layout.value.some(w=>w.id==='layers') ? apiPoll('/api/v1/security/layers').catch(()=>null) : null,
    ])
    snap.value = s
    updStatus.value = u
    aptSummary.value = apt
    aviSummary.value = avi
    dnsSummary.value = dns
    layerSummary.value = layers
  } catch (e: any) {
    err.value = e.message || t('errors.network')
  } finally {
    loading.value = false
  }
}

const wanIf = computed(() => (snap.value?.interfaces || []).find((i: any) => i.role === 'WAN'))
const mgmtIf = computed(() => (snap.value?.interfaces || []).find((i: any) => i.role === 'MGMT') || (snap.value?.interfaces || []).find((i: any) => i.role === 'LAN') || (snap.value?.interfaces || []).find((i: any) => i.role !== 'WAN' && i.ifname !== 'lo' && (i.ipv4 || []).length > 0))
const ramPct = computed(() => {
  const tot = snap.value?.system?.mem_total_bytes || 0
  return tot > 0 ? Math.round((snap.value.system.mem_used_bytes / tot) * 100) : 0
})
const diskPct = computed(() => {
  const tot = snap.value?.system?.disk_total_bytes || 0
  return tot > 0 ? Math.round((snap.value.system.disk_used_bytes / tot) * 100) : 0
})

const svcBreakdown = computed(() => {
  const list = snap.value?.services || []
  const active = list.filter((s: any) => s.active).length
  const inactive = list.length - active
  return { active, inactive, total: list.length }
})

const ifaceChartOption = computed(() => {
  const ifs = (snap.value?.interfaces || []).filter((i: any) => i.ifname !== 'lo')
  return {
    legend: { top: 0, right: 0 },
    xAxis: { type: 'category', data: ifs.map((i: any) => `${i.ifname} (${i.role})`) },
    yAxis: { type: 'value', name: 'MiB' },
    series: [
      { name: t('vw_dash.rx_mib'), type: 'bar', data: ifs.map((i: any) => Number(((i.rx_bytes || 0) / 1048576).toFixed(2))) },
      { name: t('vw_dash.tx_mib'), type: 'bar', data: ifs.map((i: any) => Number(((i.tx_bytes || 0) / 1048576).toFixed(2))) },
    ],
  }
})

const resourceChartOption = computed(() => ({
  tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
  xAxis: { type: 'value', max: 100, name: '%' },
  yAxis: { type: 'category', data: [t('vw_dash.disk_root'), t('vw_dash.ram_label')] },
  series: [
    { name: t('vw_dash.used_pct'), type: 'bar', barMaxWidth: 22, data: [diskPct.value, ramPct.value] },
  ],
}))

onMounted(() => {
  load()
  timer = window.setInterval(() => { if (autoRefresh.value) load() }, 10000)
})
onUnmounted(() => { if (timer !== null) clearInterval(timer) })
</script>

<template>
  <div class="container-fluid p-0">
    <PageHeader
      :title="t('dashboard.title')"
      :subtitle="t('dashboard.subtitle')"
      :status-label="snap ? t('vw_dash.status_summary', { version: snap.system?.version || '0.6.5', active: svcBreakdown.active, inactive: svcBreakdown.inactive }) : t('common.loading')"
      :status-tone="snap ? 'ok' : 'warn'"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <label style="font-size:12px;display:flex;align-items:center;gap:5px;white-space:nowrap">
          <input type="checkbox" v-model="autoRefresh" /> {{ t('dashboard.auto_refresh') }}
        </label>
        <button v-if="!editing" class="btn btn-primary btn-sm" @click="startEdit">{{ t('vw_dash.customize') }}</button>
        <button class="btn btn-sec btn-sm" @click="emit('navigate', 'asce')">{{ t('vw_dash.asce_drift') }}</button>
      </template>
    </PageHeader>

    <div v-if="err" class="notice warn mb-2">{{ err }}</div>

    <div v-if="editing" class="card mb-2">
      <div class="flex flex-wrap" style="gap:8px;align-items:center">
        <select v-model="adding" class="select" style="max-width:260px" :aria-label="t('vw_dash.add_widget')"><option value="">{{ t('vw_dash.add_widget') }}</option><option v-for="d in hiddenWidgets" :key="d.id" :value="d.id">{{ t(d.label) }}</option></select>
        <button class="btn btn-sec" :disabled="!adding" @click="addWidget">{{ t('vw_dash.add_widget') }}</button>
        <button class="btn btn-sec" @click="layout = defaultLayout()">{{ t('vw_dash.reset_layout') }}</button>
        <button class="btn btn-sec" @click="cancelEdit">{{ t('vw_dash.cancel_layout') }}</button>
        <button class="btn btn-primary" @click="saveLayout">{{ t('vw_dash.save_layout') }}</button>
      </div>
      <p class="muted mt-2">{{ t('vw_dash.edit_hint') }}</p>
    </div>
    <div ref="gridEl" class="dash-layout" :class="{ editing }">
      <section v-for="(widget, index) in layout" :key="widget.id" class="dash-widget" :class="{wide:widget.w===12}"
        :style="{ '--widget-width': widget.w, '--widget-height': widget.h * 70 + 'px' }"
        @dragover.prevent @drop.prevent="editing && dropWidget(widget.id)">
        <div v-if="editing" class="dash-widget-tools">
          <button type="button" class="btn btn-sm btn-sec dash-grip" draggable="true" @dragstart="dragId = widget.id; $event.dataTransfer?.setData('text/plain', widget.id)" @dragend="dragId = ''" :title="t('vw_dash.move_widget')">⠿ {{ widgetLabel(widget.id) }}</button>
          <div class="dash-size">
            <label>{{ t('vw_dash.width') }} <select v-model.number="widget.w" class="select"><option v-for="w in widths" :key="w" :value="w">{{ Math.round(w / 12 * 100) }}%</option></select></label>
            <label>{{ t('vw_dash.height') }} <input v-model.number="widget.h" class="input" type="number" min="1" max="8" @change="widget.h = Math.max(1, Math.min(8, Math.round(Number(widget.h) || 1)))" /></label>
            <button type="button" class="btn btn-sm btn-sec" :disabled="index === 0" :aria-label="t('vw_dash.move_up')" @click="moveWidget(widget.id,-1)">↑</button>
            <button type="button" class="btn btn-sm btn-sec" :disabled="index === layout.length - 1" :aria-label="t('vw_dash.move_down')" @click="moveWidget(widget.id,1)">↓</button>
            <button type="button" class="btn btn-sm btn-sec" :aria-label="t('vw_dash.remove_widget')" @click="removeWidget(widget.id)">×</button>
          </div>
        </div>
        <div class="dash-widget-body">
          <template v-if="widget.id === 'updates'">
<div v-if="updStatus" class="card mb-2" style="padding:12px 16px;border-left:4px solid var(--im-accent)">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
        <div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <strong>
              {{
                updStatus.progress?.active ? t('vw_dash.upd_in_progress', { version: updStatus.progress?.target_version || updStatus.target_version || '' }) :
                updStatus.check_meta?.signature_error ? t('vw_dash.upd_sig_failed') :
                updStatus.check_meta?.repository_error ? t('vw_dash.upd_repo_unavail') :
                updStatus.reboot_required && updStatus.state === 'COMPLETED' ? t('vw_dash.upd_reboot_req', { version: updStatus.installed_version }) :
                updStatus.state === 'RESTORED' ? t('vw_dash.upd_restored', { version: updStatus.installed_version }) :
                updStatus.state === 'CHECKING' ? t('vw_dash.upd_checking') :
                updStatus.state === 'AVAILABLE' ? t('vw_dash.upd_available', { version: updStatus.target_version || '' }) :
                updStatus.state === 'FAILED' ? t('vw_dash.upd_failed') :
                t('vw_dash.upd_current', { version: updStatus.installed_version || '' })
              }}
            </strong>
            <StatusPill v-if="(updStatus.check_meta?.target_security_advisories || []).length" :label="t('vw_dash.upd_security_badge')" tone="err" />
          </div>
          <div v-if="updStatus.state === 'AVAILABLE'" style="font-size:12px;color:var(--im-ink-muted);margin-top:4px">
            {{ t('vw_dash.upd_meta_line', { installed: updStatus.installed_version, available: updStatus.target_version || '', channel: updStatus.config?.channel || 'stable' }) }}
            <span v-if="updStatus.check_meta?.target_release_date"> · {{ fmtLocaleDate(updStatus.check_meta.target_release_date) }}</span>
            <span v-if="updStatus.check_meta?.last_successful_check"> · {{ fmtLocaleDate(updStatus.check_meta.last_successful_check) }}</span>
          </div>
          <div v-else-if="updStatus.check_meta?.repository_error" class="mono" style="font-size:11.5px;color:var(--im-err);margin-top:4px">
            {{ updStatus.check_meta.repository_error }}
          </div>
          <div style="font-size:12px;color:var(--im-ink-muted);margin-top:4px;display:flex;gap:10px;flex-wrap:wrap">
            <span>Debian: <strong>{{ (aptSummary?.upgradable || []).length }}</strong></span>
            <span>Security: <strong>{{ (aptSummary?.upgradable || []).filter((x: any) => x.security).length }}</strong></span>
            <span>Kernel: <strong>{{ (aptSummary?.upgradable || []).some((x: any) => String(x.package || '').startsWith('linux-image')) ? t('vw_dash.upd_kernel_pending') : t('vw_dash.upd_kernel_ok') }}</strong></span>
            <span v-if="aviSummary?.unique_cves !== undefined">CVE: <strong>{{ aviSummary.unique_cves }}</strong></span>
            <span v-if="updStatus.check_meta?.last_successful_check">{{ t('vw_dash.upd_last_verified') }}: {{ fmtLocaleDate(updStatus.check_meta.last_successful_check) }}</span>
          </div>
        </div>
        <div class="flex" style="gap:8px;flex-wrap:wrap">
          <button v-if="updStatus.state === 'AVAILABLE'" class="btn btn-sm btn-sec" @click="openUpdates('notes')">{{ t('vw_dash.upd_view_notes') }}</button>
          <button class="btn btn-sm btn-sec" @click="emit('navigate', 'vulnerability-intel')">AVI</button>
          <button class="btn btn-sm btn-primary" @click="openUpdates(updStatus.state === 'AVAILABLE' ? 'plan' : 'overview')">{{ updStatus.state === 'AVAILABLE' ? t('vw_dash.upd_install_now') : t('vw_dash.upd_center_btn') }}</button>
        </div>
      </div>
    </div>
          </template>
          <template v-if="widget.id === 'status'">
<div v-if="snap" style="font-size:12px;color:var(--im-ink-muted);margin-bottom:12px;display:flex;flex-wrap:wrap;gap:12px;align-items:center">
      <span>{{ t('common.status') }}: <strong>{{ fmtLocaleDate(snap.timestamp_epoch) }}</strong></span>
      <span>{{ t('vw_dash.host') }}: <code>{{ snap.system?.hostname }}</code></span>
      <span>{{ t('vw_dash.kernel') }}: <code>{{ snap.system?.kernel }}</code></span>
      <span>{{ t('vw_dash.uptime') }}: <strong>{{ fmtDuration(snap.system?.uptime_secs) }}</strong></span>
      <span>ASCE: <StatusPill :label="snap.reconciliation?.overall_status || 'UNKNOWN'" :tone="snap.reconciliation?.overall_status === 'IN_SYNC' ? 'ok' : 'warn'" /></span>
    </div>
          </template>
          <template v-if="widget.id === 'wan'">
<div @click="emit('navigate', 'interfaces')" style="cursor:pointer">
        <MetricCard :label="t('dashboard.wan_status')" :value="wanIf ? (wanIf.ipv4?.[0] || t('vw_dash.no_ip')) : t('vw_dash.not_assigned')" :hint="wanIf ? t('vw_dash.gw_hint', { ifname: wanIf.ifname, gw: wanIf.gateway || '—' }) : t('vw_dash.no_wan')" icon="globe" :tone="wanIf?.operstate === 'UP' ? 'ok' : 'warn'" />
      </div>
          </template>
          <template v-if="widget.id === 'management'">
<div @click="emit('navigate', 'interfaces')" style="cursor:pointer">
        <MetricCard :label="t('dashboard.mgmt_status')" :value="mgmtIf ? (mgmtIf.ipv4?.[0] || t('vw_dash.no_ip')) : t('vw_dash.unassigned')" :hint="mgmtIf ? t('vw_dash.mgmt_hint', { ifname: mgmtIf.ifname }) : '—'" icon="lock" :tone="mgmtIf?.operstate === 'UP' ? 'ok' : 'warn'" />
      </div>
          </template>
          <template v-if="widget.id === 'drops'">
<div @click="emit('navigate', 'firewall')" style="cursor:pointer">
        <MetricCard :label="t('dashboard.fw_drops')" :value="fmtLocaleNumber(snap?.counters?.wan_drops_pkts ?? 0)" :hint="`${fmtBytes(snap?.counters?.wan_drops_bytes || 0)}`" icon="shield" tone="accent" />
      </div>
          </template>
          <template v-if="widget.id === 'connections'">
<div @click="emit('navigate', 'connections')" style="cursor:pointer">
        <MetricCard :label="t('dashboard.active_conns')" :value="fmtLocaleNumber(snap?.system?.conntrack_count ?? 0)" :hint="t('vw_dash.conns_hint', { max: fmtLocaleNumber(snap?.system?.conntrack_max ?? null), load: fmtLocaleNumber(Number(snap?.system?.load1 ?? 0), 2) })" icon="activity" tone="accent" />
      </div>
          </template>
          <template v-if="widget.id === 'traffic'">
<div class="card mb-2">
      <div class="card-hdr">
        <div class="card-title">{{ t('vw_dash.iface_traffic') }}</div>
        <span class="pill muted">{{ t('vw_dash.echarts_live') }}</span>
      </div>
      <EChartBox :option="ifaceChartOption" :height="Math.max(120, widget.h * 70 - 70)" :has-data="(snap?.interfaces || []).length > 0" :empty-text="t('charts.no_series')" />
    </div>
          </template>
          <template v-if="widget.id === 'interfaces'">
<div class="card mb-2">
      <div class="card-hdr">
        <div class="card-title">{{ t('vw_dash.interfaces_title') }}</div>
        <button class="btn btn-sec btn-sm" @click="emit('navigate', 'interfaces')">{{ t('vw_dash.manage') }}</button>
      </div>
      <div class="tbl-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>{{ t('vw_dash.col_iface') }}</th>
              <th>{{ t('vw_dash.col_role') }}</th>
              <th>{{ t('vw_dash.col_state') }}</th>
              <th>{{ t('vw_dash.col_ipv4') }}</th>
              <th>{{ t('vw_dash.col_rx') }}</th>
              <th>{{ t('vw_dash.col_tx') }}</th>
              <th>{{ t('vw_dash.col_drops') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!(snap?.interfaces || []).length"><td colspan="7" class="empty">{{ t('common.no_data') }}</td></tr>
            <tr v-for="i in (snap?.interfaces || [])" :key="i.ifname">
              <td class="mono"><strong>{{ i.ifname }}</strong></td>
              <td><span class="pill muted">{{ i.role }}</span></td>
              <td><StatusPill :label="i.operstate" :tone="i.operstate === 'UP' ? 'ok' : 'warn'" /></td>
              <td class="mono">{{ i.ipv4?.[0] || '—' }}</td>
              <td class="mono">{{ fmtBytes(i.rx_bytes) }}</td>
              <td class="mono">{{ fmtBytes(i.tx_bytes) }}</td>
              <td class="mono">{{ fmtLocaleNumber((i.rx_dropped || 0) + (i.tx_dropped || 0)) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
          </template>
          <template v-if="widget.id === 'resources'">
<div class="card">
        <div class="card-hdr">
          <div class="card-title">{{ t('vw_dash.sys_resources') }}</div>
          <StatusPill :label="snap?.ntp?.synced ? t('vw_dash.ntp_sync') : t('vw_dash.ntp_unsync')" :tone="snap?.ntp?.synced ? 'ok' : 'warn'" />
        </div>
        <EChartBox :option="resourceChartOption" :height="Math.max(100, widget.h * 70 - 110)" :has-data="!!snap" />
        <div style="font-size:11.5px;color:var(--im-ink-muted);margin-top:6px;display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap">
          <span>{{ t('vw_dash.ram_label') }}: {{ ramPct }}% ({{ fmtBytes(snap?.system?.mem_used_bytes) }} / {{ fmtBytes(snap?.system?.mem_total_bytes) }})</span>
          <span>{{ t('vw_dash.disk_root') }}: {{ diskPct }}% ({{ fmtBytes(snap?.system?.disk_used_bytes) }} / {{ fmtBytes(snap?.system?.disk_total_bytes) }})</span>
        </div>
      </div>
          </template>
          <template v-if="widget.id === 'dhcp'">
<div class="card">
        <div class="card-hdr">
          <div class="card-title">{{ t('dashboard.dhcp_leases') }}</div>
          <button class="btn btn-sec btn-sm" @click="emit('navigate', 'dhcpv4')">{{ t('vw_dash.open_dhcp') }}</button>
        </div>
        <div class="tbl-wrap" v-if="(snap?.dhcpv4?.leases || []).length">
          <table class="tbl">
            <thead><tr><th>{{ t('vw_dash.col_ip') }}</th><th>{{ t('vw_dash.col_mac') }}</th><th>{{ t('vw_dash.col_hostname') }}</th></tr></thead>
            <tbody>
              <tr v-for="l in snap.dhcpv4.leases" :key="l.mac">
                <td class="mono">{{ l.ip }}</td>
                <td class="mono">{{ l.mac }}</td>
                <td>{{ l.hostname || '—' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty">{{ t('common.no_data') }}</div>
      </div>
          </template>
          <template v-if="widget.id === 'services'">
<div class="card">
      <div class="card-hdr">
        <div class="card-title">{{ t('vw_dash.services_title', { active: svcBreakdown.active, inactive: svcBreakdown.inactive }) }}</div>
        <button class="btn btn-sec btn-sm" @click="emit('navigate', 'services-catalog')">{{ t('vw_dash.catalog') }}</button>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:6px">
        <StatusPill v-for="s in (snap?.services || [])" :key="s.unit" :label="s.unit" :tone="s.active ? 'ok' : 'muted'" />
      </div>
    </div>
          </template>
          <template v-if="widget.id === 'dns'">
            <div @click="emit('navigate','dns-shield')" style="cursor:pointer"><MetricCard :label="t('vw_dnss.blocked')" :value="fmtLocaleNumber(dnsSummary?.stats?.blocked_queries)" :hint="t(dnsSummary?.enforcement?.redirect_verified ? 'vw_dnss.enforce_ready' : 'vw_dnss.enforce_pending')" icon="shield" :tone="dnsSummary?.enforcement?.redirect_verified?'ok':'warn'"/></div>
          </template>
          <template v-if="widget.id === 'ai'">
            <div @click="emit('navigate','ai')" style="cursor:pointer"><MetricCard :label="t('vw_dnss.ai_control')" :value="dnsSummary?.ai_mode || '—'" :hint="t(dnsSummary?.ai_observation?.automatic ? 'vw_dnss.ai_auto' : 'vw_dnss.ai_not_auto')" icon="sparkles" :tone="dnsSummary?.ai_observation?.automatic?'ok':'muted'"/></div>
          </template>
          <template v-if="widget.id === 'cve'">
            <div @click="emit('navigate','vulnerability-intel')" style="cursor:pointer"><MetricCard :label="t('vw_system.avi_unique_cves')" :value="fmtLocaleNumber(aviSummary?.unique_cves)" icon="shield-alert" tone="warn"/></div>
          </template>
          <template v-if="widget.id === 'layers'">
            <div @click="emit('navigate','hyperlayer')" style="cursor:pointer"><MetricCard :label="t('vw_hyperlayer.title')" :value="layerSummary?.deterministic_score == null ? '—' : layerSummary.deterministic_score + '/100'" icon="layers" tone="accent"/></div>
          </template>
        </div>
        <button v-if="editing" class="dash-resize" type="button" :title="t('vw_dash.resize_widget')" :aria-label="t('vw_dash.resize_widget')" @pointerdown.prevent="beginResize($event,widget)">◢</button>
      </section>
      <div v-if="!layout.length" class="empty">{{ t('vw_dash.empty_layout') }}</div>
    </div>
  </div>
</template>

<style scoped>
.dash-layout{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:12px;align-items:start}
.dash-widget{position:relative;grid-column:span var(--widget-width);min-width:0;border-radius:6px;overflow:hidden}
.dash-widget-body{min-height:var(--widget-height);max-height:var(--widget-height);overflow:auto}
.dash-widget-body > :deep(.card){margin-bottom:0!important;min-height:100%}
.dash-widget-body :deep(.tbl-wrap){overflow:auto}
.dash-layout.editing .dash-widget{border:1px dashed var(--im-accent);padding:4px}
.dash-widget-tools{display:flex;flex-wrap:wrap;gap:4px;padding:4px;justify-content:space-between;align-items:center}
.dash-resize{position:absolute;bottom:0;right:0;border:0;border-radius:4px 0 0;background:var(--im-accent);color:white;cursor:nwse-resize;touch-action:none;width:24px;height:24px;z-index:1}
.dash-grip{cursor:grab;max-width:100%;overflow:hidden;text-overflow:ellipsis}
.dash-size{display:flex;align-items:center;gap:4px;flex-wrap:wrap}
.dash-size label{display:flex;align-items:center;gap:3px;font-size:11px}
.dash-size .select,.dash-size .input{width:64px;min-width:0;padding:3px;font-size:11px}
@media(max-width:1000px){.dash-widget{grid-column:span 6}.dash-widget.wide{grid-column:span 12}}
@media(max-width:650px){.dash-widget{grid-column:span 12}}
</style>
