<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { apiPoll, fmtBytes, fmtDuration } from '../api/client'
import { fmtLocaleDate, fmtLocaleNumber, t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'
import EChartBox from '../components/EChartBox.vue'

const emit = defineEmits<{ (e: 'navigate', id: string): void }>()
const snap = ref<any>(null)
const lab = ref<any>(null)
const loading = ref(false)
const err = ref('')
const autoRefresh = ref(true)
const updStatus = ref<any>(null)
const aptSummary = ref<any>(null)
const aviSummary = ref<any>(null)
let timer: number | null = null

function openUpdates(tab: string) {
  try { sessionStorage.setItem('aegis_upd_tab', tab) } catch {}
  emit('navigate', 'updates')
}

async function load() {
  loading.value = true
  err.value = ''
  try {
    const [s, l, u, apt, avi] = await Promise.all([
      apiPoll('/api/v1/asce/snapshot'),
      apiPoll('/api/v1/lab/monitor').catch(() => null),
      apiPoll('/api/v1/updates/status').catch(() => null),
      apiPoll('/api/v1/system/apt/upgradable').catch(() => null),
      apiPoll('/api/v1/avi/findings?limit=1').catch(() => null),
    ])
    snap.value = s
    lab.value = l
    updStatus.value = u
    aptSummary.value = apt
    aviSummary.value = avi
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

const labLatencySeries = computed(() => {
  return (lab.value?.history || lab.value?.recent || []).filter((x: any) => typeof x.latency_ms === 'number' && x.latency_ms > 0).slice(-24)
})

const latencyChartOption = computed(() => {
  const rows = labLatencySeries.value
  return {
    legend: { top: 0, right: 0 },
    xAxis: { type: 'category', data: rows.map((r: any) => new Date((r.timestamp_epoch || 0) * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })) },
    yAxis: { type: 'value', name: 'ms' },
    series: [
      {
        name: t('charts.latency'),
        type: 'line',
        smooth: false,
        areaStyle: { opacity: 0.1 },
        data: rows.map((r: any) => Number(r.latency_ms.toFixed(2))),
      },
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
        <button class="btn btn-sec btn-sm" @click="emit('navigate', 'asce')">{{ t('vw_dash.asce_drift') }}</button>
        <button class="btn btn-sec btn-sm" @click="emit('navigate', 'lab-monitor')">{{ t('vw_dash.lab_monitor') }}</button>
      </template>
    </PageHeader>

    <div v-if="err" class="notice warn mb-2">{{ err }}</div>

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

    <div v-if="snap" style="font-size:12px;color:var(--im-ink-muted);margin-bottom:12px;display:flex;flex-wrap:wrap;gap:12px;align-items:center">
      <span>{{ t('common.status') }}: <strong>{{ fmtLocaleDate(snap.timestamp_epoch) }}</strong></span>
      <span>{{ t('vw_dash.host') }}: <code>{{ snap.system?.hostname }}</code></span>
      <span>{{ t('vw_dash.kernel') }}: <code>{{ snap.system?.kernel }}</code></span>
      <span>{{ t('vw_dash.uptime') }}: <strong>{{ fmtDuration(snap.system?.uptime_secs) }}</strong></span>
      <span>ASCE: <StatusPill :label="snap.reconciliation?.overall_status || 'UNKNOWN'" :tone="snap.reconciliation?.overall_status === 'IN_SYNC' ? 'ok' : 'warn'" /></span>
    </div>

    <div class="grid g-4 mb-2">
      <div @click="emit('navigate', 'interfaces')" style="cursor:pointer">
        <MetricCard :label="t('dashboard.wan_status')" :value="wanIf ? (wanIf.ipv4?.[0] || t('vw_dash.no_ip')) : t('vw_dash.not_assigned')" :hint="wanIf ? t('vw_dash.gw_hint', { ifname: wanIf.ifname, gw: wanIf.gateway || '—' }) : t('vw_dash.no_wan')" icon="globe" :tone="wanIf?.operstate === 'UP' ? 'ok' : 'warn'" />
      </div>
      <div @click="emit('navigate', 'interfaces')" style="cursor:pointer">
        <MetricCard :label="t('dashboard.mgmt_status')" :value="mgmtIf ? (mgmtIf.ipv4?.[0] || t('vw_dash.no_ip')) : t('vw_dash.unassigned')" :hint="mgmtIf ? t('vw_dash.mgmt_hint', { ifname: mgmtIf.ifname }) : '—'" icon="lock" :tone="mgmtIf?.operstate === 'UP' ? 'ok' : 'warn'" />
      </div>
      <div @click="emit('navigate', 'firewall')" style="cursor:pointer">
        <MetricCard :label="t('dashboard.fw_drops')" :value="fmtLocaleNumber(snap?.counters?.wan_drops_pkts ?? 0)" :hint="`${fmtBytes(snap?.counters?.wan_drops_bytes || 0)}`" icon="shield" tone="accent" />
      </div>
      <div @click="emit('navigate', 'connections')" style="cursor:pointer">
        <MetricCard :label="t('dashboard.active_conns')" :value="fmtLocaleNumber(snap?.system?.conntrack_count ?? 0)" :hint="t('vw_dash.conns_hint', { max: fmtLocaleNumber(snap?.system?.conntrack_max ?? null), load: fmtLocaleNumber(Number(snap?.system?.load1 ?? 0), 2) })" icon="activity" tone="accent" />
      </div>
    </div>

    <div class="grid g-2 mb-2">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">{{ t('vw_dash.iface_traffic') }}</div>
          <span class="pill muted">{{ t('vw_dash.echarts_live') }}</span>
        </div>
        <EChartBox :option="ifaceChartOption" :height="210" :has-data="(snap?.interfaces || []).length > 0" :empty-text="t('charts.no_series')" />
      </div>
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">{{ t('vw_dash.lab_latency') }}</div>
          <span class="pill muted">{{ lab?.client_online ? t('vw_dash.online') : t('vw_dash.no_sync') }}</span>
        </div>
        <EChartBox :option="latencyChartOption" :height="210" :has-data="labLatencySeries.length > 0" :empty-text="t('charts.no_series')" />
      </div>
    </div>

    <!-- Full-width Interfaces table prevents column clipping at 1366x768 -->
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

    <div class="grid g-2 mb-2">
      <div class="card">
        <div class="card-hdr">
          <div class="card-title">{{ t('vw_dash.sys_resources') }}</div>
          <StatusPill :label="snap?.ntp?.synced ? t('vw_dash.ntp_sync') : t('vw_dash.ntp_unsync')" :tone="snap?.ntp?.synced ? 'ok' : 'warn'" />
        </div>
        <EChartBox :option="resourceChartOption" :height="140" :has-data="!!snap" />
        <div style="font-size:11.5px;color:var(--im-ink-muted);margin-top:6px;display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap">
          <span>{{ t('vw_dash.ram_label') }}: {{ ramPct }}% ({{ fmtBytes(snap?.system?.mem_used_bytes) }} / {{ fmtBytes(snap?.system?.mem_total_bytes) }})</span>
          <span>{{ t('vw_dash.disk_root') }}: {{ diskPct }}% ({{ fmtBytes(snap?.system?.disk_used_bytes) }} / {{ fmtBytes(snap?.system?.disk_total_bytes) }})</span>
        </div>
      </div>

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
    </div>

    <div class="card">
      <div class="card-hdr">
        <div class="card-title">{{ t('vw_dash.services_title', { active: svcBreakdown.active, inactive: svcBreakdown.inactive }) }}</div>
        <button class="btn btn-sec btn-sm" @click="emit('navigate', 'services-catalog')">{{ t('vw_dash.catalog') }}</button>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:6px">
        <StatusPill v-for="s in (snap?.services || [])" :key="s.unit" :label="s.unit" :tone="s.active ? 'ok' : 'muted'" />
      </div>
    </div>
  </div>
</template>
