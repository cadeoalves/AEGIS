<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { api, fmtBytes, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import MetricCard from '../components/MetricCard.vue'
import TabBar from '../components/TabBar.vue'
import EChartBox from '../components/EChartBox.vue'

const props = defineProps<{ moduleId: string }>()
const loading = ref(false)
const data = ref<any>(null)
const topo = ref<any>(null)
const asceSnap = ref<any>(null)
const voucherForm = reactive({ label: t('vw_network.visitor_default'), duration_minutes: 60, rate_limit_mbps: 20 })
const dnsQuery = ref('example.com')
const dnsRes = ref<any>(null)
const dnsTab = ref('overview')
const dnsUp = reactive({ upstream_dns: '1.1.1.1, 9.9.9.9', dot_enabled: false, dnssec_enabled: true, mode: 'enforce' })
const dnsRuleForm = reactive({ domain: '', action: 'block', reason: 'Admin policy' })
const ifaceTab = ref('overview')
const vlanForm = reactive({ parent_if: 'ens19', vlan_id: 99, address_cidr: '10.250.99.1/24' })
const brForm = reactive({ kind: 'bridge', name: 'br-lab0', mode: 'active-backup', address_cidr: '10.251.10.1/24' })
const sdwanForm = reactive({ name: 'wan1', interface: 'ens18', gateway: '192.168.0.1', weight: 10 })
const natForm = reactive({ id: 'nat-pf-1', kind: 'dnat', protocol: 'tcp', in_interface: '', out_interface: '', src: '', dst_port: 8080, to_addr: '10.200.10.102', to_port: 80, comment: 'lab-pf' })
const idsRule = ref('')
const idsPlaceholder = 'drop tcp any any -> any 9999 (msg:"AEGIS"; sid:9000099; rev:1;)'
const idsOut = ref('')
const wgPeer = reactive({ name: 'lab-peer', public_key: '', allowed_ips: '10.254.0.2/32', endpoint: '' })
const downloads = ref<any[]>([])
const wgOut = ref('')

const ifaceTabs = computed(() => [
  { id: 'overview', label: t('vw_network.tab_iface_overview') },
  { id: 'vlans', label: t('vw_network.vlan_title') },
  { id: 'bridges', label: t('vw_network.tab_bridges') },
])

const dnsTabs = computed(() => [
  { id: 'overview', label: t('vw_network.dns_tab_overview') },
  { id: 'queries', label: t('vw_network.dns_tab_queries') },
  { id: 'upstreams', label: t('vw_network.dns_tab_upstreams') },
  { id: 'policies', label: t('vw_network.dns_tab_policies') },
])

const dnsChartOption = computed(() => {
  const topD = data.value?.stats?.top_domains || []
  const names = topD.map((d: any) => d.name)
  const vals = topD.map((d: any) => d.count)
  return {
    tooltip: { trigger: 'axis' },
    grid: { left: 40, right: 16, top: 18, bottom: 36 },
    xAxis: { type: 'category', data: names.length ? names : ['—'], axisLabel: { rotate: 18 } },
    yAxis: { type: 'value' },
    series: [{ type: 'bar', data: vals.length ? vals : [0], itemStyle: { color: '#0284c7', borderRadius: [4, 4, 0, 0] } }],
  }
})

const sdwanChartOption = computed(() => {
  const links = data.value?.links || []
  return {
    tooltip: { trigger: 'item' },
    series: [{
      type: 'pie', radius: ['45%', '72%'],
      data: links.length ? links.map((l: any) => ({ name: l.name, value: l.weight ?? 1 })) : [{ name: 'WAN', value: 1 }],
    }],
  }
})

async function applyVlan(action: 'apply' | 'delete') {
  try {
    await api('/api/v1/interfaces/apply', 'POST', { kind: 'vlan', ...vlanForm, action })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function applyBridge(action: 'apply' | 'delete') {
  try {
    await api('/api/v1/interfaces/apply', 'POST', { ...brForm, action })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function saveDnsUpstreams() {
  try {
    const arr = dnsUp.upstream_dns.split(',').map(s => s.trim()).filter(Boolean)
    await api('/api/v1/dns/upstreams', 'POST', { upstream_dns: arr, dot_enabled: dnsUp.dot_enabled, dnssec_enabled: dnsUp.dnssec_enabled, mode: dnsUp.mode })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function addDnsRule() {
  if (!dnsRuleForm.domain.trim()) return
  try {
    await api('/api/v1/dns/rules', 'POST', { ...dnsRuleForm })
    dnsRuleForm.domain = ''; notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function addSdwanLink() {
  try {
    await api('/api/v1/sdwan/links', 'POST', { id: sdwanForm.name, interface: sdwanForm.interface, gateway: sdwanForm.gateway, weight: sdwanForm.weight, healthy: true })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function addNat() {
  try {
    await api('/api/v1/nat', 'POST', { ...natForm, enabled: true })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function delNat(id: string) {
  try {
    await api('/api/v1/nat/delete', 'POST', { id })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function saveIds(mode: string) {
  try {
    await api('/api/v1/ids/config', 'POST', { mode })
    const r = await api('/api/v1/ids/apply', 'POST', {})
    idsOut.value = JSON.stringify(r, null, 2)
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function addIdsRule() {
  if (!idsRule.value.trim()) return
  try {
    await api('/api/v1/ids/rules', 'POST', { rule: idsRule.value.trim() })
    idsRule.value = ''; notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function addWgPeer() {
  try {
    await api('/api/v1/vpn/peers', 'POST', { ...wgPeer })
    wgPeer.public_key = ''; notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function vpnOp(ep: 'apply' | 'down') {
  try {
    const r = await api(`/api/v1/vpn/${ep}`, 'POST', {})
    const d = r.data || r
    wgOut.value = d.wg_show || JSON.stringify(d)
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

const metaMap = computed<Record<string, { title: string; sub: string; endpoint: string }>>(() => ({
  interfaces: { title: t('vw_network.mod_interfaces_title'), sub: t('vw_network.mod_interfaces_sub'), endpoint: '/api/v1/interfaces' },
  zones: { title: t('vw_network.mod_zones_title'), sub: t('vw_network.mod_zones_sub'), endpoint: '/api/v1/zones' },
  ipam: { title: t('vw_network.mod_ipam_title'), sub: t('vw_network.mod_ipam_sub'), endpoint: '/api/v1/ipam' },
  nat: { title: t('vw_network.mod_nat_title'), sub: t('vw_network.mod_nat_sub'), endpoint: '/api/v1/nat' },
  qos: { title: t('vw_network.mod_qos_title'), sub: t('vw_network.mod_qos_sub'), endpoint: '/api/v1/qos' },
  dhcp: { title: t('vw_network.mod_dhcp_title'), sub: t('vw_network.mod_dhcp_sub'), endpoint: '/api/v1/dhcp' },
  dns: { title: t('vw_network.mod_dns_title'), sub: t('vw_network.mod_dns_sub'), endpoint: '/api/v1/dns' },
  ids: { title: t('vw_network.mod_ids_title'), sub: t('vw_network.mod_ids_sub'), endpoint: '/api/v1/ids' },
  nac: { title: t('vw_network.mod_nac_title'), sub: t('vw_network.mod_nac_sub'), endpoint: '/api/v1/access-control' },
  vpn: { title: t('vw_network.mod_vpn_title'), sub: t('vw_network.mod_vpn_sub'), endpoint: '/api/v1/vpn' },
  routing: { title: t('vw_network.mod_routing_title'), sub: t('vw_network.mod_routing_sub'), endpoint: '/api/v1/routes' },
  sdwan: { title: t('vw_network.mod_sdwan_title'), sub: t('vw_network.mod_sdwan_sub'), endpoint: '/api/v1/sdwan' },
}))

const meta = computed(() => metaMap.value[props.moduleId] || metaMap.value.interfaces)

async function load() {
  loading.value = true; data.value = null; topo.value = null; downloads.value = []
  try {
    const [d, sn] = await Promise.all([api(meta.value.endpoint), (props.moduleId === 'interfaces' || props.moduleId === 'nat' || props.moduleId === 'routing') ? api('/api/v1/asce/snapshot').catch(()=>null) : Promise.resolve(null)]); data.value = d; asceSnap.value = sn
    if (props.moduleId === 'ipam') {
      try { topo.value = await api('/api/v1/topology') } catch { topo.value = null }
    }
    if (props.moduleId === 'vpn') {
      try { const dl = await api('/api/v1/downloads'); downloads.value = dl.artifacts || [] } catch { downloads.value = [] }
    }
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function createVoucher() {
  try {
    await api('/api/v1/access-control/vouchers', 'POST', { ...voucherForm })
    notify(t('vw_network.voucher_created'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function testDns() {
  try {
    dnsRes.value = await api('/api/v1/dns/query', 'POST', { domain: dnsQuery.value.trim(), client_ip: '10.120.1.124' })
  } catch (e: any) { notify(e.message, 'err') }
}

watch(() => props.moduleId, load)
onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="meta.title" :subtitle="meta.sub" :status-label="t('vw_network.status_integrated')" status-tone="info" :loading="loading" @refresh="load" />

    <!-- INTERFACES -->
    <div v-if="moduleId === 'interfaces'" class="card">
      <TabBar v-model="ifaceTab" :tabs="ifaceTabs" />
      <div v-if="ifaceTab === 'vlans'" class="flex flex-wrap mb-2" style="gap:6px">
        <strong style="margin-right:6px">{{ t('vw_network.vlan_title') }}:</strong>
        <input v-model="vlanForm.parent_if" class="input mono" style="max-width:110px" placeholder="ens19" />
        <input v-model.number="vlanForm.vlan_id" type="number" class="input mono" style="max-width:85px" />
        <input v-model="vlanForm.address_cidr" class="input mono" style="max-width:160px" placeholder="10.250.99.1/24" />
        <button class="btn btn-sm btn-primary" @click="applyVlan('apply')">{{ t('vw_network.vlan_apply') }}</button>
        <button class="btn btn-sm btn-danger" @click="applyVlan('delete')">{{ t('vw_network.vlan_del') }}</button>
      </div>
      <div v-else-if="ifaceTab === 'bridges'" class="flex flex-wrap mb-2" style="gap:6px">
        <select v-model="brForm.kind" class="select" style="max-width:120px"><option value="bridge">Bridge</option><option value="bond">Bond / LAGG</option></select>
        <input v-model="brForm.name" class="input mono" style="max-width:120px" placeholder="br-lab0" />
        <select v-if="brForm.kind === 'bond'" v-model="brForm.mode" class="select" style="max-width:140px"><option value="active-backup">active-backup</option><option value="802.3ad">802.3ad</option></select>
        <input v-model="brForm.address_cidr" class="input mono" style="max-width:160px" placeholder="10.251.10.1/24" />
        <button class="btn btn-sm btn-primary" @click="applyBridge('apply')">{{ t('vw_network.vlan_apply') }}</button>
        <button class="btn btn-sm btn-danger" @click="applyBridge('delete')">{{ t('vw_network.vlan_del') }}</button>
      </div>
      <div class="tbl-wrap" v-if="(data?.interfaces || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_interface') }}</th><th>{{ t('vw_network.col_state') }}</th><th>{{ t('vw_network.col_addresses') }}</th><th>MAC</th><th>MTU</th><th>RX / TX</th></tr></thead><tbody>
        <tr v-for="i in data.interfaces" :key="i.name">
          <td class="mono"><strong>{{ i.name }}</strong></td>
          <td><StatusPill :label="i.state || i.operstate || 'unknown'" :tone="(i.state || i.operstate) === 'up' || (i.state || i.operstate) === 'UP' ? 'ok' : 'warn'" /></td>
          <td class="mono">{{ Array.isArray(i.addresses) ? i.addresses.join(', ') : (i.ipv4 || i.ip || '-') }}</td>
          <td class="mono">{{ i.mac || '-' }}</td>
          <td>{{ i.mtu || '-' }}</td>
          <td>{{ fmtBytes(i.rx_bytes) }} / {{ fmtBytes(i.tx_bytes) }}</td>
        </tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_network.empty_interfaces') }}</div>
    </div>

    <!-- ZONES -->
    <div v-else-if="moduleId === 'zones'" class="card">
      <div class="tbl-wrap" v-if="(data?.zones || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_zone') }}</th><th>{{ t('vw_network.col_interface') }}</th><th>{{ t('vw_network.col_subnet') }}</th><th>{{ t('vw_network.col_policy') }}</th></tr></thead><tbody>
        <tr v-for="z in data.zones" :key="z.name"><td class="mono"><strong>{{ z.name }}</strong></td><td class="mono">{{ z.interface || '-' }}</td><td class="mono">{{ z.subnet || '-' }}</td><td><StatusPill :label="z.policy || 'managed'" tone="info" /></td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_network.empty_zones') }}</div>
    </div>

    <!-- IPAM & TOPOLOGY -->
    <div v-else-if="moduleId === 'ipam'">
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.topo_title') }}</h2><span class="card-sub">{{ t('vw_network.topo_sub') }}</span></div>
        <svg viewBox="0 0 720 180" style="width:100%;max-height:200px;background:var(--bg-subtle);border-radius:8px">
          <line x1="140" y1="90" x2="360" y2="90" stroke="var(--border-strong)" stroke-width="2" stroke-dasharray="5,5" />
          <line x1="360" y1="90" x2="580" y2="90" stroke="var(--accent)" stroke-width="2.5" />
          <g transform="translate(80,55)"><rect width="120" height="70" rx="10" fill="var(--bg-surface)" stroke="var(--warn)" stroke-width="2"/><text x="60" y="30" text-anchor="middle" font-size="12" font-weight="700" fill="var(--text-primary)">{{ 'WAN (ens18)' }}</text><text x="60" y="48" text-anchor="middle" font-size="10.5" fill="var(--text-muted)">{{ t('vw_network.isolated_link_down') }}</text></g>
          <g transform="translate(290,45)"><rect width="140" height="90" rx="12" fill="#0f172a" stroke="#22d3ee" stroke-width="2.5"/><text x="70" y="38" text-anchor="middle" font-size="13" font-weight="700" fill="#fff">AEGIS FW</text><text x="70" y="58" text-anchor="middle" font-size="10.5" fill="#38bdf8">10.120.1.104</text></g>
          <g transform="translate(520,55)"><rect width="130" height="70" rx="10" fill="var(--bg-surface)" stroke="var(--ok)" stroke-width="2"/><text x="65" y="30" text-anchor="middle" font-size="12" font-weight="700" fill="var(--text-primary)">{{ t('vw_network.lan_admin') }}</text><text x="65" y="48" text-anchor="middle" font-size="10.5" fill="var(--text-muted)">ens19 / vmbr0</text></g>
        </svg>
      </div>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.ipam_title') }}</h2></div>
        <div class="tbl-wrap" v-if="(data?.reservations || []).length"><table class="tbl"><thead><tr><th>IP</th><th>MAC</th><th>{{ t('vw_network.col_hostname') }}</th><th>{{ t('vw_network.col_subnet') }}</th></tr></thead><tbody>
          <tr v-for="r in data.reservations" :key="r.ip"><td class="mono">{{ r.ip }}</td><td class="mono">{{ r.mac }}</td><td>{{ r.hostname }}</td><td class="mono">{{ r.subnet || '-' }}</td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_network.empty_ipam') }}</div>
      </div>
    </div>

    <!-- NAT -->
    <div v-else-if="moduleId === 'nat'" class="card">
      <div class="flex flex-wrap mb-2" style="gap:6px">
        <input v-model="natForm.id" class="input mono" style="max-width:120px" placeholder="id" />
        <select v-model="natForm.kind" class="select" style="max-width:130px"><option value="dnat">dnat</option><option value="snat">snat</option><option value="masquerade">masquerade</option></select>
        <select v-model="natForm.protocol" class="select" style="max-width:90px"><option value="tcp">tcp</option><option value="udp">udp</option></select>
        <input v-model.number="natForm.dst_port" type="number" class="input mono" style="max-width:85px" placeholder="8080" />
        <input v-model="natForm.to_addr" class="input mono" style="max-width:150px" placeholder="10.200.10.102" />
        <input v-model.number="natForm.to_port" type="number" class="input mono" style="max-width:85px" placeholder="80" />
        <button class="btn btn-sm btn-primary" @click="addNat">{{ t('vw_network.nat_add') }}</button>
      </div>
      <div class="tbl-wrap" v-if="(data?.rules || data?.nat_rules || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_id') }}</th><th>{{ t('vw_network.col_type') }}</th><th>{{ t('vw_network.col_protocol') }}</th><th>{{ t('vw_network.col_source') }}</th><th>{{ t('vw_network.col_destination') }}</th><th>{{ t('vw_network.col_port') }}</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
        <tr v-for="r in (data?.rules || data?.nat_rules || [])" :key="r.id"><td class="mono">{{ r.id }}</td><td><StatusPill :label="r.kind || r.type || 'nat'" tone="info" /></td><td class="mono">{{ r.protocol }}</td><td class="mono">{{ r.src || 'any' }}</td><td class="mono">{{ r.dst || r.to_addr || '-' }}</td><td class="mono">{{ r.port || r.to_port || '-' }}</td><td><button class="btn btn-sm btn-danger" @click="delNat(r.id)">{{ t('common.delete') }}</button></td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_network.empty_nat') }}</div>
    </div>

    <!-- QOS -->
    <div v-else-if="moduleId === 'qos'" class="card">
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_parameter') }}</th><th>{{ t('vw_network.col_value') }}</th></tr></thead><tbody>
        <tr><td>{{ t('vw_network.qos_algorithm') }}</td><td><StatusPill :label="data?.qdisc || data?.algorithm || 'cake'" tone="ok" /></td></tr>
        <tr><td>{{ t('vw_network.qos_download') }}</td><td>{{ data?.download_mbps ?? t('vw_network.unlimited') }} Mbps</td></tr>
        <tr><td>{{ t('vw_network.qos_upload') }}</td><td>{{ data?.upload_mbps ?? t('vw_network.unlimited') }} Mbps</td></tr>
      </tbody></table></div>
    </div>

    <!-- DHCP -->
    <div v-else-if="moduleId === 'dhcp'" class="card">
      <div class="tbl-wrap" v-if="(data?.pools || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_pool_iface') }}</th><th>{{ t('vw_network.col_start') }}</th><th>{{ t('vw_network.col_end') }}</th><th>DNS</th></tr></thead><tbody>
        <tr v-for="(p, i) in data.pools" :key="i"><td class="mono">{{ p.interface || p.name }}</td><td class="mono">{{ p.range_start || p.start }}</td><td class="mono">{{ p.range_end || p.end }}</td><td class="mono">{{ Array.isArray(p.dns) ? p.dns.join(', ') : (p.dns || '-') }}</td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_network.empty_dhcp') }}</div>
    </div>

    <!-- DNS -->
    <div v-else-if="moduleId === 'dns'">
      <div class="grid g-4 mb-2">
        <MetricCard :label="t('vw_network.dns_total_queries')" :value="data?.stats?.total_queries ?? 0" :hint="data?.stats?.resolver || 'dnsmasq'" icon="globe" tone="accent" />
        <MetricCard :label="t('vw_network.dns_blocked_domains')" :value="data?.stats?.blocked_queries ?? data?.stats?.total_blocked ?? 0" icon="shield-alert" tone="warn" />
        <MetricCard :label="t('vw_network.dns_allowed_queries')" :value="data?.stats?.allowed_queries ?? 0" icon="check" tone="ok" />
        <MetricCard :label="t('vw_network.dns_unique_clients')" :value="data?.stats?.unique_clients ?? 0" :hint="data?.stats?.collector_status || 'live'" icon="users" tone="info" />
      </div>
      <TabBar v-model="dnsTab" :tabs="dnsTabs" />
      <div v-if="dnsTab === 'overview'" class="grid g-2">
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.dns_top_domains') }}</h2></div>
          <EChartBox :option="dnsChartOption" :height="240" />
        </div>
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.dns_test_title') }}</h2></div>
          <div class="flex"><input v-model="dnsQuery" class="input mono" :placeholder="t('vw_network.dns_placeholder')" @keydown.enter="testDns" /><button class="btn btn-primary" @click="testDns">{{ t('vw_network.dns_query_btn') }}</button></div>
          <div v-if="dnsRes" class="notice mt-2" :class="dnsRes.blocked ? 'warn' : 'ok'">
            <strong>{{ dnsRes.domain || dnsQuery }}:</strong> {{ dnsRes.blocked ? t('vw_network.dns_blocked', { reason: dnsRes.reason || t('vw_network.policy') }) : t('vw_network.dns_allowed') }} · {{ t('vw_network.dns_risk') }}: {{ dnsRes.risk_score ?? 0 }}
          </div>
          <div class="card-sub mt-2 mono">DNSSEC: {{ data?.unbound?.dnssec_enabled !== false ? 'ON' : 'OFF' }} · Shield: {{ data?.shield_config?.mode || 'enforce' }}</div>
        </div>
      </div>
      <div v-else-if="dnsTab === 'queries'" class="grid g-2">
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.dns_top_domains') }}</h2></div>
          <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Domain</th><th>Queries</th></tr></thead><tbody>
            <tr v-for="d in data?.stats?.top_domains || []" :key="d.name"><td class="mono">{{ d.name }}</td><td>{{ d.count }}</td></tr>
          </tbody></table></div>
        </div>
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.dns_top_clients') }}</h2></div>
          <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Client IP</th><th>Queries</th></tr></thead><tbody>
            <tr v-for="c in data?.stats?.top_clients || []" :key="c.name"><td class="mono">{{ c.name }}</td><td>{{ c.count }}</td></tr>
          </tbody></table></div>
        </div>
      </div>
      <div v-else-if="dnsTab === 'upstreams'" class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.dns_upstreams_title') }}</h2><button class="btn btn-primary" @click="saveDnsUpstreams">{{ t('vw_network.vlan_apply') }}</button></div>
        <div class="form-grid">
          <div class="field"><label>{{ t('vw_network.dns_upstreams_lbl') }}</label><input v-model="dnsUp.upstream_dns" class="input mono" /></div>
          <div class="field"><label>{{ t('vw_network.dns_shield_mode') }}</label><select v-model="dnsUp.mode" class="select"><option value="enforce">enforce</option><option value="monitor">monitor</option></select></div>
        </div>
        <div class="flex mt-2" style="gap:16px">
          <label class="flex" style="gap:6px"><input type="checkbox" class="toggle" v-model="dnsUp.dnssec_enabled" /><span>DNSSEC</span></label>
          <label class="flex" style="gap:6px"><input type="checkbox" class="toggle" v-model="dnsUp.dot_enabled" /><span>DoT</span></label>
        </div>
      </div>
      <div v-else class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.dns_policies_title') }}</h2></div>
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model="dnsRuleForm.domain" class="input mono" style="max-width:240px" :placeholder="t('vw_network.dns_placeholder')" />
          <select v-model="dnsRuleForm.action" class="select" style="max-width:130px"><option value="block">block</option><option value="allow">allow</option></select>
          <input v-model="dnsRuleForm.reason" class="input" style="max-width:200px" />
          <button class="btn btn-primary" @click="addDnsRule">{{ t('vw_network.dns_add_rule') }}</button>
        </div>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Domain</th><th>Action</th><th>Reason</th></tr></thead><tbody>
          <tr v-for="(r, idx) in data?.policies || []" :key="idx"><td class="mono">{{ r.domain }}</td><td><StatusPill :label="r.action" :tone="r.action === 'block' ? 'warn' : 'ok'" /></td><td>{{ r.reason }}</td></tr>
        </tbody></table></div>
      </div>
    </div>

    <!-- IDS / IPS -->
    <div v-else-if="moduleId === 'ids'" class="card">
      <div class="grid g-3 mb-2">
        <MetricCard :label="t('vw_network.ids_mode')" :value="data?.mode || 'ids'" :hint="t('vw_network.ids_mode_hint')" icon="eye" tone="info" />
        <MetricCard :label="t('vw_network.ids_state')" :value="data?.enabled ? t('vw_network.active') : t('vw_network.disabled')" icon="shield" :tone="data?.enabled ? 'ok' : 'muted'" />
        <MetricCard :label="t('vw_network.ids_custom_rules')" :value="(data?.custom_rules || []).length" icon="list" tone="accent" />
      </div>
      <div class="flex flex-wrap mb-2" style="gap:6px">
        <button class="btn btn-sm btn-sec" @click="saveIds('ids')">IDS</button>
        <button class="btn btn-sm btn-primary" @click="saveIds('ips')">IPS (NFQUEUE)</button>
        <button class="btn btn-sm btn-danger" @click="saveIds('disabled')">{{ t('vw_network.disabled') }}</button>
        <input v-model="idsRule" class="input mono" style="max-width:360px" :placeholder="idsPlaceholder" />
        <button class="btn btn-sm btn-sec" @click="addIdsRule">{{ t('vw_network.ids_add_rule') }}</button>
      </div>
      <pre v-if="idsOut" class="raw-code mb-2">{{ idsOut }}</pre>
      <div class="notice info">{{ t('vw_network.ids_notice') }}</div>
    </div>

    <!-- NAC & CAPTIVE PORTAL -->
    <div v-else-if="moduleId === 'nac'">
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.nac_issue_title') }}</h2></div>
        <div class="form-grid">
          <div class="field"><label>{{ t('vw_network.nac_label') }}</label><input v-model="voucherForm.label" class="input" /></div>
          <div class="field"><label>{{ t('vw_network.nac_duration') }}</label><input v-model.number="voucherForm.duration_minutes" type="number" min="5" class="input" /></div>
          <div class="field"><label>{{ t('vw_network.nac_rate_limit') }}</label><input v-model.number="voucherForm.rate_limit_mbps" type="number" min="1" class="input" /></div>
        </div>
        <div class="mt-2"><button class="btn btn-primary" @click="createVoucher">{{ t('vw_network.nac_generate_btn') }}</button></div>
      </div>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.nac_vouchers_title') }}</h2></div>
        <div v-if="(data?.vouchers || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_code') }}</th><th>{{ t('vw_network.col_label') }}</th><th>{{ t('vw_network.col_duration') }}</th><th>{{ t('vw_network.col_bandwidth') }}</th><th>{{ t('vw_network.col_status') }}</th></tr></thead><tbody>
          <tr v-for="v in data.vouchers" :key="v.code"><td class="mono"><strong>{{ v.code }}</strong></td><td>{{ v.label || t('vw_network.visitor_default') }}</td><td>{{ v.duration_minutes || 60 }} min</td><td>{{ v.rate_limit_mbps || 20 }} Mbps</td><td><StatusPill :label="v.used ? t('vw_network.voucher_used') : t('vw_network.voucher_available')" :tone="v.used ? 'muted' : 'ok'" /></td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_network.empty_vouchers') }}</div>
      </div>
    </div>

    <!-- VPN -->
    <div v-else-if="moduleId === 'vpn'" class="grid g-1" style="gap:12px">
      <div class="card">
        <div class="card-hdr">
          <h2 class="card-title">{{ t('vw_network.vpn_peers_title') }}</h2>
          <div class="flex" style="gap:6px">
            <button class="btn btn-sm btn-primary" @click="vpnOp('apply')">{{ t('vw_network.vpn_apply') }}</button>
            <button class="btn btn-sm btn-danger" @click="vpnOp('down')">{{ t('vw_network.vpn_down') }}</button>
          </div>
        </div>
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model="wgPeer.name" class="input" style="max-width:130px" placeholder="peer-1" />
          <input v-model="wgPeer.public_key" class="input mono" style="max-width:240px" placeholder="WireGuard PublicKey" />
          <input v-model="wgPeer.allowed_ips" class="input mono" style="max-width:150px" placeholder="10.254.0.2/32" />
          <button class="btn btn-sm btn-sec" @click="addWgPeer">{{ t('vw_network.vpn_add_peer') }}</button>
        </div>
        <pre v-if="wgOut" class="raw-code mb-2">{{ wgOut }}</pre>
        <div v-if="(data?.peers || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_name') }}</th><th>{{ t('vw_network.col_protocol') }}</th><th>Allowed IPs</th><th>{{ t('vw_network.col_status') }}</th></tr></thead><tbody>
          <tr v-for="(p, i) in data.peers" :key="i"><td><strong>{{ p.name }}</strong></td><td>{{ p.protocol || 'wireguard' }}</td><td class="mono">{{ p.allowed_ips }}</td><td><StatusPill :label="p.enabled ? t('vw_network.active') : t('vw_network.disabled')" :tone="p.enabled ? 'ok' : 'muted'" /></td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_network.empty_vpn') }}</div>
      </div>

      <div class="card">
        <div class="card-hdr">
          <h2 class="card-title">{{ t('vw_network.vpn_downloads_title') }}</h2>
          <span class="pill info">{{ downloads.length }}</span>
        </div>
        <div v-if="downloads.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_name') }}</th><th>{{ t('vw_network.col_platform') }}</th><th>{{ t('vw_network.col_size') }}</th><th>SHA-256</th><th>{{ t('vw_network.vpn_download_btn') }}</th></tr></thead><tbody>
          <tr v-for="a in downloads" :key="a.filename"><td class="mono"><strong>{{ a.filename }}</strong></td><td>{{ a.platform }}</td><td class="mono">{{ fmtBytes(a.size_bytes) }}</td><td class="mono" style="font-size:11px">{{ (a.sha256 || '').slice(0, 16) }}…</td><td><a class="btn btn-sm btn-primary" :href="a.download_url" :download="a.filename">{{ t('vw_network.vpn_download_btn') }}</a></td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_network.vpn_downloads_empty') }}</div>
      </div>
    </div>

    <!-- ROUTING -->
    <div v-else-if="moduleId === 'routing'" class="card">
      <div class="tbl-wrap" v-if="(data?.routes || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_destination') }}</th><th>Gateway</th><th>{{ t('vw_network.col_interface') }}</th><th>{{ t('vw_network.col_metric') }}</th></tr></thead><tbody>
        <tr v-for="(r, i) in data.routes" :key="i"><td class="mono">{{ r.destination }}</td><td class="mono">{{ r.gateway }}</td><td class="mono">{{ r.interface || '-' }}</td><td>{{ r.metric ?? 0 }}</td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_network.empty_routes') }}</div>
    </div>

    <!-- SD-WAN -->
    <div v-else-if="moduleId === 'sdwan'" class="grid g-2">
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.sdwan_links_title') }}</h2></div>
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model="sdwanForm.name" class="input mono" style="max-width:110px" placeholder="wan1" />
          <input v-model="sdwanForm.interface" class="input mono" style="max-width:100px" placeholder="ens18" />
          <input v-model="sdwanForm.gateway" class="input mono" style="max-width:140px" placeholder="192.168.0.1" />
          <input v-model.number="sdwanForm.weight" type="number" class="input mono" style="max-width:80px" />
          <button class="btn btn-sm btn-primary" @click="addSdwanLink">{{ t('vw_network.sdwan_add_btn') }}</button>
        </div>
        <div class="tbl-wrap" v-if="(data?.links || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_link') }}</th><th>{{ t('vw_network.col_interface') }}</th><th>Gateway</th><th>{{ t('vw_network.col_weight') }}</th><th>{{ t('vw_network.col_status') }}</th></tr></thead><tbody>
          <tr v-for="l in data.links" :key="l.name"><td><strong>{{ l.name }}</strong></td><td class="mono">{{ l.interface }}</td><td class="mono">{{ l.gateway }}</td><td>{{ l.weight ?? 1 }}</td><td><StatusPill :label="l.healthy ? t('vw_network.healthy') : t('vw_network.unavailable')" :tone="l.healthy ? 'ok' : 'warn'" /></td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_network.empty_sdwan') }}</div>
      </div>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.sdwan_dist_title') }}</h2></div>
        <EChartBox :option="sdwanChartOption" :height="220" />
      </div>
    </div>
    <div v-if="moduleId === 'interfaces' && (asceSnap?.interfaces || []).length" class="card" style="margin-top:14px">
      <strong style="display:block;margin-bottom:8px">{{ t('vw_network.kernel_ifaces_title') }}</strong>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_interface') }}</th><th>{{ t('vw_network.col_role') }}</th><th>{{ t('vw_network.col_state') }}</th><th>IPv4</th><th>MAC</th><th>MTU</th><th>{{ t('vw_network.col_driver') }}</th><th>RX</th><th>TX</th></tr></thead><tbody>
        <tr v-for="i in asceSnap.interfaces" :key="i.ifname">
          <td class="mono"><strong>{{ i.ifname }}</strong></td>
          <td><StatusPill :label="i.role" :tone="i.role === 'WAN' ? 'warn' : 'ok'" /></td>
          <td><StatusPill :label="i.operstate" :tone="i.operstate === 'UP' ? 'ok' : 'err'" /></td>
          <td class="mono">{{ (i.ipv4 || []).join(', ') || '—' }}</td>
          <td class="mono">{{ i.mac }}</td>
          <td>{{ i.mtu }}</td>
          <td class="mono">{{ i.driver }}</td>
          <td>{{ fmtBytes(i.rx_bytes) }}</td>
          <td>{{ fmtBytes(i.tx_bytes) }}</td>
        </tr>
      </tbody></table></div>
    </div>
    <div v-else-if="moduleId === 'nat' && (asceSnap?.nftables?.rules || []).length" class="card" style="margin-top:14px">
      <strong style="display:block;margin-bottom:8px">{{ t('vw_network.kernel_nat_title') }}</strong>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_table') }}</th><th>Chain</th><th>{{ t('vw_network.col_action') }}</th><th>{{ t('vw_network.col_comment') }}</th><th>{{ t('vw_network.col_packets') }}</th><th>{{ t('vw_network.col_bytes') }}</th></tr></thead><tbody>
        <tr v-for="r in asceSnap.nftables.rules.filter((x:any) => x.table.includes('nat'))" :key="r.handle">
          <td class="mono">{{ r.family }} {{ r.table }}</td>
          <td class="mono">{{ r.chain }}</td>
          <td><StatusPill :label="r.action" tone="ok" /></td>
          <td>{{ r.comment || '—' }}</td>
          <td>{{ r.packets }}</td>
          <td>{{ fmtBytes(r.bytes) }}</td>
        </tr>
      </tbody></table></div>
    </div>
  </div>
</template>
