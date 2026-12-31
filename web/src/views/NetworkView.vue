<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api, fmtBytes, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import StatusPill from '../components/StatusPill.vue'
import MetricCard from '../components/MetricCard.vue'
import TabBar from '../components/TabBar.vue'
import EChartBox from '../components/EChartBox.vue'

const props = defineProps<{ moduleId: string; initialInterfaceTab?: string }>()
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
const ifaceTab = ref(props.initialInterfaceTab || 'overview')
const vlanForm = reactive({ parent_if: '', vlan_id: 1, address_cidr: '', name: '', mtu: 1500 })
const brForm = reactive({ kind: 'bridge', name: 'br-lab0', mode: 'active-backup', address_cidr: '10.251.10.1/24' })
const sdwanForm = reactive({ name: '', interface: '', gateway: '', weight: 10, priority: 10 })
const sdwanMode = ref<'failover' | 'load_balance'>('failover')
const editingIface = ref<any>(null)
const ifaceForm = reactive({
  name: '', display_name: '', description: '', enabled: true, role: 'OTHER',
  ipv4_mode: 'disabled', ipv4_addresses: '', ipv4_gateway: '', ipv4_dns: '', ipv4_metric: 100,
  accept_dhcp_routes: true, accept_dhcp_dns: true,
  ipv6_mode: 'disabled', ipv6_addresses: '', ipv6_gateway: '', ipv6_dns: '', ipv6_metric: 100,
  mtu: 1500,
})
const routingTab = ref('gateways')
const gateways = ref<any[]>([])
const gwForm = reactive({
  id: '', name: '', interface: '', family: 'ipv4', gateway_ip: '', metric: 100, priority: 10,
  is_default: false, enabled: true, monitor_mode: 'icmp', monitor_target: '',
  interval_secs: 10, latency_threshold_ms: 250, loss_threshold_pct: 20, description: '',
})
const rtForm = reactive({
  id: '', destination: '', gateway: '', interface: '', family: 'ipv4', metric: 100, table: 'main', description: '', enabled: true,
})
const ifaceSearch = ref('')
const txStatus = ref<any>({ status: 'idle', remaining_secs: 0 })
let txTimer: any = null
let disposed = false
const vlansList = ref<any[]>([])
const bridgesList = ref<any[]>([])
const bondsList = ref<any[]>([])
const vipsList = ref<any[]>([])
const pbrList = ref<any[]>([])
const gwGroups = ref<any[]>([])
const dynForm = reactive({
  enabled: false, router_id: '', ospf_enabled: false, ospf_area: '0.0.0.0', ospf_networks: '',
  ospf_passive_default: true, bgp_enabled: false, bgp_asn: 65000, bgp_neighbors: '', bgp_networks: '',
  redistribute_connected: false, redistribute_static: false,
})
const dynRendered = ref('')
const vipForm = reactive({ interface: '', cidr: '', kind: 'alias', label: '', description: '' })
const pbrForm = reactive({ priority: 500, src: '', dst: '', iif: '', table: 110, gateway: '', interface: '', description: '' })
const gwgForm = reactive({ name: 'WAN-FAILOVER', mode: 'failover', gateways: '', description: '' })
const bondForm = reactive({ name: '', mode: '802.3ad', members: [] as string[], address_cidr: '', mtu: 1500 })
const bridgeForm2 = reactive({ name: '', members: [] as string[], stp: true, address_cidr: '', mtu: 1500 })
const natForm = reactive({ id: '', kind: 'dnat', protocol: 'tcp', in_interface: '', out_interface: '', src: '', dst_port: 8080, to_addr: '', to_port: 80, comment: '' })
const idsRule = ref('')
const idsPlaceholder = 'drop tcp any any -> any 9999 (msg:"AEGIS"; sid:9000099; rev:1;)'
const idsOut = ref('')
const wgPeer = reactive({ name: 'lab-peer', public_key: '', allowed_ips: '10.254.0.2/32', endpoint: '' })
const downloads = ref<any[]>([])
const wgOut = ref('')

const ifaceTabs = computed(() => [
  { id: 'overview', label: t('vw_network.tab_iface_overview') },
  { id: 'assignments', label: t('vw_network.tab_assignments') },
  { id: 'vlans', label: t('vw_network.vlan_title') },
  { id: 'bridges', label: t('vw_network.tab_bridges') },
  { id: 'bonding', label: t('vw_network.tab_bonding') },
  { id: 'vips', label: t('vw_network.tab_vips') },
])

const routingTabs = computed(() => [
  { id: 'gateways', label: t('vw_network.tab_gateways') },
  { id: 'groups', label: t('vw_network.tab_gw_groups') },
  { id: 'static', label: t('vw_network.tab_static_routes') },
  { id: 'kernel', label: t('vw_network.tab_kernel_routes') },
  { id: 'pbr', label: t('vw_network.tab_pbr') },
  { id: 'dynamic', label: t('vw_network.tab_dynamic') },
])

const logicalErrors = reactive<Record<string, string>>({})
const interfaceOptions = computed<{ name: string; label: string }[]>(() => {
  const unique = new Map<string, { name: string; label: string }>()
  for (const i of data.value?.interfaces || []) {
    if (i.name && i.name !== 'lo') unique.set(i.name, { name: i.name, label: [i.name, i.role].filter(Boolean).join(' — ') })
  }
  return [...unique.values()]
})
const inventoryTab = computed(() => ifaceTab.value === 'overview' || ifaceTab.value === 'assignments')
const activeLogicalRows = computed(() => {
  const rows = ({ vlans: vlansList.value, bridges: bridgesList.value, bonding: bondsList.value, vips: vipsList.value } as Record<string, any[]>)[ifaceTab.value] || []
  const q = ifaceSearch.value.trim().toLowerCase()
  return q ? rows.filter(row => JSON.stringify(row).toLowerCase().includes(q)) : rows
})
const logicalUnavailable = computed(() => loading.value || !!logicalErrors[ifaceTab.value])
const filteredIfaces = computed(() => {
  const q = ifaceSearch.value.trim().toLowerCase()
  const list = (data.value?.interfaces || []).filter((i: any) => ifaceTab.value !== 'assignments' || i.name !== 'lo')
  if (!q) return list
  return list.filter((i: any) =>
    (i.name || '').toLowerCase().includes(q) ||
    (i.role || '').toLowerCase().includes(q) ||
    (i.description || '').toLowerCase().includes(q) ||
    (i.ipv4 || []).join(' ').toLowerCase().includes(q)
  )
})

function openEditIface(i: any) {
  const c = i.config || {}
  editingIface.value = i
  ifaceForm.name = i.name
  ifaceForm.display_name = c.display_name || i.display_name || i.name
  ifaceForm.description = c.description || i.description || ''
  ifaceForm.enabled = c.enabled !== undefined ? !!c.enabled : (i.operstate === 'up' || i.operstate === 'UP')
  ifaceForm.role = c.role || i.role || 'OTHER'
  ifaceForm.ipv4_mode = c.ipv4_mode || ((i.ipv4 || []).length ? 'static' : 'disabled')
  ifaceForm.ipv4_addresses = (c.ipv4_addresses || i.ipv4 || []).join(', ')
  ifaceForm.ipv4_gateway = c.ipv4_gateway || ''
  ifaceForm.ipv4_dns = (c.ipv4_dns || []).join(', ')
  ifaceForm.ipv4_metric = c.ipv4_metric ?? 100
  ifaceForm.accept_dhcp_routes = c.accept_dhcp_routes !== undefined ? !!c.accept_dhcp_routes : true
  ifaceForm.accept_dhcp_dns = c.accept_dhcp_dns !== undefined ? !!c.accept_dhcp_dns : true
  ifaceForm.ipv6_mode = c.ipv6_mode || ((i.ipv6 || []).length ? 'static' : 'disabled')
  ifaceForm.ipv6_addresses = (c.ipv6_addresses || i.ipv6 || []).join(', ')
  ifaceForm.ipv6_gateway = c.ipv6_gateway || ''
  ifaceForm.ipv6_dns = (c.ipv6_dns || []).join(', ')
  ifaceForm.ipv6_metric = c.ipv6_metric ?? 100
  ifaceForm.mtu = c.mtu ?? i.mtu ?? 1500
}

async function saveIfaceConfig() {
  try {
    const splitCsv = (s: string) => s.split(',').map(x => x.trim()).filter(Boolean)
    await api('/api/v1/interfaces/config', 'POST', {
      ...ifaceForm,
      ipv4_addresses: splitCsv(ifaceForm.ipv4_addresses),
      ipv4_dns: splitCsv(ifaceForm.ipv4_dns),
      ipv6_addresses: splitCsv(ifaceForm.ipv6_addresses),
      ipv6_dns: splitCsv(ifaceForm.ipv6_dns),
      apply: true,
    })
    editingIface.value = null
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function toggleIface(i: any) {
  try {
    const curUp = i.operstate === 'up' || i.operstate === 'UP'
    await api('/api/v1/interfaces/toggle', 'POST', { name: i.name, enabled: !curUp })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function rollbackIface() {
  try {
    await api('/api/v1/interfaces/rollback', 'POST', {})
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function saveGateway() {
  try {
    await api('/api/v1/gateways', 'POST', { ...gwForm })
    gwForm.id = ''; gwForm.name = ''; gwForm.gateway_ip = ''; gwForm.monitor_target = ''; gwForm.description = ''
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function delGateway(id: string) {
  try {
    await api('/api/v1/gateways/delete', 'POST', { id })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function probeGateways(id = '') {
  try {
    const r = await api('/api/v1/gateways/probe', 'POST', id ? { id } : {})
    gateways.value = r.gateways || []
    notify(t('vw_network.op_done'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function saveRoute() {
  try {
    await api('/api/v1/routes', 'POST', { ...rtForm })
    rtForm.id = ''; rtForm.destination = ''; rtForm.gateway = ''; rtForm.description = ''
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function delRoute(id: string) {
  try {
    await api('/api/v1/routes/delete', 'POST', { id })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function applyMultiWan() {
  try {
    await api('/api/v1/sdwan/apply', 'POST', { mode: sdwanMode.value })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function pollTx() {
  try {
    const r = await api('/api/v1/network/transactions/status')
    if (disposed) return
    const d = r.data || r
    txStatus.value = d
    if (d.status === 'awaiting_confirm') {
      if (!txTimer) txTimer = setInterval(pollTx, 2000)
    } else if (txTimer) {
      clearInterval(txTimer); txTimer = null
    }
  } catch {}
}

async function saveIfaceTx() {
  try {
    const splitCsv = (s: string) => s.split(',').map(x => x.trim()).filter(Boolean)
    await api('/api/v1/network/transactions/apply', 'POST', {
      confirm_timeout_secs: 90,
      config: {
        ...ifaceForm,
        ipv4_addresses: splitCsv(ifaceForm.ipv4_addresses),
        ipv4_dns: splitCsv(ifaceForm.ipv4_dns),
        ipv6_addresses: splitCsv(ifaceForm.ipv6_addresses),
        ipv6_dns: splitCsv(ifaceForm.ipv6_dns),
      },
    })
    editingIface.value = null
    await pollTx()
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function confirmTx() {
  try {
    await api('/api/v1/network/transactions/confirm', 'POST', {})
    await pollTx()
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function saveVip() {
  try {
    await api('/api/v1/vips', 'POST', { ...vipForm })
    vipForm.cidr = ''; notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function delVip(id: string) {
  try { await api('/api/v1/vips/delete', 'POST', { id }); notify(t('vw_network.op_done'), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}
async function saveBridge2() {
  try {
    const members = bridgeForm2.members.filter(x => x !== bridgeForm2.name)
    await api('/api/v1/bridges', 'POST', { ...bridgeForm2, members })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function delBridge2(name: string) {
  try { await api('/api/v1/bridges/delete', 'POST', { name }); notify(t('vw_network.op_done'), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}
async function saveBond() {
  try {
    const members = bondForm.members.filter(x => x !== bondForm.name)
    await api('/api/v1/bonds', 'POST', { ...bondForm, members })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function delBond(name: string) {
  try { await api('/api/v1/bonds/delete', 'POST', { name }); notify(t('vw_network.op_done'), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}
async function savePbr() {
  try { await api('/api/v1/pbr', 'POST', { ...pbrForm }); notify(t('vw_network.op_done'), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}
async function delPbr(id: string) {
  try { await api('/api/v1/pbr/delete', 'POST', { id }); notify(t('vw_network.op_done'), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}
async function saveGwGroup() {
  try {
    const gateways = gwgForm.gateways.split(',').map(x => x.trim()).filter(Boolean)
    await api('/api/v1/gateway-groups', 'POST', { ...gwgForm, gateways })
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function delGwGroup(id: string) {
  try { await api('/api/v1/gateway-groups/delete', 'POST', { id }); notify(t('vw_network.op_done'), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}
async function saveDynamicRouting() {
  try {
    const splitCsv = (s: string) => s.split(',').map(x => x.trim()).filter(Boolean)
    const r = await api('/api/v1/routing/dynamic', 'POST', {
      ...dynForm,
      ospf_networks: splitCsv(dynForm.ospf_networks),
      bgp_neighbors: splitCsv(dynForm.bgp_neighbors),
      bgp_networks: splitCsv(dynForm.bgp_networks),
    })
    dynRendered.value = r.rendered || ''
    notify(t('vw_network.op_done'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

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

function editVlan(v: any) {
  Object.assign(vlanForm, { name: v.name, parent_if: v.parent_if, vlan_id: v.vlan_id, address_cidr: v.ipv4_cidr || '', mtu: v.mtu || 1500 })
}
function clearVlan() {
  Object.assign(vlanForm, { name: '', parent_if: '', vlan_id: 1, address_cidr: '', mtu: 1500 })
}
async function applyVlan() {
  if (!vlanForm.parent_if || !vlanForm.address_cidr || vlanForm.vlan_id < 1 || vlanForm.vlan_id > 4094) return
  try {
    const previous = vlansList.value.find(v => v.name === vlanForm.name) || {}
    await api('/api/v1/vlans', 'POST', { ...previous, ...vlanForm, ipv4_cidr: vlanForm.address_cidr })
    clearVlan()
    notify(t('vw_network.op_done'), 'ok'); await load()
  } catch (e: any) { notify(e.message, 'err') }
}
async function deleteVlan(name: string) {
  try {
    await api('/api/v1/vlans/delete', 'POST', { name })
    if (vlanForm.name === name) clearVlan()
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
    if (props.moduleId === 'interfaces') {
      pollTx()
      async function loadLogical(tab: string, key: string, target: typeof vlansList) {
        delete logicalErrors[tab]
        target.value = []
        try {
          const result = await api('/api/v1/' + key)
          if (!Array.isArray(result?.[key])) throw new Error(t('vw_network.logical_load_error'))
          target.value = result[key]
        } catch (e: any) { logicalErrors[tab] = e.message || t('vw_network.logical_load_error') }
      }
      await Promise.all([
        loadLogical('vlans', 'vlans', vlansList),
        loadLogical('bridges', 'bridges', bridgesList),
        loadLogical('bonding', 'bonds', bondsList),
        loadLogical('vips', 'vips', vipsList),
      ])
    }
    if (props.moduleId === 'routing') {
      try { const g = await api('/api/v1/gateways'); gateways.value = g.gateways || [] } catch { gateways.value = [] }
      Promise.all([
        api('/api/v1/gateway-groups').catch(() => ({ groups: [] })),
        api('/api/v1/pbr').catch(() => ({ rules: [] })),
        api('/api/v1/routing/dynamic').catch(() => null),
      ]).then(([gg, pb, dr]) => {
        gwGroups.value = gg.groups || []
        pbrList.value = pb.rules || []
        if (dr?.config) {
          Object.assign(dynForm, {
            ...dr.config,
            ospf_networks: (dr.config.ospf_networks || []).join(', '),
            bgp_neighbors: (dr.config.bgp_neighbors || []).join(', '),
            bgp_networks: (dr.config.bgp_networks || []).join(', '),
          })
          dynRendered.value = dr.rendered || ''
        }
      })
    }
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

watch(ifaceTab, () => { ifaceSearch.value = ''; editingIface.value = null })
watch(() => props.initialInterfaceTab, tab => { if (tab) ifaceTab.value = tab })
watch(() => props.moduleId, () => {
  ifaceTab.value = props.initialInterfaceTab || 'overview'
  load()
})
onMounted(load)
onUnmounted(() => { disposed = true; if (txTimer) clearInterval(txTimer); txTimer = null })
</script>
<template>
  <div>
    <PageHeader :title="meta.title" :subtitle="meta.sub" :status-label="t('vw_network.status_integrated')" status-tone="info" :loading="loading" @refresh="load" />

    <!-- INTERFACES -->
    <div v-if="moduleId === 'interfaces'" class="card">
      <div v-if="txStatus?.status === 'awaiting_confirm'" class="notice warn mb-2 flex" style="justify-content:space-between;align-items:center">
        <span><strong>{{ t('vw_network.tx_banner') }} {{ txStatus.remaining_secs }}s</strong> ({{ txStatus.interface }})</span>
        <div class="flex" style="gap:6px">
          <button class="btn btn-sm btn-primary" @click="confirmTx">{{ t('vw_network.btn_tx_confirm') }}</button>
          <button class="btn btn-sm btn-danger" @click="rollbackIface">{{ t('vw_network.btn_rollback') }}</button>
        </div>
      </div>
      <div class="flex flex-wrap mb-2" style="justify-content:space-between;align-items:center;gap:8px">
        <TabBar v-model="ifaceTab" :tabs="ifaceTabs" />
        <div class="flex" style="gap:8px;align-items:center">
          <input v-model="ifaceSearch" class="input" style="max-width:170px" :placeholder="t('vw_network.search_placeholder')" />
          <StatusPill :label="`Backend: ${data?.backend || 'ifupdown'}`" tone="info" />
          <button v-if="data?.rollback_available" class="btn btn-sm btn-warn" @click="rollbackIface">{{ t('vw_network.btn_rollback') }}</button>
        </div>
      </div>

      <!-- EDIT INTERFACE PANEL -->
      <div v-if="ifaceTab === 'assignments' && editingIface" class="card mb-2" style="border:1px solid var(--accent);background:var(--bg-subtle)">
        <div class="card-hdr">
          <h3 class="card-title">{{ t('vw_network.iface_edit_title') }}: <span class="mono">{{ ifaceForm.name }}</span></h3>
          <button class="btn btn-sm btn-sec" @click="editingIface = null">{{ t('vw_network.btn_cancel') }}</button>
        </div>
        <div class="grid g-3 mb-2" style="gap:10px">
          <div><label class="lbl">Display Name</label><input v-model="ifaceForm.display_name" class="input" /></div>
          <div><label class="lbl">Description</label><input v-model="ifaceForm.description" class="input" /></div>
          <div>
            <label class="lbl">{{ t('vw_network.col_role') }}</label>
            <select v-model="ifaceForm.role" class="select">
              <option v-for="r in ['WAN','WAN2','LAN','MGMT','DMZ','HA','TRANSIT','OTHER']" :key="r" :value="r">{{ r }}</option>
            </select>
          </div>
          <div><label class="lbl">MTU (576–9216)</label><input v-model.number="ifaceForm.mtu" type="number" class="input mono" /></div>
          <div>
            <label class="lbl">{{ t('vw_network.col_state') }}</label>
            <label class="flex" style="gap:6px;align-items:center;margin-top:6px"><input type="checkbox" v-model="ifaceForm.enabled" /> {{ ifaceForm.enabled ? t('vw_network.btn_enable') : t('vw_network.btn_disable') }}</label>
          </div>
        </div>
        <div class="grid g-2 mb-2" style="gap:12px">
          <div class="card" style="margin:0">
            <strong style="display:block;margin-bottom:6px">IPv4 Configuration</strong>
            <select v-model="ifaceForm.ipv4_mode" class="select mb-2">
              <option value="disabled">Disabled</option>
              <option value="static">Static IPv4</option>
              <option value="dhcp">DHCPv4</option>
              <option value="pppoe">PPPoE</option>
            </select>
            <input v-if="ifaceForm.ipv4_mode === 'static'" v-model="ifaceForm.ipv4_addresses" class="input mono mb-2" placeholder="192.168.10.1/24, 192.168.11.1/24" />
            <input v-if="ifaceForm.ipv4_mode === 'static'" v-model="ifaceForm.ipv4_gateway" class="input mono mb-2" placeholder="192.168.10.254" />
            <input v-model="ifaceForm.ipv4_dns" class="input mono mb-2" placeholder="1.1.1.1, 9.9.9.9" />
            <div class="flex" style="gap:8px;align-items:center">
              <input v-model.number="ifaceForm.ipv4_metric" type="number" class="input mono" style="max-width:110px" placeholder="Metric" />
              <label v-if="ifaceForm.ipv4_mode === 'dhcp'" class="flex" style="gap:4px"><input type="checkbox" v-model="ifaceForm.accept_dhcp_routes" /> Accept DHCP routes</label>
              <label v-if="ifaceForm.ipv4_mode === 'dhcp'" class="flex" style="gap:4px"><input type="checkbox" v-model="ifaceForm.accept_dhcp_dns" /> Accept DHCP DNS</label>
            </div>
          </div>
          <div class="card" style="margin:0">
            <strong style="display:block;margin-bottom:6px">IPv6 Configuration</strong>
            <select v-model="ifaceForm.ipv6_mode" class="select mb-2">
              <option value="disabled">Disabled</option>
              <option value="static">Static IPv6</option>
              <option value="dhcpv6">DHCPv6</option>
              <option value="slaac">SLAAC</option>
              <option value="pd">Prefix Delegation</option>
            </select>
            <input v-if="ifaceForm.ipv6_mode === 'static'" v-model="ifaceForm.ipv6_addresses" class="input mono mb-2" placeholder="fd00:10::1/64" />
            <input v-if="ifaceForm.ipv6_mode === 'static'" v-model="ifaceForm.ipv6_gateway" class="input mono mb-2" placeholder="IPv6 Gateway" />
            <input v-model="ifaceForm.ipv6_dns" class="input mono mb-2" placeholder="2606:4700:4700::1111" />
            <input v-model.number="ifaceForm.ipv6_metric" type="number" class="input mono" style="max-width:110px" placeholder="Metric" />
          </div>
        </div>
        <div class="flex" style="gap:8px;justify-content:flex-end">
          <button class="btn btn-sec" @click="editingIface = null">{{ t('vw_network.btn_cancel') }}</button>
          <button class="btn btn-warn" @click="saveIfaceTx">{{ t('vw_network.btn_tx_apply') }}</button>
          <button class="btn btn-primary" @click="saveIfaceConfig">{{ t('vw_network.btn_apply') }}</button>
        </div>
      </div>

      <div v-if="ifaceTab === 'vlans'">
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <strong style="margin-right:6px">{{ t('vw_network.vlan_title') }}:</strong>
          <select v-model="vlanForm.parent_if" class="select" :aria-label="t('vw_network.parent_interface')" :disabled="!!vlanForm.name">
            <option value="" disabled>{{ t('vw_network.select_interface') }}</option>
            <option v-for="i in interfaceOptions" :key="i.name" :value="i.name">{{ i.label }}</option>
          </select>
          <input v-model.number="vlanForm.vlan_id" type="number" min="1" max="4094" :disabled="!!vlanForm.name" aria-label="VLAN ID" class="input mono" style="max-width:85px" />
          <input v-model="vlanForm.address_cidr" :aria-label="t('vw_network.col_addresses')" class="input mono" style="max-width:160px" placeholder="192.0.2.1/24" />
          <button class="btn btn-sm btn-primary" :disabled="logicalUnavailable || !vlanForm.parent_if || !vlanForm.address_cidr || vlanForm.vlan_id < 1 || vlanForm.vlan_id > 4094" @click="applyVlan">{{ t('vw_network.vlan_apply') }}</button>
          <button v-if="vlanForm.name" class="btn btn-sm btn-sec" @click="clearVlan">{{ t('vw_network.btn_cancel') }}</button>
        </div>
        <div v-if="activeLogicalRows.length && !logicalUnavailable" class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_interface') }}</th><th>Parent</th><th>VLAN ID</th><th>IPv4</th><th>MTU</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="v in activeLogicalRows" :key="v.name"><td class="mono">{{ v.name }}</td><td class="mono">{{ v.parent_if }}</td><td>{{ v.vlan_id }}</td><td class="mono">{{ v.ipv4_cidr }}</td><td>{{ v.mtu }}</td><td><button class="btn btn-sm btn-sec" @click="editVlan(v)">{{ t('vw_network.btn_edit') }}</button> <button class="btn btn-sm btn-danger" @click="deleteVlan(v.name)">{{ t('common.delete') }}</button></td></tr>
        </tbody></table></div>
      </div>
      <div v-else-if="ifaceTab === 'bridges'">
        <div class="flex flex-wrap mb-2" style="gap:6px;align-items:center">
          <input v-model="bridgeForm2.name" class="input mono" style="max-width:110px" placeholder="br0" />
          <label class="flex" style="gap:6px;align-items:center">{{ t('vw_network.members') }}<select multiple v-model="bridgeForm2.members" class="select" :aria-label="t('vw_network.members')"><option v-for="i in interfaceOptions.filter(i => i.name !== bridgeForm2.name)" :key="i.name" :value="i.name">{{ i.label }}</option></select></label>
          <input v-model="bridgeForm2.address_cidr" class="input mono" style="max-width:150px" placeholder="10.251.10.1/24" />
          <label class="flex" style="gap:4px"><input type="checkbox" v-model="bridgeForm2.stp" /> STP</label>
          <button class="btn btn-sm btn-primary"  :disabled="logicalUnavailable || !bridgeForm2.name" @click="saveBridge2">{{ t('vw_network.btn_apply') }}</button>
        </div>
        <div v-if="activeLogicalRows.length && !logicalUnavailable" class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_interface') }}</th><th>Members</th><th>STP</th><th>IPv4</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="b in activeLogicalRows" :key="b.name"><td class="mono">{{ b.name }}</td><td class="mono">{{ (b.members || []).join(', ') }}</td><td>{{ b.stp ? 'ON' : 'OFF' }}</td><td class="mono">{{ b.ipv4_cidr || '-' }}</td><td><button class="btn btn-sm btn-danger" @click="delBridge2(b.name)">{{ t('common.delete') }}</button></td></tr>
        </tbody></table></div>
      </div>
      <div v-else-if="ifaceTab === 'bonding'">
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model="bondForm.name" class="input mono" style="max-width:110px" placeholder="bond0" />
          <select v-model="bondForm.mode" class="select" style="max-width:140px"><option value="802.3ad">802.3ad</option><option value="active-backup">active-backup</option><option value="balance-rr">balance-rr</option><option value="balance-xor">balance-xor</option></select>
          <label class="flex" style="gap:6px;align-items:center">{{ t('vw_network.members') }}<select multiple v-model="bondForm.members" class="select" :aria-label="t('vw_network.members')"><option v-for="i in interfaceOptions.filter(i => i.name !== bondForm.name)" :key="i.name" :value="i.name">{{ i.label }}</option></select></label>
          <input v-model="bondForm.address_cidr" class="input mono" style="max-width:150px" placeholder="10.252.0.1/24" />
          <button class="btn btn-sm btn-primary"  :disabled="logicalUnavailable || !bondForm.name" @click="saveBond">{{ t('vw_network.btn_apply') }}</button>
        </div>
        <div v-if="activeLogicalRows.length && !logicalUnavailable" class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_interface') }}</th><th>Mode</th><th>Members</th><th>IPv4</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="b in activeLogicalRows" :key="b.name"><td class="mono">{{ b.name }}</td><td>{{ b.mode }}</td><td class="mono">{{ (b.members || []).join(', ') }}</td><td class="mono">{{ b.ipv4_cidr || '-' }}</td><td><button class="btn btn-sm btn-danger" @click="delBond(b.name)">{{ t('common.delete') }}</button></td></tr>
        </tbody></table></div>
      </div>
      <div v-else-if="ifaceTab === 'vips'">
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <select v-model="vipForm.interface" class="select" :aria-label="t('vw_network.col_interface')"><option value="" disabled>{{ t('vw_network.select_interface') }}</option><option v-for="i in interfaceOptions" :key="i.name" :value="i.name">{{ i.label }}</option></select>
          <input v-model="vipForm.cidr" class="input mono" style="max-width:160px" placeholder="10.240.10.50/32" />
          <select v-model="vipForm.kind" class="select" style="max-width:130px"><option value="alias">IP Alias</option><option value="service_vip">Service VIP</option><option value="ha_vip">HA VIP</option></select>
          <input v-model="vipForm.label" class="input mono" style="max-width:90px" placeholder="vip0" />
          <button class="btn btn-sm btn-primary"  :disabled="logicalUnavailable || !vipForm.interface || !vipForm.cidr" @click="saveVip">{{ t('vw_network.btn_apply') }}</button>
        </div>
        <div v-if="activeLogicalRows.length && !logicalUnavailable" class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_interface') }}</th><th>CIDR</th><th>Kind</th><th>Label</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="v in activeLogicalRows" :key="v.id"><td class="mono">{{ v.interface }}</td><td class="mono">{{ v.cidr }}</td><td><StatusPill :label="v.kind" tone="info" /></td><td class="mono">{{ v.label }}</td><td><button class="btn btn-sm btn-danger" @click="delVip(v.id)">{{ t('common.delete') }}</button></td></tr>
        </tbody></table></div>
      </div>

      <div v-if="!inventoryTab && !activeLogicalRows.length && !loading && !logicalErrors[ifaceTab]" class="empty">{{ t('vw_network.empty_logical') }}</div>
      <div v-if="!inventoryTab && logicalErrors[ifaceTab]" class="notice warn">{{ t('vw_network.logical_load_error') }}: {{ logicalErrors[ifaceTab] }}</div>
      <div v-if="!inventoryTab && !loading && !logicalErrors[ifaceTab]" class="card-sub">{{ t('vw_network.logical_configured_hint') }}</div>
      <div class="tbl-wrap" v-if="inventoryTab && filteredIfaces.length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_interface') }}</th><th>{{ t('vw_network.col_role') }}</th><th>{{ t('vw_network.col_state') }}</th><th>{{ t('vw_network.col_addresses') }}</th><th>MAC / {{ t('vw_network.col_driver') }}</th><th>MTU / {{ t('vw_network.col_speed') }}</th><th>RX / TX ({{ t('vw_network.col_errors') }})</th><th>{{ t('vw_network.col_sync') }}</th><th v-if="ifaceTab === 'assignments'">{{ t('common.actions') }}</th></tr></thead><tbody>
        <tr v-for="i in filteredIfaces" :key="i.name">
          <td class="mono"><strong>{{ i.name }}</strong><div v-if="i.description" style="font-size:11px;color:var(--text-muted)">{{ i.description }}</div></td>
          <td><StatusPill :label="i.role || 'OTHER'" :tone="i.role === 'WAN' || i.role === 'WAN2' ? 'warn' : (i.role === 'MGMT' ? 'info' : 'ok')" /></td>
          <td><StatusPill :label="i.state || i.operstate || 'unknown'" :tone="(i.state || i.operstate) === 'up' || (i.state || i.operstate) === 'UP' ? 'ok' : 'warn'" /></td>
          <td class="mono" style="font-size:12px">{{ Array.isArray(i.addresses) && i.addresses.length ? i.addresses.join(', ') : (Array.isArray(i.ipv4) && i.ipv4.length ? i.ipv4.join(', ') : '-') }}</td>
          <td class="mono" style="font-size:11.5px">{{ i.mac || '-' }}<div style="color:var(--text-muted)">{{ i.driver || '-' }}</div></td>
          <td class="mono" style="font-size:12px">{{ i.mtu || '-' }}<div style="color:var(--text-muted)">{{ i.speed_mbps ? `${i.speed_mbps} Mbps` : '-' }} / {{ i.duplex || '-' }}</div></td>
          <td style="font-size:12px">{{ fmtBytes(i.rx_bytes) }} / {{ fmtBytes(i.tx_bytes) }}<div style="color:var(--text-muted)">err: {{ i.rx_errors ?? 0 }}/{{ i.tx_errors ?? 0 }}</div></td>
          <td><StatusPill :label="i.reconciliation_state || 'imported'" :tone="i.reconciliation_state === 'applied' ? 'ok' : (i.reconciliation_state === 'failed' ? 'err' : 'info')" /></td>
          <td v-if="ifaceTab === 'assignments'" class="flex" style="gap:4px">
            <button v-if="i.name !== 'lo'" class="btn btn-sm btn-primary" @click="openEditIface(i)">{{ t('vw_network.btn_edit') }}</button>
            <button v-if="i.name !== 'lo'" class="btn btn-sm btn-sec" @click="toggleIface(i)">{{ (i.operstate === 'up' || i.operstate === 'UP') ? t('vw_network.btn_disable') : t('vw_network.btn_enable') }}</button>
          </td>
        </tr>
      </tbody></table></div>
      <div v-else-if="inventoryTab && !loading" class="empty">{{ t('vw_network.empty_interfaces') }}</div>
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
        <label class="flex" style="gap:6px;align-items:center">{{ t('vw_network.nat_ingress') }}<InterfaceSelect v-model="natForm.in_interface" allow-empty /></label>
        <label class="flex" style="gap:6px;align-items:center">{{ t('vw_network.nat_egress') }}<InterfaceSelect v-model="natForm.out_interface" allow-empty /></label>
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
      <div class="flex flex-wrap mb-2" style="justify-content:space-between;align-items:center;gap:8px">
        <TabBar v-model="routingTab" :tabs="routingTabs" />
        <StatusPill :label="`Backend: ${data?.backend || 'ifupdown'}`" tone="info" />
      </div>

      <!-- GATEWAYS TAB -->
      <div v-if="routingTab === 'gateways'">
        <div class="flex flex-wrap mb-2" style="gap:6px;align-items:center">
          <input v-model="gwForm.name" class="input" style="max-width:120px" placeholder="WAN-GW" />
          <InterfaceSelect v-model="gwForm.interface" />
          <select v-model="gwForm.family" class="select" style="max-width:85px"><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option></select>
          <input v-model="gwForm.gateway_ip" class="input mono" style="max-width:150px" placeholder="192.168.1.1" />
          <input v-model.number="gwForm.metric" type="number" class="input mono" style="max-width:80px" placeholder="Metric" />
          <select v-model="gwForm.monitor_mode" class="select" style="max-width:100px"><option value="icmp">ICMP</option><option value="tcp">TCP</option><option value="http">HTTP</option><option value="disabled">Disabled</option></select>
          <input v-model="gwForm.monitor_target" class="input mono" style="max-width:140px" placeholder="Monitor (1.1.1.1)" />
          <label class="flex" style="gap:4px"><input type="checkbox" v-model="gwForm.is_default" /> Default</label>
          <button class="btn btn-sm btn-primary" @click="saveGateway">{{ t('vw_network.btn_apply') }}</button>
          <button class="btn btn-sm btn-sec" @click="probeGateways('')">{{ t('vw_network.btn_probe') }}</button>
        </div>
        <div class="tbl-wrap" v-if="gateways.length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_name') }}</th><th>{{ t('vw_network.col_interface') }}</th><th>Gateway</th><th>{{ t('vw_network.col_metric') }}</th><th>{{ t('vw_network.col_monitor') }}</th><th>{{ t('vw_network.col_status') }}</th><th>{{ t('vw_network.col_latency') }}</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="g in gateways" :key="g.id">
            <td><strong>{{ g.name }}</strong> <span v-if="g.is_default" class="pill info">default</span></td>
            <td class="mono">{{ g.interface }}</td>
            <td class="mono">{{ g.gateway_ip }} ({{ g.family }})</td>
            <td>{{ g.metric }} / p{{ g.priority }}</td>
            <td class="mono">{{ g.monitor_mode }} → {{ g.monitor_target }}</td>
            <td><StatusPill :label="g.status" :tone="g.status === 'Online' ? 'ok' : (g.status === 'Degraded' ? 'warn' : (g.status === 'Offline' ? 'err' : 'muted'))" /></td>
            <td class="mono">{{ g.latency_ms != null ? `${g.latency_ms.toFixed(1)} ms` : '-' }} / {{ g.packet_loss_pct ?? 0 }}%</td>
            <td class="flex" style="gap:4px">
              <button class="btn btn-sm btn-sec" @click="probeGateways(g.id)">{{ t('vw_network.btn_probe') }}</button>
              <button class="btn btn-sm btn-danger" @click="delGateway(g.id)">{{ t('common.delete') }}</button>
            </td>
          </tr>
        </tbody></table></div>
        <div v-else class="empty">No gateways configured.</div>
      </div>

      <!-- STATIC ROUTES TAB -->
      <div v-else-if="routingTab === 'static'">
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model="rtForm.destination" class="input mono" style="max-width:160px" placeholder="10.50.0.0/16" />
          <input v-model="rtForm.gateway" class="input mono" style="max-width:145px" placeholder="192.168.10.254" />
          <InterfaceSelect v-model="rtForm.interface" allow-empty />
          <select v-model="rtForm.family" class="select" style="max-width:85px"><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option></select>
          <input v-model.number="rtForm.metric" type="number" class="input mono" style="max-width:80px" />
          <input v-model="rtForm.table" class="input mono" style="max-width:90px" placeholder="main" />
          <input v-model="rtForm.description" class="input" style="max-width:140px" placeholder="Description" />
          <button class="btn btn-sm btn-primary" @click="saveRoute">{{ t('vw_network.btn_apply') }}</button>
        </div>
        <div class="tbl-wrap" v-if="(data?.routes || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_destination') }}</th><th>Gateway</th><th>{{ t('vw_network.col_interface') }}</th><th>{{ t('vw_network.col_metric') }}</th><th>{{ t('vw_network.col_table') }}</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="r in data.routes" :key="r.id || r.destination">
            <td class="mono">{{ r.destination }} ({{ r.family || 'ipv4' }})</td>
            <td class="mono">{{ r.gateway || '-' }}</td>
            <td class="mono">{{ r.interface || '-' }}</td>
            <td>{{ r.metric ?? 100 }}</td>
            <td class="mono">{{ r.table || 'main' }}</td>
            <td><button class="btn btn-sm btn-danger" @click="delRoute(r.id)">{{ t('common.delete') }}</button></td>
          </tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_network.empty_routes') }}</div>
      </div>

      <!-- GATEWAY GROUPS TAB -->
      <div v-else-if="routingTab === 'groups'">
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model="gwgForm.name" class="input" style="max-width:140px" placeholder="WAN-FAILOVER" />
          <select v-model="gwgForm.mode" class="select" style="max-width:140px"><option value="failover">Failover</option><option value="load_balance">Load Balance</option></select>
          <input v-model="gwgForm.gateways" class="input mono" style="max-width:200px" placeholder="gw1" />
          <button class="btn btn-sm btn-primary" @click="saveGwGroup">{{ t('vw_network.btn_apply') }}</button>
        </div>
        <div v-if="gwGroups.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_name') }}</th><th>Mode</th><th>Gateways</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="g in gwGroups" :key="g.id"><td><strong>{{ g.name }}</strong></td><td>{{ g.mode }}</td><td class="mono">{{ (g.gateways || []).join(', ') }}</td><td><button class="btn btn-sm btn-danger" @click="delGwGroup(g.id)">{{ t('common.delete') }}</button></td></tr>
        </tbody></table></div>
      </div>

      <!-- PBR TAB -->
      <div v-else-if="routingTab === 'pbr'">
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model.number="pbrForm.priority" type="number" class="input mono" style="max-width:85px" placeholder="500" />
          <input v-model="pbrForm.src" class="input mono" style="max-width:140px" placeholder="10.20.0.0/24" />
          <input v-model="pbrForm.dst" class="input mono" style="max-width:140px" placeholder="0.0.0.0/0" />
          <input v-model.number="pbrForm.table" type="number" class="input mono" style="max-width:80px" placeholder="110" />
          <input v-model="pbrForm.gateway" class="input mono" style="max-width:135px" placeholder="192.168.1.1" />
          <InterfaceSelect v-model="pbrForm.interface" allow-empty />
          <button class="btn btn-sm btn-primary" @click="savePbr">{{ t('vw_network.btn_apply') }}</button>
        </div>
        <div v-if="pbrList.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>Priority</th><th>Source</th><th>Destination</th><th>{{ t('vw_network.col_table') }}</th><th>Gateway</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="p in pbrList" :key="p.id"><td>{{ p.priority }}</td><td class="mono">{{ p.src || 'any' }}</td><td class="mono">{{ p.dst || 'any' }}</td><td>{{ p.table }}</td><td class="mono">{{ p.gateway || '-' }}</td><td><button class="btn btn-sm btn-danger" @click="delPbr(p.id)">{{ t('common.delete') }}</button></td></tr>
        </tbody></table></div>
      </div>

      <!-- DYNAMIC ROUTING (FRR OSPF/BGP) TAB -->
      <div v-else-if="routingTab === 'dynamic'">
        <div class="grid g-2 mb-2" style="gap:10px">
          <div class="card" style="margin:0">
            <label class="flex mb-2" style="gap:6px"><input type="checkbox" v-model="dynForm.enabled" /> <strong>Enable FRRouting</strong></label>
            <input v-model="dynForm.router_id" class="input mono mb-2" placeholder="10.0.0.1" />
            <label class="flex mb-1" style="gap:6px"><input type="checkbox" v-model="dynForm.ospf_enabled" /> OSPF</label>
            <input v-model="dynForm.ospf_area" class="input mono mb-2" placeholder="0.0.0.0" />
            <input v-model="dynForm.ospf_networks" class="input mono mb-2" placeholder="10.10.0.0/24" />
            <label class="flex mb-1" style="gap:6px"><input type="checkbox" v-model="dynForm.bgp_enabled" /> BGP</label>
            <input v-model.number="dynForm.bgp_asn" type="number" class="input mono mb-2" placeholder="65000" />
            <input v-model="dynForm.bgp_neighbors" class="input mono mb-2" placeholder="192.0.2.2@65200" />
            <input v-model="dynForm.bgp_networks" class="input mono mb-2" placeholder="10.10.0.0/24" />
            <button class="btn btn-sm btn-primary" @click="saveDynamicRouting">{{ t('vw_network.btn_apply') }}</button>
          </div>
          <div class="card" style="margin:0">
            <strong style="display:block;margin-bottom:6px">frr.conf</strong>
            <pre class="raw-code" style="max-height:260px;overflow:auto">{{ dynRendered }}</pre>
          </div>
        </div>
      </div>

      <!-- KERNEL ROUTING TABLE TAB -->
      <div v-else>
        <div class="tbl-wrap" v-if="(data?.kernel_routes || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_protocol') }}</th><th>{{ t('vw_network.col_destination') }}</th><th>Gateway</th><th>{{ t('vw_network.col_interface') }}</th><th>{{ t('vw_network.col_metric') }}</th><th>{{ t('vw_network.col_table') }}</th></tr></thead><tbody>
          <tr v-for="(kr, idx) in data.kernel_routes" :key="idx">
            <td><StatusPill :label="`${kr.family} / ${kr.protocol}`" :tone="kr.protocol === 'static' ? 'info' : 'muted'" /></td>
            <td class="mono">{{ kr.destination }}</td>
            <td class="mono">{{ kr.gateway || '-' }}</td>
            <td class="mono">{{ kr.interface || '-' }}</td>
            <td>{{ kr.metric ?? 0 }}</td>
            <td class="mono">{{ kr.table || 'main' }}</td>
          </tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_network.empty_routes') }}</div>
      </div>
    </div>

    <!-- SD-WAN -->
    <div v-else-if="moduleId === 'sdwan'" class="grid g-2">
      <div class="card">
        <div class="card-hdr">
          <h2 class="card-title">{{ t('vw_network.sdwan_links_title') }}</h2>
          <div class="flex" style="gap:6px;align-items:center">
            <select v-model="sdwanMode" class="select" style="max-width:140px">
              <option value="failover">Failover</option>
              <option value="load_balance">Load Balance</option>
            </select>
            <button class="btn btn-sm btn-primary" @click="applyMultiWan">{{ t('vw_network.multiwan_apply') }}</button>
          </div>
        </div>
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model="sdwanForm.name" class="input mono" style="max-width:100px" placeholder="wan1" />
          <InterfaceSelect v-model="sdwanForm.interface" />
          <input v-model="sdwanForm.gateway" class="input mono" style="max-width:135px" placeholder="192.168.0.1" />
          <input v-model.number="sdwanForm.weight" type="number" class="input mono" style="max-width:75px" />
          <button class="btn btn-sm btn-sec" @click="addSdwanLink">{{ t('vw_network.sdwan_add_btn') }}</button>
        </div>
        <div class="tbl-wrap" v-if="(data?.links || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_network.col_link') }}</th><th>{{ t('vw_network.col_interface') }}</th><th>Gateway</th><th>{{ t('vw_network.col_weight') }}</th><th>{{ t('vw_network.col_status') }}</th></tr></thead><tbody>
          <tr v-for="l in data.links" :key="l.name || l.id"><td><strong>{{ l.name || l.id }}</strong></td><td class="mono">{{ l.interface }}</td><td class="mono">{{ l.gateway }}</td><td>{{ l.weight ?? 1 }}</td><td><StatusPill :label="(l.healthy || l.up) ? t('vw_network.healthy') : t('vw_network.unavailable')" :tone="(l.healthy || l.up) ? 'ok' : 'warn'" /></td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_network.empty_sdwan') }}</div>
      </div>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_network.sdwan_dist_title') }}</h2></div>
        <EChartBox :option="sdwanChartOption" :height="220" />
      </div>
    </div>
    <div v-if="moduleId === 'interfaces' && ifaceTab === 'overview' && (asceSnap?.interfaces || []).length" class="card" style="margin-top:14px">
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
