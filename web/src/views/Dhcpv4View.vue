<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, fmtEpoch, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import StatusPill from '../components/StatusPill.vue'
import MetricCard from '../components/MetricCard.vue'

const tab = ref('config')
const loading = ref(false)
const data = ref<any>(null)
const valRes = ref<any>(null)
const resForm = reactive({ mac: '', ip: '', hostname: '' })
const defaults = {
  enabled: false, engine: 'dnsmasq', interface: '', subnet: '',
  pool_start: '', pool_end: '', gateway: '',
  dns_servers: '', domain: 'lan.local', lease_time: '12h', max_lease_time: '24h',
  ntp_server: '', pxe_filename: '', tftp_server: '', reservations: [] as any[], dns_enabled: false, unbound_forwarding: false, mtu: 0,
}
const form = reactive({ ...defaults })
const scopes = ref<any[]>([])
const selected = ref('')
const filteredLeases = computed(() => (data.value?.leases || []).filter((l:any) => l.interface === selected.value))

const interfaceOptions = computed(() => (data.value?.interfaces || []).filter((i: any) => i.enabled && ['LAN', 'MGMT', 'DMZ', 'VLAN'].includes(i.role) && i.cidr))
const wanInterfaces = computed(() => (data.value?.interfaces || []).filter((i: any) => ['WAN', 'WAN2'].includes(i.role)).map((i: any) => i.name).join(', '))
const tabs = computed(() => [
  { id: 'config', label: t('vw_dhcpv4.tab_config') },
  { id: 'pools', label: t('vw_dhcpv4.tab_pools') },
  { id: 'reservations', label: t('vw_dhcpv4.tab_reservations') },
  { id: 'leases', label: t('vw_dhcpv4.tab_leases') },
  { id: 'advanced', label: 'PXE / TFTP' },
  { id: 'ha', label: t('vw_dhcpv4.tab_ha') },
  { id: 'diag', label: t('vw_dhcpv4.tab_diag') },
])

function snapshot() {
  return Object.fromEntries(Object.keys(defaults).map(k => [k, (form as any)[k]]))
}
function commitScope() {
  if (!selected.value) return
  const i = scopes.value.findIndex(s => s.interface === selected.value)
  const next = { ...snapshot(), interface: selected.value, reservations: [...form.reservations] }
  if (i >= 0) scopes.value[i] = next
  else scopes.value.push(next)
}
function selectScope(name: string, commit = true) {
  if (commit && selected.value) commitScope()
  selected.value = name
  const scope = scopes.value.find(s => s.interface === name)
  const iface = interfaceOptions.value.find((i:any) => i.name === name)
  const [addr, prefix] = (iface?.cidr || '').split('/')
  let network = ''
  if (addr && prefix && /^\d+\.\d+\.\d+\.\d+$/.test(addr) && Number(prefix) >= 1 && Number(prefix) <= 30) {
    const n = addr.split('.').reduce((n:number, v:string) => (n * 256 + Number(v)) >>> 0, 0)
    const net = (n & (0xffffffff << (32-Number(prefix)))) >>> 0
    network = [24,16,8,0].map(x => (net >>> x) & 255).join('.') + '/' + prefix
  }
  Object.assign(form, defaults, { interface: name, subnet: network, gateway: addr || '', dns_servers: addr || '', reservations: [] }, scope || {}, { reservations: [...(scope?.reservations || [])] })
}
function removeScope() {
  scopes.value = scopes.value.filter(s => s.interface !== selected.value)
  selected.value = ''
  selectScope(scopes.value[0]?.interface || '', false)
}
async function load() {
  loading.value = true
  try {
    const r = await api('/api/v1/services/dhcpv4')
    data.value = r
    scopes.value = Array.isArray(r.scopes) ? r.scopes.map((s:any) => ({...s})) : r.interface ? [{...r}] : []
    const name = scopes.value.some(s => s.interface === selected.value) ? selected.value : scopes.value[0]?.interface || ''
    selectScope(name, false)
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}
async function save() {
  try {
    commitScope()
    const r = await api('/api/v1/services/dhcpv4', 'POST', { scopes: scopes.value.map(s => Object.fromEntries(Object.keys(defaults).map(k => [k, s[k]]))) })
    data.value = { ...data.value, ...r, configuration_applied: false }; valRes.value = r.validation
    scopes.value = r.scopes || scopes.value
    notify(r.validation?.valid ? t('vw_dhcpv4.saved') : t('vw_dhcpv4.validate_err'), r.validation?.valid ? 'ok' : 'err')
    return !!r.validation?.valid
  } catch (e: any) { notify(e.message, 'err'); return false }
}
async function validateCfg() {
  try {
    valRes.value = await api('/api/v1/services/dhcpv4/validate', 'POST', {})
    notify(valRes.value.valid ? t('vw_dhcpv4.validate_ok') : t('vw_dhcpv4.validate_err'), valRes.value.valid ? 'ok' : 'err')
  } catch (e: any) { notify(e.message, 'err') }
}

async function applyOs() {
  if (!await save()) return
  try {
    const r = await api('/api/v1/services/dhcpv4/apply', 'POST', {})
    valRes.value = { valid: true, tool: 'IPC fw-agent', message: t('vw_dhcpv4.apply_msg', { status: r.status, state: r.state, target: r.target }) }
    notify(t('vw_dhcpv4.applied'), 'ok'); await load()
  } catch (e: any) {
    valRes.value = { valid: false, tool: 'IPC fw-agent', message: e.message }
    notify(e.message, 'err')
  }
}

function addReservation(mac?: string, ip?: string, hostname?: string) {
  const m = (mac ?? resForm.mac).trim().toLowerCase()
  const a = (ip ?? resForm.ip).trim()
  const h = (hostname ?? resForm.hostname).trim()
  if (!m || !a) return
  form.reservations.push({ mac: m, ip: a, hostname: h })
  resForm.mac = ''; resForm.ip = ''; resForm.hostname = ''
  commitScope()
}

function removeReservation(idx: number) {
  form.reservations.splice(idx, 1)
  commitScope()
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_dhcpv4.title')" :subtitle="t('vw_dhcpv4.subtitle')" :status-label="data?.observed?.running ? t('vw_dhcpv4.status_enabled') : t('vw_dhcpv4.status_disabled')" :status-tone="data?.observed?.running ? 'ok' : 'muted'" :loading="loading" @refresh="load">
      <template #actions>
        <button class="btn btn-sec" @click="validateCfg">{{ t('vw_dhcpv4.btn_validate') }}</button>
        <button class="btn btn-primary" @click="save">{{ t('vw_dhcpv4.btn_save') }}</button>
        <button class="btn btn-sec" @click="applyOs">{{ t('vw_dhcpv4.btn_apply_os') }}</button>
      </template>
    </PageHeader>
    <div class="card mb-2">
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_dhcpv4.scope_select') }}</label>
          <select :value="selected" class="select mono" @change="selectScope(($event.target as HTMLSelectElement).value)">
            <option value="">—</option>
            <option v-for="i in interfaceOptions" :key="i.name" :value="i.name">{{ i.name }} — {{ i.role }} {{ i.cidr }}{{ scopes.some(s => s.interface === i.name) ? ' ✓' : '' }}</option>
            <option v-for="s in scopes.filter(s => !interfaceOptions.some((i:any) => i.name === s.interface))" :key="s.interface" :value="s.interface">{{ s.interface }} — {{ t('vw_dhcpv4.status_disabled') }}</option>
          </select>
        </div>
        <div class="field"><label>{{ t('vw_dhcpv4.scope_count') }}</label><strong>{{ scopes.filter(s => s.enabled).length }} / {{ scopes.length }}</strong></div>
      </div>
      <button v-if="selected" class="btn btn-sec mt-2" @click="removeScope">{{ t('vw_dhcpv4.scope_remove') }}</button>
    </div>
    <div v-if="data?.configuration_required" class="notice warn mb-2">{{ t('vw_dhcpv4.scope_required') }}</div>
    <div v-if="data && !data.configuration_applied" class="notice warn mb-2">{{ t('vw_dhcpv4.pending_runtime') }}</div>
    <div v-if="valRes" class="notice mb-2" :class="valRes.valid ? 'ok' : 'warn'"><strong>{{ valRes.tool || t('vw_dhcpv4.validation_default_tool') }}:</strong> {{ valRes.message || (valRes.valid ? t('vw_dhcpv4.validation_valid') : t('vw_dhcpv4.validation_pending')) }}</div>
    <div class="grid g-4 mb-2">
      <MetricCard label="Engine" :value="form.engine" :hint="t('vw_dhcpv4.metric_engine_hint')" icon="server" tone="info" />
      <MetricCard :label="t('vw_dhcpv4.metric_interface')" :value="form.interface" :hint="t('vw_dhcpv4.metric_interface_hint')" icon="network" tone="accent" />
      <MetricCard :label="t('vw_dhcpv4.metric_reservations')" :value="form.reservations.length" icon="lock" tone="ok" />
      <MetricCard :label="t('vw_dhcpv4.metric_leases')" :value="filteredLeases.length" icon="activity" tone="accent" />
    </div>
    <TabBar v-model="tab" :tabs="tabs" />
    <div v-if="!selected && ['config','pools','reservations','advanced'].includes(tab)" class="card">{{ t('vw_dhcpv4.scope_select') }}</div>
    <div v-else-if="tab === 'config'" class="card">
      <div class="switch-row mb-2"><div><strong>{{ t('vw_dhcpv4.enable_server') }}</strong><span>{{ t('vw_dhcpv4.enable_server_hint') + (wanInterfaces ? ': ' + wanInterfaces : '') }}</span></div><input type="checkbox" class="toggle" v-model="form.enabled" /></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_dhcpv4.field_subnet') }}</label><input v-model="form.subnet" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_dhcpv4.field_gateway') }}</label><input v-model="form.gateway" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_dhcpv4.field_dns') }}</label><input v-model="form.dns_servers" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_dhcpv4.field_domain') }}</label><input v-model="form.domain" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_dhcpv4.field_ntp') }}</label><input v-model="form.ntp_server" class="input mono" /></div>
      </div>
    </div>
    <div v-else-if="tab === 'pools'" class="card">
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_dhcpv4.field_pool_start') }}</label><input v-model="form.pool_start" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_dhcpv4.field_pool_end') }}</label><input v-model="form.pool_end" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_dhcpv4.field_lease_time') }}</label><input v-model="form.lease_time" class="input mono" placeholder="12h" /></div>
        <div class="field"><label>{{ t('vw_dhcpv4.field_max_lease_time') }}</label><input v-model="form.max_lease_time" class="input mono" placeholder="24h" /></div>
      </div>
    </div>
    <div v-else-if="tab === 'reservations'" class="card">
      <div class="flex flex-wrap mb-2">
        <input v-model="resForm.mac" class="input mono" style="max-width:190px" placeholder="aa:bb:cc:dd:ee:ff" />
        <input v-model="resForm.ip" class="input mono" style="max-width:160px" placeholder="10.120.1.50" />
        <input v-model="resForm.hostname" class="input" style="max-width:180px" :placeholder="t('vw_dhcpv4.placeholder_hostname')" />
        <button class="btn btn-primary" @click="addReservation()">{{ t('vw_dhcpv4.btn_add_reservation') }}</button>
      </div>
      <div v-if="form.reservations.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>MAC</th><th>IP</th><th>{{ t('vw_dhcpv4.col_hostname') }}</th><th></th></tr></thead><tbody>
        <tr v-for="(r, i) in form.reservations" :key="r.mac"><td class="mono">{{ r.mac }}</td><td class="mono">{{ r.ip }}</td><td>{{ r.hostname || '-' }}</td><td><button class="btn btn-sm btn-danger" @click="removeReservation(i)">{{ t('vw_dhcpv4.btn_remove') }}</button></td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_dhcpv4.empty_reservations') }}</div>
    </div>
    <div v-else-if="tab === 'leases'" class="card">
      <div v-if="filteredLeases.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>IP</th><th>MAC</th><th>{{ t('vw_dhcpv4.col_hostname') }}</th><th>{{ t('vw_dhcpv4.col_expires') }}</th><th></th></tr></thead><tbody>
        <tr v-for="l in filteredLeases" :key="l.mac"><td class="mono"><strong>{{ l.ip }}</strong></td><td class="mono">{{ l.mac }}</td><td>{{ l.hostname || '-' }}</td><td>{{ fmtEpoch(l.expires_epoch) }}</td><td><button class="btn btn-sm btn-sec" @click="addReservation(l.mac, l.ip, l.hostname)">{{ t('vw_dhcpv4.btn_convert_reservation') }}</button></td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_dhcpv4.empty_leases_prefix') }} <code>/var/lib/misc/dnsmasq.leases</code>.</div>
    </div>
    <div v-else-if="tab === 'advanced'" class="card">
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_dhcpv4.field_pxe_file') }}</label><input v-model="form.pxe_filename" class="input mono" placeholder="pxelinux.0" /></div>
        <div class="field"><label>{{ t('vw_dhcpv4.field_tftp_server') }}</label><input v-model="form.tftp_server" class="input mono" /></div>
      </div>
    </div>
    <div v-else-if="tab === 'ha'" class="card">
      <div class="notice info"><strong>{{ t('vw_dhcpv4.ha_title') }}</strong> {{ t('vw_dhcpv4.ha_part1') }} <code>kea-dhcp4-server</code> {{ t('vw_dhcpv4.ha_part2') }}</div>
    </div>
    <div v-else class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_dhcpv4.preview_title') }}</h2></div>
      <pre class="raw-code">{{ data?.rendered_preview || '' }}</pre>
    </div>
  </div>
</template>
