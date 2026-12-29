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
const form = reactive({
  enabled: false, engine: 'dnsmasq', interface: '', subnet: '',
  pool_start: '', pool_end: '', gateway: '',
  dns_servers: '', domain: 'lan.local', lease_time: '12h', max_lease_time: '24h',
  ntp_server: '', pxe_filename: '', tftp_server: '', reservations: [] as any[],
})

const interfaceOptions = computed(() => (data.value?.interfaces || []).filter((i: any) => i.enabled && ['LAN', 'MGMT', 'DMZ'].includes(i.role)))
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

async function load() {
  loading.value = true
  try {
    const r = await api('/api/v1/services/dhcpv4')
    data.value = r
    Object.assign(form, r, { reservations: Array.isArray(r.reservations) ? [...r.reservations] : [] })
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function save() {
  try {
    const r = await api('/api/v1/services/dhcpv4', 'POST', { ...form })
    data.value = { ...data.value, ...r }; valRes.value = r.validation
    notify(t('vw_dhcpv4.saved'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function validateCfg() {
  try {
    valRes.value = await api('/api/v1/services/dhcpv4/validate', 'POST', {})
    notify(valRes.value.valid ? t('vw_dhcpv4.validate_ok') : t('vw_dhcpv4.validate_err'), valRes.value.valid ? 'ok' : 'err')
  } catch (e: any) { notify(e.message, 'err') }
}

async function applyOs() {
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
  save()
}

function removeReservation(idx: number) {
  form.reservations.splice(idx, 1)
  save()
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
    <div v-if="data?.observed?.running" class="notice ok mb-2" style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
      <span><strong>{{ t('vw_dhcpv4.observed_active', { unit: data.observed.service_unit }) }}</strong> interface <code>{{ data.observed.interface }}</code> · pool <code>{{ data.observed.pool_start }}–{{ data.observed.pool_end }}</code> · GW <code>{{ data.observed.gateway }}</code> · DNS <code>{{ data.observed.dns_servers }}</code> · MTU <code>{{ data.observed.mtu }}</code> · lease <code>{{ data.observed.lease_time }}</code></span>
      <button class="btn btn-sm btn-primary" @click="api('/api/v1/asce/import/apply','POST',{}).then(()=>{notify(t('vw_dhcpv4.imported_active'),'ok');load()}).catch((e:any)=>notify(e.message,'err'))">{{ t('vw_dhcpv4.btn_import_active') }}</button>
    </div>
    <div v-if="data?.configuration_required" class="notice warn mb-2">{{ t('vw_dhcpv4.scope_required') }}</div>
    <div v-if="form.enabled && !data?.observed?.running" class="notice warn mb-2">{{ t('vw_dhcpv4.pending_runtime') }}</div>
    <div v-if="valRes" class="notice mb-2" :class="valRes.valid ? 'ok' : 'warn'"><strong>{{ valRes.tool || t('vw_dhcpv4.validation_default_tool') }}:</strong> {{ valRes.message || (valRes.valid ? t('vw_dhcpv4.validation_valid') : t('vw_dhcpv4.validation_pending')) }}</div>
    <div class="grid g-4 mb-2">
      <MetricCard label="Engine" :value="form.engine" :hint="t('vw_dhcpv4.metric_engine_hint')" icon="server" tone="info" />
      <MetricCard :label="t('vw_dhcpv4.metric_interface')" :value="form.interface" :hint="t('vw_dhcpv4.metric_interface_hint')" icon="network" tone="accent" />
      <MetricCard :label="t('vw_dhcpv4.metric_reservations')" :value="form.reservations.length" icon="lock" tone="ok" />
      <MetricCard :label="t('vw_dhcpv4.metric_leases')" :value="(data?.leases || []).length" icon="activity" tone="accent" />
    </div>
    <TabBar v-model="tab" :tabs="tabs" />
    <div v-if="tab === 'config'" class="card">
      <div class="switch-row mb-2"><div><strong>{{ t('vw_dhcpv4.enable_server') }}</strong><span>{{ t('vw_dhcpv4.enable_server_hint') + (wanInterfaces ? ': ' + wanInterfaces : '') }}</span></div><input type="checkbox" class="toggle" v-model="form.enabled" /></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_dhcpv4.field_interface') }}</label><select v-model="form.interface" class="select mono">
          <option value="" disabled>—</option>
          <option v-if="form.interface && !interfaceOptions.some((i:any) => i.name === form.interface)" :value="form.interface" disabled>{{ form.interface }} ({{ t('vw_dhcpv4.status_disabled') }})</option>
          <option v-for="i in interfaceOptions" :key="i.name" :value="i.name">{{ i.name }} — {{ i.role }} {{ i.cidr }}</option>
        </select></div>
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
      <div v-if="(data?.leases || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>IP</th><th>MAC</th><th>{{ t('vw_dhcpv4.col_hostname') }}</th><th>{{ t('vw_dhcpv4.col_expires') }}</th><th></th></tr></thead><tbody>
        <tr v-for="l in data.leases" :key="l.mac"><td class="mono"><strong>{{ l.ip }}</strong></td><td class="mono">{{ l.mac }}</td><td>{{ l.hostname || '-' }}</td><td>{{ fmtEpoch(l.expires_epoch) }}</td><td><button class="btn btn-sm btn-sec" @click="addReservation(l.mac, l.ip, l.hostname)">{{ t('vw_dhcpv4.btn_convert_reservation') }}</button></td></tr>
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
