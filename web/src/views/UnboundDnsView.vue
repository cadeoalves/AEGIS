<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'

const tab = ref('general')
const loading = ref(false)
const data = ref<any>(null)
const valRes = ref<any>(null)
const dnsPath = ref<any>(null)
const ovForm = reactive({ host: '', ip: '' })
const form = reactive({ enabled: true, mode: 'forwarding', listen_interface: '127.0.0.1', port: 5335, dnssec: true, dot_enabled: true, prefetch: true, rebinding_protection: true, cache_max_mb: 64, upstreams: '', acls: '', host_overrides: [] as any[] })

const tabs = computed(() => [
  { id: 'general', label: t('vw_unbounddns.tab_general') },
  { id: 'forwarding', label: t('vw_unbounddns.tab_forwarding') },
  { id: 'overrides', label: t('vw_unbounddns.tab_overrides') },
  { id: 'preview', label: t('vw_unbounddns.tab_preview') },
])

async function load() {
  loading.value = true
  try {
    const [r, dp] = await Promise.all([api('/api/v1/services/unbound'), api('/api/v1/asce/dns').catch(()=>null)])
    dnsPath.value = dp
    data.value = r
    Object.assign(form, r, { host_overrides: Array.isArray(r.host_overrides) ? [...r.host_overrides] : [] })
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function save() {
  try {
    const r = await api('/api/v1/services/unbound', 'POST', { ...form })
    data.value = r; valRes.value = r.validation
    notify(t('vw_unbounddns.saved'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function validateCfg() {
  try {
    valRes.value = await api('/api/v1/services/unbound/validate', 'POST', {})
    notify(valRes.value.valid ? t('vw_unbounddns.checkconf_ok') : t('vw_unbounddns.syntax_err'), valRes.value.valid ? 'ok' : 'err')
  } catch (e: any) { notify(e.message, 'err') }
}

async function applyOs() {
  try {
    const r = await api('/api/v1/services/unbound/apply', 'POST', {})
    valRes.value = { valid: true, tool: 'IPC fw-agent', message: t('vw_unbounddns.apply_msg', { status: r.status, state: r.state, target: r.target }) }
    notify(t('vw_unbounddns.applied_os'), 'ok')
  } catch (e: any) {
    valRes.value = { valid: false, tool: 'IPC fw-agent', message: e.message }
    notify(e.message, 'err')
  }
}

function addOverride() {
  if (!ovForm.host || !ovForm.ip) return
  form.host_overrides.push({ host: ovForm.host.trim(), ip: ovForm.ip.trim() })
  ovForm.host = ''; ovForm.ip = ''; save()
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_unbounddns.title')" :subtitle="t('vw_unbounddns.subtitle')" :status-label="form.mode" status-tone="ok" :loading="loading" @refresh="load">
      <template #actions>
        <button class="btn btn-sec" @click="validateCfg">{{ t('vw_unbounddns.validate_btn') }}</button>
        <button class="btn btn-primary" @click="save">{{ t('vw_unbounddns.save_btn') }}</button>
        <button class="btn btn-sec" @click="applyOs">{{ t('vw_unbounddns.apply_os_btn') }}</button>
      </template>
    </PageHeader>
    <div v-if="valRes" class="notice mb-2" :class="valRes.valid ? 'ok' : 'warn'"><strong>{{ valRes.tool || t('vw_unbounddns.validation') }}:</strong> {{ valRes.message || (valRes.valid ? t('vw_unbounddns.valid') : t('vw_unbounddns.pending')) }}</div>
    <div v-if="dnsPath" class="notice ok mb-2" style="font-size:12.5px">
      <strong>{{ t('vw_unbounddns.active_dns_path') }}</strong> {{ t('vw_unbounddns.client_resolver') }} = <code>{{ dnsPath.client_facing_resolver }}</code> ·
      <code>aegis-lab-dnsmasq</code>: <strong>{{ dnsPath.services?.['aegis-lab-dnsmasq'] }}</strong> ·
      <code>aegis-dns-proxy</code>: <strong>{{ dnsPath.services?.['aegis-dns-proxy'] }}</strong> ·
      <code>unbound</code>: <strong>{{ dnsPath.services?.unbound }}</strong> ·
      {{ t('vw_unbounddns.upstreams_label') }} <code>{{ (dnsPath.resolv_upstreams || []).join(', ') || '—' }}</code>
      <span v-if="(dnsPath.listeners || []).length" style="display:block;margin-top:4px;opacity:.9">
        {{ t('vw_unbounddns.observed_listeners') }} <code v-for="(l, idx) in dnsPath.listeners" :key="idx" style="margin-right:6px">{{ l.proto }} {{ l.listen }} ({{ l.role }})</code>
      </span>
    </div>
    <TabBar v-model="tab" :tabs="tabs" />
    <div v-if="tab === 'general'" class="card">
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_unbounddns.mode') }}</label><select v-model="form.mode" class="select"><option value="forwarding">{{ t('vw_unbounddns.mode_forwarding') }}</option><option value="recursive">{{ t('vw_unbounddns.mode_recursive') }}</option></select></div>
        <div class="field"><label>{{ t('vw_unbounddns.iface_port') }}</label><div class="flex"><input v-model="form.listen_interface" class="input mono" /><input v-model.number="form.port" type="number" class="input mono" style="max-width:100px" /></div></div>
        <div class="field"><label>{{ t('vw_unbounddns.cache_max') }}</label><input v-model.number="form.cache_max_mb" type="number" min="8" max="2048" class="input" /></div>
        <div class="field"><label>{{ t('vw_unbounddns.acls') }}</label><input v-model="form.acls" class="input mono" /></div>
      </div>
      <div class="switch-row mt-2"><div><strong>{{ t('vw_unbounddns.dnssec_title') }}</strong><span>{{ t('vw_unbounddns.dnssec_desc') }}</span></div><input type="checkbox" class="toggle" v-model="form.dnssec" /></div>
      <div class="switch-row mt-1"><div><strong>{{ t('vw_unbounddns.prefetch_title') }}</strong><span>{{ t('vw_unbounddns.prefetch_desc') }}</span></div><input type="checkbox" class="toggle" v-model="form.prefetch" /></div>
      <div class="switch-row mt-1"><div><strong>{{ t('vw_unbounddns.rebinding_title') }}</strong><span>{{ t('vw_unbounddns.rebinding_desc') }}</span></div><input type="checkbox" class="toggle" v-model="form.rebinding_protection" /></div>
    </div>
    <div v-else-if="tab === 'forwarding'" class="card">
      <div class="switch-row mb-2"><div><strong>{{ t('vw_unbounddns.dot_title') }}</strong><span>{{ t('vw_unbounddns.dot_desc') }}</span></div><input type="checkbox" class="toggle" v-model="form.dot_enabled" /></div>
      <div class="field"><label>{{ t('vw_unbounddns.upstreams') }}</label><input v-model="form.upstreams" class="input mono" :placeholder="'1.1.1.2@853#security.cloudflare-dns.com,9.9.9.9@853#dns.quad9.net'" /></div>
    </div>
    <div v-else-if="tab === 'overrides'" class="card">
      <div class="flex mb-2">
        <input v-model="ovForm.host" class="input mono" placeholder="app.lan.local" />
        <input v-model="ovForm.ip" class="input mono" placeholder="10.120.1.50" />
        <button class="btn btn-primary" @click="addOverride">{{ t('vw_unbounddns.add_override') }}</button>
      </div>
      <div v-if="form.host_overrides.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_unbounddns.col_hostname') }}</th><th>{{ t('vw_unbounddns.col_ip') }}</th><th></th></tr></thead><tbody>
        <tr v-for="(h, i) in form.host_overrides" :key="h.host"><td class="mono">{{ h.host }}</td><td class="mono">{{ h.ip }}</td><td><button class="btn btn-sm btn-danger" @click="form.host_overrides.splice(i, 1); save()">{{ t('vw_unbounddns.remove') }}</button></td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_unbounddns.no_overrides') }}</div>
    </div>
    <div v-else class="card"><pre class="raw-code">{{ data?.rendered_preview || '' }}</pre></div>
  </div>
</template>
