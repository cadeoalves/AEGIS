<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, fmtEpoch, notify } from '../api/client'
import { t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'
import TabBar from '../components/TabBar.vue'

const tab = ref('overview')
const loading = ref(false)
const saving = ref(false)
const data = ref<any>(null)
const err = ref('')
const testResult = ref<any>(null)
const discoveredAccounts = ref<any[]>([])
const discoveredZones = ref<any[]>([])
const discoveredTunnels = ref<any[]>([])

const form = reactive({
  enabled: false,
  account_id: '',
  zone_id: '',
  tunnel_id: '',
  tunnel_hostname: '',
  tls_mode: 'strict',
  sync_interval_secs: 300,
  gateway_enabled: false,
  waf_enabled: false,
  dns_sync_enabled: false,
  zero_trust_enabled: false,
  warp_enabled: false,
  permissions_note: '',
  api_token: '',
  tunnel_token: '',
})

const tabs = computed(() => [
  { id: 'overview', label: t('vw_cloudflare.tab_overview') },
  { id: 'account', label: t('vw_cloudflare.tab_account') },
  { id: 'tunnels', label: t('vw_cloudflare.tab_tunnels') },
  { id: 'warp', label: 'Mesh / WARP' },
  { id: 'networks', label: t('vw_cloudflare.tab_networks') },
  { id: 'routes', label: t('vw_cloudflare.tab_routes') },
  { id: 'dns', label: 'DNS' },
  { id: 'access', label: 'Zero Trust Access' },
  { id: 'gateway', label: 'Gateway' },
  { id: 'waf', label: 'WAF' },
  { id: 'iplists', label: 'IP Lists' },
  { id: 'events', label: t('vw_cloudflare.tab_events') },
  { id: 'logs', label: 'Logs' },
  { id: 'diagnostics', label: t('vw_cloudflare.tab_diagnostics') },
])
const currentTabLabel = computed(() => tabs.value.find(tb => tb.id === tab.value)?.label || '')

async function load() {
  loading.value = true; err.value = ''
  try {
    const r = await api('/api/v1/cloudflare')
    data.value = r
    form.enabled = !!r.enabled
    form.account_id = r.account_id || ''
    form.zone_id = r.zone_id || ''
    form.tunnel_id = r.tunnel_id || ''
    form.tunnel_hostname = r.tunnel_hostname || ''
    form.tls_mode = r.tls_mode || 'strict'
    form.sync_interval_secs = r.sync_interval_secs || 300
    form.gateway_enabled = !!r.gateway_enabled
    form.waf_enabled = !!r.waf_enabled
    form.dns_sync_enabled = !!r.dns_sync_enabled
    form.zero_trust_enabled = !!r.zero_trust_enabled
    form.warp_enabled = !!r.warp_enabled
    form.permissions_note = r.permissions_note || ''
    form.api_token = ''
    form.tunnel_token = ''
  } catch (e: any) {
    err.value = e.message
  } finally {
    loading.value = false
  }
}

async function save() {
  saving.value = true; err.value = ''
  try {
    const r = await api('/api/v1/cloudflare/config', 'POST', { ...form })
    data.value = r
    form.api_token = ''
    form.tunnel_token = ''
    notify(t('vw_cloudflare.notify_saved'), 'ok')
  } catch (e: any) {
    err.value = e.message; notify(e.message, 'err')
  } finally {
    saving.value = false
  }
}

async function testConn() {
  err.value = ''; testResult.value = null
  try {
    const r = await api('/api/v1/cloudflare/test', 'POST', {})
    testResult.value = r
    notify(r.ok ? t('vw_cloudflare.notify_test_ok') : t('vw_cloudflare.notify_test_fail'), r.ok ? 'ok' : 'err')
    await load()
  } catch (e: any) {
    err.value = e.message; notify(e.message, 'err')
  }
}

async function discover(kind: 'accounts' | 'zones' | 'tunnels') {
  err.value = ''
  try {
    const r = await api('/api/v1/cloudflare/discover', 'POST', { kind, account_id: form.account_id })
    const list = Array.isArray(r.result) ? r.result : []
    if (kind === 'accounts') discoveredAccounts.value = list
    if (kind === 'zones') discoveredZones.value = list
    if (kind === 'tunnels') discoveredTunnels.value = list
    notify(tp('vw_cloudflare.notify_discovered', list.length), 'ok')
  } catch (e: any) {
    err.value = e.message; notify(e.message, 'err')
  }
}

async function ctl(action: 'start' | 'stop' | 'restart' | 'status') {
  err.value = ''
  try {
    await api('/api/v1/cloudflare/connector', 'POST', { action })
    notify(t('vw_cloudflare.notify_ctl', { action }), 'ok')
    await load()
  } catch (e: any) {
    err.value = e.message; notify(e.message, 'err')
  }
}

async function revoke() {
  if (!confirm(t('vw_cloudflare.confirm_revoke'))) return
  try {
    await api('/api/v1/cloudflare/revoke', 'POST', {})
    notify(t('vw_cloudflare.notify_revoked'), 'ok')
    await load()
  } catch (e: any) {
    notify(e.message, 'err')
  }
}

const statusTone = computed(() => {
  if (data.value?.last_status === 'connected') return 'ok'
  if (data.value?.token_configured) return 'info'
  return 'muted'
})
const statusLabel = computed(() => {
  const s = data.value?.last_status
  if (s === 'connected') return t('vw_cloudflare.status_connected')
  if (s === 'configured') return t('vw_cloudflare.status_configured')
  if (s === 'auth_error' || s === 'error') return t('vw_cloudflare.status_conn_error')
  if (s === 'revoked') return t('vw_cloudflare.status_revoked')
  return t('vw_cloudflare.status_optional')
})

onMounted(load)
</script>
<template>
  <div>
    <PageHeader
      title="Cloudflare"
      :subtitle="t('vw_cloudflare.subtitle')"
      :status-label="statusLabel"
      :status-tone="statusTone"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-sec" @click="testConn" :disabled="!data?.token_configured">{{ t('vw_cloudflare.btn_test_conn') }}</button>
        <button class="btn btn-primary" @click="save" :disabled="saving">{{ saving ? t('vw_cloudflare.btn_saving') : t('vw_cloudflare.btn_save_cfg') }}</button>
      </template>
    </PageHeader>

    <div v-if="err" class="notice err mb-2">{{ err }}</div>
    <div v-if="testResult" class="notice mb-2" :class="testResult.ok ? 'ok' : 'err'">
      <strong>{{ testResult.ok ? t('vw_cloudflare.test_ok_title') : t('vw_cloudflare.test_fail_title') }}</strong>
      <span>{{ testResult.ok ? t('vw_cloudflare.test_ok_msg') : (testResult.error || t('vw_cloudflare.test_fail_msg')) }}</span>
    </div>

    <TabBar v-model="tab" :tabs="tabs" />

    <!-- VISÃO GERAL -->
    <div v-if="tab === 'overview'">
      <div class="grid g-4">
        <MetricCard :label="t('vw_cloudflare.metric_token')" :value="data?.token_configured ? t('vw_cloudflare.val_configured') : t('vw_cloudflare.val_missing')" :hint="t('vw_cloudflare.hint_min_priv')" icon="key" :tone="data?.token_configured ? 'ok' : 'warn'" />
        <MetricCard :label="t('vw_cloudflare.metric_connector')" :value="data?.connector?.installed ? data.connector.service_state : t('vw_cloudflare.val_not_installed')" :hint="data?.connector?.version || t('vw_cloudflare.hint_use_tunnels')" icon="cloud" :tone="data?.connector?.service_state === 'active' ? 'ok' : 'warn'" />
        <MetricCard label="WARP / Mesh CLI" :value="data?.connector?.warp_cli_installed ? t('vw_cloudflare.val_installed') : t('vw_cloudflare.val_missing')" :hint="t('vw_cloudflare.hint_local_eval')" icon="network" tone="accent" />
        <MetricCard :label="t('vw_cloudflare.metric_last_sync')" :value="fmtEpoch(data?.last_sync)" :hint="t('vw_cloudflare.hint_interval', { secs: form.sync_interval_secs })" icon="activity" tone="accent" />
      </div>

      <div class="grid g-2 mt-2">
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_cloudflare.services_title') }}</h2></div>
          <div style="display:flex;flex-direction:column;gap:8px">
            <div class="switch-row"><div><strong>{{ t('vw_cloudflare.svc_integration') }}</strong><span>{{ t('vw_cloudflare.svc_integration_sub') }}</span></div><input type="checkbox" class="toggle" v-model="form.enabled" /></div>
            <div class="switch-row"><div><strong>{{ t('vw_cloudflare.svc_dns') }}</strong><span>{{ t('vw_cloudflare.svc_dns_sub') }}</span></div><input type="checkbox" class="toggle" v-model="form.dns_sync_enabled" /></div>
            <div class="switch-row"><div><strong>{{ t('vw_cloudflare.svc_zt') }}</strong><span>{{ t('vw_cloudflare.svc_zt_sub') }}</span></div><input type="checkbox" class="toggle" v-model="form.zero_trust_enabled" /></div>
            <div class="switch-row"><div><strong>{{ t('vw_cloudflare.svc_gw') }}</strong><span>{{ t('vw_cloudflare.svc_gw_sub') }}</span></div><input type="checkbox" class="toggle" v-model="form.gateway_enabled" /></div>
          </div>
          <div class="mt-2 flex"><button class="btn btn-primary" @click="save">{{ t('vw_cloudflare.btn_apply_options') }}</button></div>
        </div>
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_cloudflare.quick_title') }}</h2></div>
          <div class="notice info mb-2">{{ t('vw_cloudflare.quick_notice') }}</div>
          <div class="flex flex-wrap">
            <button class="btn btn-sec" @click="discover('accounts')" :disabled="!data?.token_configured">{{ t('vw_cloudflare.btn_discover_accounts') }}</button>
            <button class="btn btn-sec" @click="discover('zones')" :disabled="!data?.token_configured">{{ t('vw_cloudflare.btn_discover_zones') }}</button>
            <button class="btn btn-sec" @click="discover('tunnels')" :disabled="!data?.token_configured">{{ t('vw_cloudflare.btn_list_tunnels') }}</button>
            <button class="btn btn-danger" @click="revoke" :disabled="!data?.token_configured && !data?.tunnel_token_configured">{{ t('vw_cloudflare.btn_revoke_creds') }}</button>
          </div>
        </div>
      </div>
    </div>

    <!-- CONTA & API -->
    <div v-else-if="tab === 'account'" class="card">
      <div class="card-hdr">
        <div>
          <h2 class="card-title">{{ t('vw_cloudflare.account_title') }}</h2>
          <div class="card-sub">{{ t('vw_cloudflare.account_sub') }}</div>
        </div>
        <StatusPill :label="data?.token_configured ? t('vw_cloudflare.pill_token_stored') : t('vw_cloudflare.pill_no_token')" :tone="data?.token_configured ? 'ok' : 'warn'" />
      </div>
      <div class="form-grid">
        <div class="field">
          <label>Account ID</label>
          <input v-model="form.account_id" class="input mono" :placeholder="t('vw_cloudflare.ph_account_id')" />
        </div>
        <div class="field">
          <label>Zone ID</label>
          <input v-model="form.zone_id" class="input mono" :placeholder="t('vw_cloudflare.ph_zone_id')" />
        </div>
        <div class="field">
          <label>{{ t('vw_cloudflare.label_api_token') }}</label>
          <input v-model="form.api_token" type="password" class="input mono" :placeholder="data?.token_configured ? t('vw_cloudflare.ph_token_keep') : t('vw_cloudflare.ph_token_new')" autocomplete="new-password" />
          <span class="hint">{{ t('vw_cloudflare.hint_api_token') }}</span>
        </div>
        <div class="field">
          <label>{{ t('vw_cloudflare.label_tls_mode') }}</label>
          <select v-model="form.tls_mode" class="select">
            <option value="strict">{{ t('vw_cloudflare.tls_strict') }}</option>
            <option value="full">Full</option>
            <option value="flexible">{{ t('vw_cloudflare.tls_flexible') }}</option>
          </select>
        </div>
        <div class="field">
          <label>{{ t('vw_cloudflare.label_sync_interval') }}</label>
          <input v-model.number="form.sync_interval_secs" type="number" min="30" max="86400" class="input" />
        </div>
        <div class="field">
          <label>{{ t('vw_cloudflare.label_perm_note') }}</label>
          <input v-model="form.permissions_note" class="input" />
        </div>
      </div>
      <div class="mt-3 flex flex-wrap">
        <button class="btn btn-primary" @click="save" :disabled="saving">{{ t('vw_cloudflare.btn_save_creds') }}</button>
        <button class="btn btn-sec" @click="testConn" :disabled="!data?.token_configured">{{ t('vw_cloudflare.btn_test_token') }}</button>
        <button class="btn btn-sec" @click="discover('accounts')" :disabled="!data?.token_configured">{{ t('vw_cloudflare.btn_discover_accounts') }}</button>
        <button class="btn btn-sec" @click="discover('zones')" :disabled="!data?.token_configured">{{ t('vw_cloudflare.btn_discover_zones') }}</button>
        <button class="btn btn-danger" @click="revoke">{{ t('vw_cloudflare.btn_revoke_disconnect') }}</button>
      </div>

      <div v-if="discoveredAccounts.length" class="mt-3">
        <h3 class="card-title mb-2">{{ t('vw_cloudflare.discovered_accounts') }}</h3>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_cloudflare.col_name') }}</th><th>ID</th><th>{{ t('vw_cloudflare.col_action') }}</th></tr></thead><tbody>
          <tr v-for="a in discoveredAccounts" :key="a.id"><td>{{ a.name }}</td><td class="mono">{{ a.id }}</td><td><button class="btn btn-sm btn-sec" @click="form.account_id = a.id">{{ t('vw_cloudflare.btn_use') }}</button></td></tr>
        </tbody></table></div>
      </div>
      <div v-if="discoveredZones.length" class="mt-3">
        <h3 class="card-title mb-2">{{ t('vw_cloudflare.discovered_zones') }}</h3>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_cloudflare.col_domain') }}</th><th>Zone ID</th><th>{{ t('vw_cloudflare.col_status') }}</th><th>{{ t('vw_cloudflare.col_action') }}</th></tr></thead><tbody>
          <tr v-for="z in discoveredZones" :key="z.id"><td><strong>{{ z.name }}</strong></td><td class="mono">{{ z.id }}</td><td><StatusPill :label="z.status" :tone="z.status === 'active' ? 'ok' : 'warn'" /></td><td><button class="btn btn-sm btn-sec" @click="form.zone_id = z.id">{{ t('vw_cloudflare.btn_use') }}</button></td></tr>
        </tbody></table></div>
      </div>
    </div>

    <!-- TÚNEIS -->
    <div v-else-if="tab === 'tunnels'" class="card">
      <div class="card-hdr">
        <div>
          <h2 class="card-title">{{ t('vw_cloudflare.tunnels_title') }}</h2>
          <div class="card-sub">{{ t('vw_cloudflare.tunnels_sub') }}</div>
        </div>
        <StatusPill :label="data?.connector?.installed ? t('vw_cloudflare.connector_state', { state: data.connector.service_state }) : t('vw_cloudflare.connector_not_installed')" :tone="data?.connector?.service_state === 'active' ? 'ok' : 'warn'" />
      </div>
      <div class="form-grid">
        <div class="field">
          <label>Tunnel ID</label>
          <input v-model="form.tunnel_id" class="input mono" :placeholder="t('vw_cloudflare.ph_tunnel_id')" />
        </div>
        <div class="field">
          <label>{{ t('vw_cloudflare.label_pub_hostname') }}</label>
          <input v-model="form.tunnel_hostname" class="input mono" :placeholder="t('vw_cloudflare.ph_pub_hostname')" />
        </div>
        <div class="field full">
          <label>{{ t('vw_cloudflare.label_tunnel_token') }}</label>
          <input v-model="form.tunnel_token" type="password" class="input mono" :placeholder="data?.tunnel_token_configured ? t('vw_cloudflare.ph_tunnel_saved') : 'eyJhIjoi...'" autocomplete="new-password" />
        </div>
      </div>
      <div class="mt-2 flex flex-wrap">
        <button class="btn btn-primary" @click="save">{{ t('vw_cloudflare.btn_save_tunnel') }}</button>
        <button class="btn btn-sec" @click="discover('tunnels')" :disabled="!data?.token_configured">{{ t('vw_cloudflare.btn_list_acct_tunnels') }}</button>
        <button class="btn btn-ok" @click="ctl('start')">{{ t('vw_cloudflare.btn_start_conn') }}</button>
        <button class="btn btn-sec" @click="ctl('restart')">{{ t('vw_cloudflare.btn_restart') }}</button>
        <button class="btn btn-danger" @click="ctl('stop')">{{ t('vw_cloudflare.btn_stop') }}</button>
      </div>
      <div v-if="!data?.connector?.installed" class="notice warn mt-2">
        <strong>{{ t('vw_cloudflare.install_assist_title') }}</strong> {{ t('vw_cloudflare.install_assist_body', { bin: 'cloudflared' }) }}<br>
        <code>curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | sudo tee /usr/share/keyrings/cloudflare-main.gpg &gt;/dev/null &amp;&amp; sudo apt install cloudflared</code>
      </div>
      <div v-if="discoveredTunnels.length" class="mt-3 tbl-wrap">
        <table class="tbl"><thead><tr><th>{{ t('vw_cloudflare.col_name') }}</th><th>ID</th><th>{{ t('vw_cloudflare.col_status') }}</th><th>{{ t('vw_cloudflare.col_action') }}</th></tr></thead><tbody>
          <tr v-for="tItem in discoveredTunnels" :key="tItem.id"><td>{{ tItem.name }}</td><td class="mono">{{ tItem.id }}</td><td><StatusPill :label="tItem.status || 'unknown'" :tone="tItem.status === 'healthy' ? 'ok' : 'warn'" /></td><td><button class="btn btn-sm btn-sec" @click="form.tunnel_id = tItem.id">{{ t('vw_cloudflare.btn_select') }}</button></td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- MESH / WARP -->
    <div v-else-if="tab === 'warp'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_cloudflare.warp_title') }}</h2><StatusPill :label="data?.connector?.warp_cli_installed ? t('vw_cloudflare.warp_cli_ok') : t('vw_cloudflare.val_not_installed')" :tone="data?.connector?.warp_cli_installed ? 'info' : 'muted'" /></div>
      <div class="switch-row mb-2"><div><strong>{{ t('vw_cloudflare.warp_enable') }}</strong><span>{{ t('vw_cloudflare.warp_enable_sub') }}</span></div><input type="checkbox" class="toggle" v-model="form.warp_enabled" /></div>
      <div class="notice info">{{ t('vw_cloudflare.warp_notice_prefix') }} <strong>Headscale / WireGuard</strong> {{ t('vw_cloudflare.warp_notice_suffix') }}</div>
    </div>

    <!-- LOGS -->
    <div v-else-if="tab === 'logs'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_cloudflare.logs_title') }}</h2><button class="btn btn-sm btn-sec" @click="ctl('status')">{{ t('vw_cloudflare.btn_refresh_logs') }}</button></div>
      <pre v-if="data?.connector?.logs" class="raw-code">{{ data.connector.logs }}</pre>
      <div v-else class="empty"><strong>{{ t('vw_cloudflare.logs_empty_title') }}</strong>{{ t('vw_cloudflare.logs_empty_body', { svc: 'cloudflared' }) }}</div>
    </div>

    <!-- DIAGNOSTICO -->
    <div v-else-if="tab === 'diagnostics'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_cloudflare.diag_title') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><tbody>
        <tr><td>{{ t('vw_cloudflare.diag_general_status') }}</td><td><StatusPill :label="statusLabel" :tone="statusTone" /></td></tr>
        <tr><td>{{ t('vw_cloudflare.diag_api_token') }}</td><td><StatusPill :label="data?.token_configured ? t('vw_cloudflare.yes_0600') : t('vw_cloudflare.no')" :tone="data?.token_configured ? 'ok' : 'warn'" /></td></tr>
        <tr><td>{{ t('vw_cloudflare.diag_tunnel_token') }}</td><td><StatusPill :label="data?.tunnel_token_configured ? t('vw_cloudflare.yes_0600') : t('vw_cloudflare.no')" :tone="data?.tunnel_token_configured ? 'ok' : 'warn'" /></td></tr>
        <tr><td>{{ t('vw_cloudflare.diag_binary') }}</td><td>{{ data?.connector?.installed ? data.connector.version : t('vw_cloudflare.val_not_installed') }}</td></tr>
        <tr><td>{{ t('vw_cloudflare.diag_last_test') }}</td><td>{{ fmtEpoch(data?.last_sync) }}</td></tr>
        <tr><td>{{ t('vw_cloudflare.diag_last_error') }}</td><td>{{ data?.last_error || t('vw_cloudflare.no_error') }}</td></tr>
      </tbody></table></div>
    </div>

    <!-- DEMAIS ABAS ESPECÍFICAS -->
    <div v-else class="card">
      <div class="card-hdr">
        <h2 class="card-title">{{ currentTabLabel }}</h2>
        <StatusPill :label="data?.token_configured ? t('vw_cloudflare.status_awaiting_sync') : t('vw_cloudflare.status_not_configured')" :tone="data?.token_configured ? 'info' : 'muted'" />
      </div>
      <div v-if="!data?.token_configured" class="notice warn mb-2">
        {{ t('vw_cloudflare.configure_notice', { acct: 'Account ID', token: 'API Token', tab: t('vw_cloudflare.tab_account'), section: currentTabLabel }) }}
      </div>
      <div class="switch-row" v-if="tab === 'waf'"><div><strong>{{ t('vw_cloudflare.waf_sync') }}</strong><span>{{ t('vw_cloudflare.waf_sync_sub') }}</span></div><input type="checkbox" class="toggle" v-model="form.waf_enabled" /></div>
      <div class="switch-row" v-else-if="tab === 'gateway'"><div><strong>{{ t('vw_cloudflare.gw_int') }}</strong><span>{{ t('vw_cloudflare.gw_int_sub') }}</span></div><input type="checkbox" class="toggle" v-model="form.gateway_enabled" /></div>
      <div class="switch-row" v-else-if="tab === 'dns'"><div><strong>{{ t('vw_cloudflare.dns_sync') }}</strong><span>{{ t('vw_cloudflare.dns_sync_sub', { zone: form.zone_id || t('vw_cloudflare.not_defined') }) }}</span></div><input type="checkbox" class="toggle" v-model="form.dns_sync_enabled" /></div>
      <div class="switch-row" v-else-if="tab === 'access'"><div><strong>{{ t('vw_cloudflare.zt_policies') }}</strong><span>{{ t('vw_cloudflare.zt_policies_sub') }}</span></div><input type="checkbox" class="toggle" v-model="form.zero_trust_enabled" /></div>
      <div v-else class="empty"><strong>{{ t('vw_cloudflare.empty_routes_title') }}</strong>{{ t('vw_cloudflare.empty_routes_body') }}</div>
    </div>
  </div>
</template>
