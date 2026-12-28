<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const emit = defineEmits<{ (e: 'navigate', id: string): void }>()
const loading = ref(false)
const cat = ref<any>(null)
const deps = ref<any>(null)
const aptPkgs = ref<any[]>([])
const aptLog = ref('')
const lbCfg = ref<any>({ enabled: false, frontends: [], backends: [] })
const lbForm = reactive({ name: 'web_app', listen_port: 8443, balance: 'roundrobin', servers: '127.0.0.1:8080' })
const filter = ref('all')

const routeMap: Record<string, string> = {
  nftables: 'firewall', dnsmasq: 'dhcpv4', 'kea-dhcp4': 'dhcpv4', unbound: 'unbound',
  radvd: 'dhcpv6', chrony: 'ntp', nginx: 'certificates', suricata: 'ids',
  wireguard: 'vpn', strongswan: 'vpn', openvpn: 'vpn', 'aegis-fw-agent': 'tasks-services', 'aegis-web': 'sysinfo',
}

async function load() {
  loading.value = true
  try {
    const [c, d, a, l] = await Promise.all([
      api('/api/v1/services/catalog'),
      api('/api/v1/services/dependencies'),
      api('/api/v1/services/apt').catch(() => ({ packages: [] })),
      api('/api/v1/lb').catch(() => ({ enabled: false, frontends: [], backends: [] })),
    ])
    cat.value = c; deps.value = d; aptPkgs.value = (a.data?.packages || a.packages || []).filter((p: any) => !['keepalived', 'conntrackd'].includes(p.package)); lbCfg.value = l
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function saveAndApplyLb(applyNow: boolean) {
  try {
    const srvs = lbForm.servers.split(',').map((s: string) => s.trim()).filter(Boolean)
    const next = {
      enabled: lbCfg.value.enabled,
      frontends: [{ name: `${lbForm.name}_fe`, bind: `0.0.0.0:${lbForm.listen_port}`, mode: 'http', backend: lbForm.name }],
      backends: [{ name: lbForm.name, mode: 'http', balance: lbForm.balance, health_check: '/health', servers: srvs.map((addr: string, i: number) => ({ name: `srv${i+1}`, address: addr, drain: false })) }],
    }
    await api('/api/v1/lb', 'POST', next)
    if (applyNow) {
      const r = await api('/api/v1/lb/apply', 'POST', {})
      notify(t('vw_servicescatalog.lb_applied', { state: r.data?.state || r.state || 'ok' }), 'ok')
    } else {
      notify(t('vw_servicescatalog.lb_saved'), 'ok')
    }
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function aptOp(action: 'simulate' | 'install' | 'remove', pkg: string) {
  try {
    const r = await api('/api/v1/services/apt', 'POST', { action, package: pkg })
    const d = r.data || r
    aptLog.value = d.output || d.stderr || JSON.stringify(d)
    notify(t('vw_servicescatalog.apt_done', { action, pkg }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

const rows = computed(() => (cat.value?.services || []).filter((s: any) => {
  if (filter.value === 'installed') return s.installed
  if (filter.value === 'active') return s.state === 'active'
  if (filter.value === 'missing') return !s.installed
  return true
}))

const controllable = new Set(['dnsmasq','unbound','chrony','aegis-dns-proxy','aegis-update-server','nginx','suricata','haproxy','frr','freeradius'])
async function ctl(unit: string, action: string) {
  try {
    const r = await api('/api/v1/services/control', 'POST', { unit, action })
    notify(`${unit}: ${action} -> ${r.state}`, 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}
onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_servicescatalog.title')" :subtitle="t('vw_servicescatalog.subtitle')" :status-label="t('vw_servicescatalog.status_installed', { installed: cat?.installed_count ?? 0, total: cat?.total ?? 20 })" status-tone="info" :loading="loading" @refresh="load" />
    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_servicescatalog.metric_cataloged')" :value="cat?.total ?? 20" icon="layers" tone="accent" />
      <MetricCard :label="t('vw_servicescatalog.metric_installed')" :value="cat?.installed_count ?? 0" :hint="t('vw_servicescatalog.metric_installed_hint')" icon="server" tone="info" />
      <MetricCard :label="t('vw_servicescatalog.metric_running')" :value="cat?.running_count ?? 0" hint="systemd is-active" icon="activity" tone="ok" />
      <MetricCard :label="t('vw_servicescatalog.metric_conflicts')" :value="deps?.conflict_count ?? 0" icon="shield-alert" :tone="(deps?.conflict_count || 0) > 0 ? 'warn' : 'ok'" />
    </div>
    <div v-if="(deps?.conflicts || []).length" class="card mb-2">
      <div v-for="c in deps.conflicts" :key="c.code" class="notice" :class="c.severity === 'critical' ? 'err' : 'warn'">
        <strong>{{ c.code }}:</strong> {{ c.message }}
      </div>
    </div>
    <div class="card">
      <div class="card-hdr">
        <h2 class="card-title">{{ t('vw_servicescatalog.inventory_title') }}</h2>
        <div class="flex">
          <button v-for="f in ['all','installed','active','missing']" :key="f" class="chip" :class="{ active: filter === f }" @click="filter = f">
            {{ f === 'all' ? t('vw_servicescatalog.filter_all') : f === 'installed' ? t('vw_servicescatalog.filter_installed') : f === 'active' ? t('vw_servicescatalog.filter_active') : t('vw_servicescatalog.filter_missing') }}
          </button>
        </div>
      </div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_servicescatalog.col_service') }}</th><th>{{ t('vw_servicescatalog.col_category') }}</th><th>{{ t('vw_servicescatalog.col_license') }}</th><th>{{ t('vw_servicescatalog.col_binary') }}</th><th>{{ t('vw_servicescatalog.col_state') }}</th><th>{{ t('vw_servicescatalog.col_type') }}</th><th>{{ t('vw_servicescatalog.col_action') }}</th></tr></thead><tbody>
        <tr v-for="s in rows" :key="s.id">
          <td><strong>{{ s.name }}</strong><div class="card-sub">{{ s.description }}</div></td>
          <td><span class="pill muted">{{ s.category }}</span></td>
          <td class="mono">{{ s.license }}</td>
          <td class="mono">{{ s.installed ? s.binary : t('vw_servicescatalog.missing_bin') }}</td>
          <td><StatusPill :label="s.state === 'active' ? t('vw_servicescatalog.state_active') : s.installed ? s.state : t('vw_servicescatalog.state_not_installed')" :tone="s.state === 'active' ? 'ok' : s.installed ? 'warn' : 'muted'" /></td>
          <td><StatusPill :label="s.essential ? t('vw_servicescatalog.type_essential') : t('vw_servicescatalog.type_optional')" :tone="s.essential ? 'info' : 'muted'" /></td>
          <td><div class="flex" style="gap:4px;flex-wrap:wrap"><button v-if="routeMap[s.id]" class="btn btn-sm btn-sec" @click="emit('navigate', routeMap[s.id])">{{ t('vw_servicescatalog.btn_configure') }}</button><button v-if="s.installed && controllable.has(s.id)" class="btn btn-sm btn-sec" @click="ctl(s.id, 'restart')">{{ t('vw_servicescatalog.btn_restart') }}</button><button v-if="s.installed && controllable.has(s.id) && s.state !== 'active'" class="btn btn-sm btn-primary" @click="ctl(s.id, 'start')">{{ t('vw_servicescatalog.btn_start') }}</button><span v-if="!routeMap[s.id] && !(s.installed && controllable.has(s.id))" class="card-sub">{{ t('vw_servicescatalog.optional_pkg') }}</span></div></td>
        </tr>
      </tbody></table></div>
    </div>

    <div class="card" style="margin-top:14px">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_servicescatalog.apt_title') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Package</th><th>{{ t('vw_servicescatalog.col_state') }}</th><th>Version</th><th>{{ t('vw_servicescatalog.col_action') }}</th></tr></thead><tbody>
        <tr v-for="p in aptPkgs" :key="p.package">
          <td class="mono"><strong>{{ p.package }}</strong></td>
          <td><StatusPill :label="p.installed ? t('vw_servicescatalog.filter_installed') : t('vw_servicescatalog.state_not_installed')" :tone="p.installed ? 'ok' : 'muted'" /></td>
          <td class="mono">{{ p.version || '—' }}</td>
          <td><div class="flex" style="gap:4px">
            <button class="btn btn-sm btn-sec" @click="aptOp('simulate', p.package)">{{ t('vw_servicescatalog.apt_sim') }}</button>
            <button v-if="!p.installed" class="btn btn-sm btn-primary" @click="aptOp('install', p.package)">{{ t('vw_servicescatalog.apt_install') }}</button>
            <button v-else class="btn btn-sm btn-danger" @click="aptOp('remove', p.package)">{{ t('vw_servicescatalog.apt_remove') }}</button>
          </div></td>
        </tr>
      </tbody></table></div>
      <pre v-if="aptLog" class="raw-code mt-2">{{ aptLog }}</pre>
    </div>

    <div class="card" style="margin-top:14px">
      <div class="card-hdr">
        <h2 class="card-title">{{ t('vw_servicescatalog.lb_title') }}</h2>
        <div class="flex" style="gap:8px">
          <label class="flex" style="gap:6px;align-items:center"><input type="checkbox" class="toggle" v-model="lbCfg.enabled" /><span>{{ t('vw_servicescatalog.lb_enable') }}</span></label>
          <button class="btn btn-sec" @click="saveAndApplyLb(false)">{{ t('vw_servicescatalog.lb_save_btn') }}</button>
          <button class="btn btn-primary" @click="saveAndApplyLb(true)">{{ t('vw_servicescatalog.lb_apply_btn') }}</button>
        </div>
      </div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_servicescatalog.lb_name') }}</label><input v-model="lbForm.name" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_servicescatalog.lb_port') }}</label><input v-model.number="lbForm.listen_port" type="number" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_servicescatalog.lb_algo') }}</label><select v-model="lbForm.balance" class="select"><option value="roundrobin">roundrobin</option><option value="leastconn">leastconn</option><option value="source">source</option></select></div>
        <div class="field"><label>{{ t('vw_servicescatalog.lb_servers') }}</label><input v-model="lbForm.servers" class="input mono" placeholder="10.200.10.10:8080, 10.200.10.11:8080" /></div>
      </div>
    </div>
  </div>
</template>
