<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, fmtEpoch, notify } from '../api/client'
import { fmtLocaleNumber, t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import MetricCard from '../components/MetricCard.vue'
import TabBar from '../components/TabBar.vue'

const loading = ref(false)
const reg = ref<any>(null)
const valRes = ref<any>(null)
const diagRes = ref<any>(null)
const activeTab = ref('overview')
const filterQ = ref('')
const selected = ref<any>(null)
const cfgForm = reactive({ profile: 'Balanced', timeout_secs: 10, rate_limit_rpm: 120, wan_enabled: false })
const peerForm = reactive({ name: '', address: '' })

const tabs = computed(() => [
  { id: 'overview', label: t('vw_proto.tab_overview') },
  { id: 'management', label: t('vw_proto.tab_management') },
  { id: 'runtime', label: t('vw_proto.tab_runtime') },
  { id: 'dependencies', label: t('vw_proto.tab_dependencies') },
  { id: 'security', label: t('vw_proto.tab_security') },
  { id: 'sessions', label: t('vw_proto.tab_sessions') },
  { id: 'peers', label: t('vw_proto.tab_peers') },
  { id: 'diagnostics', label: t('vw_proto.tab_diagnostics') },
  { id: 'performance', label: t('vw_proto.tab_performance') },
  { id: 'events', label: t('vw_proto.tab_events') },
  { id: 'compatibility', label: t('vw_proto.tab_compatibility') },
  { id: 'history', label: t('vw_proto.tab_history') },
])

const protocols = computed<any[]>(() => reg.value?.protocols || [])
const filteredProtocols = computed(() => {
  const q = filterQ.value.trim().toLowerCase()
  if (!q) return protocols.value
  return protocols.value.filter(p =>
    p.id.toLowerCase().includes(q) || p.name.toLowerCase().includes(q) || p.kind.toLowerCase().includes(q)
  )
})

const activeCount = computed(() => protocols.value.filter(p => p.runtime_state === 'ACTIVE' || p.runtime_state === 'LOCAL_ONLY').length)
const disabledCount = computed(() => protocols.value.filter(p => p.runtime_state === 'DISABLED' || p.runtime_state === 'NOT_CONFIGURED').length)
const blockedCount = computed(() => protocols.value.filter(p => p.runtime_state === 'BLOCKED_BY_DEPENDENCY').length)

function descFor(p: any) {
  const key = `vw_proto.desc_${p.id}`
  const tr = t(key)
  return tr !== key ? tr : p.notes
}

function matTone(m: string) {
  if (m === 'INTEGRATION_TESTED' || m === 'OPERATIONALLY_VALIDATED') return 'ok'
  if (m === 'IMPLEMENTED') return 'info'
  if (m === 'PARTIAL') return 'warn'
  return 'muted'
}

function rtTone(s: string) {
  if (s === 'ACTIVE' || s === 'LOCAL_ONLY') return 'ok'
  if (s === 'BLOCKED_BY_DEPENDENCY' || s === 'FAILED') return 'err'
  if (s === 'DEGRADED' || s === 'NOT_CONFIGURED') return 'warn'
  return 'muted'
}

async function load() {
  loading.value = true
  try {
    reg.value = await api('/api/v1/protocols/registry')
    if (selected.value) {
      const updated = (reg.value?.protocols || []).find((x: any) => x.id === selected.value.id)
      if (updated) openManage(updated)
    }
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

function openManage(p: any) {
  selected.value = p
  Object.assign(cfgForm, {
    profile: p.config?.profile || 'Balanced',
    timeout_secs: p.config?.timeout_secs ?? 10,
    rate_limit_rpm: p.config?.rate_limit_rpm ?? 120,
    wan_enabled: !!p.config?.wan_enabled,
  })
}

async function runValidate() {
  try {
    valRes.value = await api('/api/v1/protocols/validate', 'POST', {})
    notify(t('vw_proto.validated_msg', { passed: valRes.value.passed, total: valRes.value.total }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function compAction(id: string, action: string, extra: Record<string, any> = {}) {
  try {
    const res = await api('/api/v1/protocols/component/action', 'POST', { id, action, ...extra })
    if (action === 'diagnose' || action === 'test' || action === 'validate') {
      diagRes.value = res
    } else if (action === 'export') {
      const blob = new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' })
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `aegis-${id}-config.json`; a.click()
    }
    notify(t('vw_proto.ctl_ok', { id, action }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function ctlDaemon(id: string, action: 'start' | 'stop' | 'restart') {
  try {
    await api('/api/v1/protocols/control', 'POST', { id, action })
    notify(t('vw_proto.ctl_ok', { id, action }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function installPkgDep(pkg: string) {
  try {
    await api('/api/v1/system/packages', 'POST', { action: 'install', package: pkg })
    notify(t('vw_proto.ctl_ok', { id: pkg, action: 'install' }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function addPeer() {
  if (!peerForm.address.trim()) return
  await compAction('ADP', 'peer_add', { name: peerForm.name || 'peer', address: peerForm.address })
  peerForm.name = ''; peerForm.address = ''
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader
      title="AEGIS Protocol Center 2.0"
      :subtitle="t('vw_proto.subtitle')"
      :status-label="t('vw_proto.entries_count', { count: reg?.total ?? 20 })"
      status-tone="info"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-primary" @click="runValidate">{{ t('vw_proto.validate_btn') }}</button>
      </template>
    </PageHeader>

    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_proto.active_count')" :value="activeCount" icon="activity" tone="ok" />
      <MetricCard :label="t('vw_proto.disabled_count')" :value="disabledCount" icon="layers" tone="muted" />
      <MetricCard :label="t('vw_proto.blocked_count')" :value="blockedCount" icon="alert" :tone="blockedCount ? 'warn' : 'ok'" />
      <MetricCard :label="t('vw_proto.registry_card')" :value="reg?.registry_present ? t('vw_proto.present') : t('vw_proto.missing')" :hint="t('vw_proto.bytes_hint', { bytes: fmtLocaleNumber(reg?.registry_bytes ?? 0) })" icon="lock" :tone="reg?.registry_present ? 'ok' : 'warn'" />
    </div>

    <div v-if="valRes" class="card mb-2">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_proto.val_title') }}</h2><StatusPill :label="`${valRes.passed}/${valRes.total} OK`" :tone="valRes.passed === valRes.total ? 'ok' : 'warn'" /></div>
      <div class="grid g-4">
        <div v-for="c in valRes.checks" :key="c.check" class="switch-row">
          <span class="mono">{{ c.check }}</span>
          <StatusPill :label="c.ok ? 'PASS' : 'PENDING'" :tone="c.ok ? 'ok' : 'warn'" />
        </div>
      </div>
    </div>

    <div class="card">
      <TabBar v-model="activeTab" :tabs="tabs" />

      <!-- 1. OVERVIEW -->
      <div v-if="activeTab === 'overview'">
        <div class="notice info mb-2">{{ t('vw_proto.wan_disabled_note') }}</div>
        <div class="grid g-3">
          <div v-for="p in protocols" :key="p.id" class="card" style="padding:12px">
            <div class="card-hdr" style="margin-bottom:6px">
              <strong class="mono">{{ p.id }} <span class="pill muted" style="font-size:10px">{{ p.kind }}</span></strong>
              <StatusPill :label="p.runtime_state" :tone="rtTone(p.runtime_state)" />
            </div>
            <div style="font-size:12px;margin-bottom:8px">{{ descFor(p) }}</div>
            <div class="flex" style="justify-content:space-between;align-items:center">
              <StatusPill :label="p.maturity" :tone="matTone(p.maturity)" />
              <button class="btn btn-sm btn-sec" @click="openManage(p); activeTab = 'management'">{{ t('vw_proto.btn_manage') }}</button>
            </div>
          </div>
        </div>
      </div>

      <!-- 2. PROTOCOL MANAGEMENT -->
      <div v-else-if="activeTab === 'management'">
        <div class="flex mb-2" style="gap:8px;justify-content:space-between;flex-wrap:wrap">
          <input v-model="filterQ" class="input" style="max-width:320px" :placeholder="t('vw_proto.filter_ph')" />
        </div>
        <div class="tbl-wrap"><table class="tbl"><thead><tr>
          <th>ID</th><th>{{ t('vw_proto.col_name') }}</th><th>{{ t('vw_proto.col_kind') }}</th>
          <th>{{ t('vw_proto.col_runtime') }}</th><th>{{ t('vw_proto.col_security') }}</th><th>{{ t('vw_proto.col_maturity') }}</th>
          <th>{{ t('vw_proto.col_notes') }}</th><th>{{ t('vw_proto.col_control') }}</th>
        </tr></thead><tbody>
          <tr v-for="p in filteredProtocols" :key="p.id">
            <td class="mono"><strong>{{ p.id }}</strong></td>
            <td>{{ p.name }}</td>
            <td><span class="pill muted">{{ p.kind }}</span></td>
            <td><StatusPill :label="p.runtime_state" :tone="rtTone(p.runtime_state)" /></td>
            <td><StatusPill :label="p.security_state" :tone="p.security_state === 'VERIFIED' ? 'ok' : 'warn'" /></td>
            <td><StatusPill :label="p.maturity" :tone="matTone(p.maturity)" /></td>
            <td class="card-sub">{{ descFor(p) }}</td>
            <td>
              <div class="flex" style="gap:4px">
                <button class="btn btn-sm btn-primary" @click="openManage(p)">{{ t('vw_proto.btn_manage') }}</button>
                <button v-if="!p.mandatory && p.runtime_state === 'DISABLED'" class="btn btn-sm btn-sec" @click="compAction(p.id, 'enable')">{{ t('vw_proto.btn_enable') }}</button>
                <button v-else-if="!p.mandatory" class="btn btn-sm btn-sec" @click="compAction(p.id, 'disable')">{{ t('vw_proto.btn_disable') }}</button>
                <StatusPill v-else :label="t('vw_proto.protected_lbl')" tone="info" />
              </div>
            </td>
          </tr>
        </tbody></table></div>

        <!-- COMPONENT DETAIL PANEL -->
        <div v-if="selected" class="card mt-2" style="border-left:4px solid var(--im-accent)">
          <div class="card-hdr">
            <h3 class="card-title">{{ t('vw_proto.comp_details') }}: {{ selected.id }} — {{ selected.name }}</h3>
            <button class="btn-icon" @click="selected = null">✕</button>
          </div>
          <p class="mb-2" style="font-size:12.5px">{{ descFor(selected) }}</p>
          <div v-if="selected.mandatory" class="notice info mb-2">{{ selected.protected_reason }}</div>
          <div class="grid g-4 mb-2">
            <MetricCard :label="t('vw_proto.col_version')" :value="selected.version" :hint="(selected.supported_versions || []).join(', ')" icon="award" tone="info" />
            <MetricCard :label="t('vw_proto.col_runtime')" :value="selected.runtime_state" icon="activity" :tone="rtTone(selected.runtime_state)" />
            <MetricCard :label="t('vw_proto.col_security')" :value="selected.security_state" icon="lock" :tone="selected.security_state === 'VERIFIED' ? 'ok' : 'warn'" />
            <MetricCard :label="t('vw_proto.col_maturity')" :value="selected.maturity" icon="shield" :tone="matTone(selected.maturity)" />
          </div>
          <div class="form-grid mb-2">
            <div class="field"><label>{{ t('vw_proto.profile_lbl') }}</label><select v-model="cfgForm.profile" class="select"><option value="Essential">Essential</option><option value="Balanced">Balanced</option><option value="HighSecurity">High Security</option><option value="default">default</option></select></div>
            <div class="field"><label>{{ t('vw_proto.timeout_lbl') }}</label><input v-model.number="cfgForm.timeout_secs" type="number" class="input mono" /></div>
            <div class="field"><label>{{ t('vw_proto.ratelimit_lbl') }}</label><input v-model.number="cfgForm.rate_limit_rpm" type="number" class="input mono" /></div>
          </div>
          <div class="flex mb-2" style="gap:6px;flex-wrap:wrap">
            <button class="btn btn-primary" @click="compAction(selected.id, 'apply', cfgForm)">{{ t('vw_proto.btn_apply') }}</button>
            <button class="btn btn-sec" @click="compAction(selected.id, 'diagnose')">{{ t('vw_proto.btn_diagnose') }}</button>
            <button v-if="selected.daemon_unit" class="btn btn-sec" @click="ctlDaemon(selected.id, 'restart')">{{ t('vw_proto.btn_restart') }}</button>
            <button class="btn btn-sec" @click="compAction(selected.id, 'export')">{{ t('vw_proto.btn_export') }}</button>
            <button class="btn btn-sec" @click="compAction(selected.id, 'restore')">{{ t('vw_proto.btn_restore') }}</button>
            <button v-if="!selected.mandatory && selected.runtime_state === 'DISABLED'" class="btn btn-primary" @click="compAction(selected.id, 'enable')">{{ t('vw_proto.btn_enable') }}</button>
            <button v-if="!selected.mandatory && selected.runtime_state !== 'DISABLED'" class="btn btn-danger" @click="compAction(selected.id, 'disable')">{{ t('vw_proto.btn_disable') }}</button>
          </div>
          <div class="mono" style="font-size:11.5px"><strong>{{ t('vw_proto.operations_lbl') }}:</strong> {{ (selected.operations || []).join(' · ') }}</div>
        </div>
      </div>

      <!-- 3. RUNTIME STATUS -->
      <div v-else-if="activeTab === 'runtime'" class="tbl-wrap"><table class="tbl"><thead><tr>
        <th>ID</th><th>Daemon</th><th>{{ t('vw_proto.col_runtime') }}</th><th>{{ t('vw_proto.col_control') }}</th>
      </tr></thead><tbody>
        <tr v-for="p in protocols" :key="p.id">
          <td class="mono"><strong>{{ p.id }}</strong></td>
          <td class="mono">{{ p.daemon_unit || 'embedded' }}</td>
          <td><StatusPill :label="p.runtime_state" :tone="rtTone(p.runtime_state)" /></td>
          <td>
            <div v-if="p.daemon_unit && !p.mandatory" class="flex" style="gap:4px">
              <button class="btn btn-sm btn-primary" @click="ctlDaemon(p.id, 'start')">{{ t('vw_proto.btn_start') }}</button>
              <button class="btn btn-sm btn-sec" @click="ctlDaemon(p.id, 'restart')">{{ t('vw_proto.btn_restart') }}</button>
              <button class="btn btn-sm btn-danger" @click="ctlDaemon(p.id, 'stop')">{{ t('vw_proto.btn_stop') }}</button>
            </div>
            <StatusPill v-else :label="p.mandatory ? t('vw_proto.protected_lbl') : 'embedded'" tone="info" />
          </td>
        </tr>
      </tbody></table></div>

      <!-- 4. DEPENDENCIES -->
      <div v-else-if="activeTab === 'dependencies'" class="tbl-wrap"><table class="tbl"><thead><tr>
        <th>ID</th><th>Status</th><th>Dependencies</th>
      </tr></thead><tbody>
        <tr v-for="p in protocols" :key="p.id">
          <td class="mono"><strong>{{ p.id }}</strong></td>
          <td><StatusPill :label="p.dependencies?.satisfied ? 'SATISFIED' : 'MISSING'" :tone="p.dependencies?.satisfied ? 'ok' : 'warn'" /></td>
          <td>
            <div v-if="!(p.dependencies?.items || []).length" class="card-sub">-</div>
            <div v-for="d in p.dependencies?.items || []" :key="d.name" class="flex" style="gap:6px;margin-bottom:3px;align-items:center">
              <StatusPill :label="d.ok ? 'OK' : 'MISSING'" :tone="d.ok ? 'ok' : 'err'" />
              <span class="mono" style="font-size:12px">{{ d.kind }}: {{ d.name }}</span>
              <button v-if="!d.ok && d.installable_pkg" class="btn btn-sm btn-primary" @click="installPkgDep(d.installable_pkg)">Install {{ d.installable_pkg }}</button>
            </div>
          </td>
        </tr>
      </tbody></table></div>

      <!-- 5. SECURITY & TRUST -->
      <div v-else-if="activeTab === 'security'">
        <div class="grid g-4 mb-2">
          <MetricCard label="OpenSSL" :value="reg?.quantum?.openssl_version || '-'" icon="lock" tone="ok" />
          <MetricCard label="Ed25519" :value="reg?.quantum?.ed25519 ? 'Supported' : 'No'" icon="award" :tone="reg?.quantum?.ed25519 ? 'ok' : 'warn'" />
          <MetricCard label="ML-DSA-65" :value="reg?.quantum?.ml_dsa_65 ? 'Supported' : 'No'" icon="shield" :tone="reg?.quantum?.ml_dsa_65 ? 'ok' : 'warn'" />
          <MetricCard label="X25519MLKEM768" :value="reg?.quantum?.x25519_mlkem768 ? 'Supported' : 'No'" icon="cpu" :tone="reg?.quantum?.x25519_mlkem768 ? 'ok' : 'warn'" />
        </div>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>ID</th><th>{{ t('vw_proto.col_security') }}</th><th>WAN Default</th></tr></thead><tbody>
          <tr v-for="p in protocols" :key="p.id"><td class="mono"><strong>{{ p.id }}</strong></td><td><StatusPill :label="p.security_state" :tone="p.security_state === 'VERIFIED' ? 'ok' : 'warn'" /></td><td class="mono">{{ p.wan_default }}</td></tr>
        </tbody></table></div>
      </div>

      <!-- 6. SESSIONS -->
      <div v-else-if="activeTab === 'sessions'" class="tbl-wrap"><table class="tbl"><thead><tr>
        <th>Protocol</th><th>Service</th><th>Transport</th><th>State</th><th>Replay Guard</th><th>Bounded Queue</th>
      </tr></thead><tbody>
        <tr v-for="s in reg?.sessions || []" :key="s.protocol"><td class="mono"><strong>{{ s.protocol }}</strong></td><td class="mono">{{ s.service }}</td><td>{{ s.transport }}</td><td><StatusPill :label="s.state" :tone="s.state === 'ESTABLISHED' ? 'ok' : 'warn'" /></td><td>{{ s.replay_protection ? 'ON' : 'OFF' }}</td><td>{{ s.bounded_queue ? 'ON' : 'OFF' }}</td></tr>
      </tbody></table></div>

      <!-- 7. PEERS -->
      <div v-else-if="activeTab === 'peers'">
        <div class="notice info mb-2">{{ t('vw_proto.wan_disabled_note') }}</div>
        <div class="flex mb-2" style="gap:8px;flex-wrap:wrap">
          <input v-model="peerForm.name" class="input" style="max-width:200px" :placeholder="t('vw_proto.peer_name')" />
          <input v-model="peerForm.address" class="input mono" style="max-width:240px" :placeholder="t('vw_proto.peer_addr')" />
          <button class="btn btn-primary" @click="addPeer">{{ t('vw_proto.btn_add_peer') }}</button>
        </div>
        <div v-if="(reg?.peers || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>Name</th><th>Address</th><th>Source</th><th>Trust</th><th>Actions</th></tr></thead><tbody>
          <tr v-for="pr in reg.peers" :key="pr.id"><td>{{ pr.name }}</td><td class="mono">{{ pr.address }}</td><td class="mono">{{ pr.source }}</td><td><StatusPill :label="pr.trust_state" :tone="pr.trust_state === 'APPROVED_TRUSTED' ? 'ok' : 'warn'" /></td><td class="flex" style="gap:4px"><button class="btn btn-sm btn-primary" @click="compAction('ADP', 'peer_approve', { peer_id: pr.id })">{{ t('vw_proto.btn_approve') }}</button><button class="btn btn-sm btn-danger" @click="compAction('ADP', 'peer_remove', { peer_id: pr.id })">{{ t('vw_proto.btn_remove') }}</button></td></tr>
        </tbody></table></div>
        <div v-else class="empty">No peers registered yet.</div>
      </div>

      <!-- 8. DIAGNOSTICS -->
      <div v-else-if="activeTab === 'diagnostics'">
        <div class="flex mb-2" style="gap:6px;flex-wrap:wrap">
          <button v-for="id in ['AGP','AGP-Q','AEP','AIGP','ACNP','AUP']" :key="id" class="btn btn-sec" @click="compAction(id, 'diagnose')">{{ t('vw_proto.btn_diagnose') }} {{ id }}</button>
        </div>
        <div v-if="diagRes" class="notice" :class="diagRes.ok ? 'ok' : 'warn'"><strong>{{ diagRes.id }}:</strong> {{ diagRes.summary }}</div>
      </div>

      <!-- 9. PERFORMANCE -->
      <div v-else-if="activeTab === 'performance'" class="grid g-4">
        <MetricCard label="Uptime" :value="Math.round(reg?.performance?.uptime_secs || 0)" icon="activity" tone="ok" />
        <MetricCard label="Load Average" :value="reg?.performance?.load_avg || '-'" icon="cpu" tone="info" />
        <MetricCard label="Max AGP Frame" :value="`${reg?.performance?.max_agp_bytes || 131072} B`" icon="layers" tone="muted" />
        <MetricCard label="Replay Window" :value="`${reg?.performance?.timestamp_skew_secs || 300} s`" icon="lock" tone="ok" />
      </div>

      <!-- 10. EVENTS & LOGS -->
      <div v-else-if="activeTab === 'events'">
        <div v-if="(reg?.history || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>Time</th><th>ID</th><th>Action</th><th>Actor</th><th>Result</th><th>Detail</th></tr></thead><tbody>
          <tr v-for="(h, i) in reg.history" :key="i"><td class="mono">{{ fmtEpoch(h.ts) }}</td><td class="mono">{{ h.id }}</td><td class="mono">{{ h.action }}</td><td>{{ h.actor }}</td><td><StatusPill :label="h.ok ? 'OK' : 'FAIL'" :tone="h.ok ? 'ok' : 'err'" /></td><td>{{ h.detail }}</td></tr>
        </tbody></table></div>
        <div v-else class="empty">-</div>
      </div>

      <!-- 11. COMPATIBILITY -->
      <div v-else-if="activeTab === 'compatibility'" class="tbl-wrap"><table class="tbl"><thead><tr><th>ID</th><th>Version</th><th>{{ t('vw_proto.supported_vers') }}</th><th>Namespace</th></tr></thead><tbody>
        <tr v-for="p in protocols" :key="p.id"><td class="mono"><strong>{{ p.id }}</strong></td><td class="mono">{{ p.version }}</td><td class="mono">{{ (p.supported_versions || []).join(', ') }}</td><td class="mono">{{ p.namespace }}</td></tr>
      </tbody></table></div>

      <!-- 12. CONFIG HISTORY -->
      <div v-else class="tbl-wrap"><table class="tbl"><thead><tr><th>Time</th><th>Component</th><th>Action</th><th>Detail</th></tr></thead><tbody>
        <tr v-for="(h, i) in reg?.history || []" :key="i"><td class="mono">{{ fmtEpoch(h.ts) }}</td><td class="mono">{{ h.id }}</td><td class="mono">{{ h.action }}</td><td>{{ h.detail }}</td></tr>
      </tbody></table></div>
    </div>
  </div>
</template>
