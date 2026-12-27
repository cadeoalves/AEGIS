<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, downloadText, fmtEpoch, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('overview')
const loading = ref(false)
const data = ref<any>(null)
const form = reactive({
  mode: 'assisted',
  baseline_pps: 2000,
  burst_multiplier: 3.0,
  default_ttl_secs: 600,
  xdp_acceleration_enabled: false,
})

const tabs = computed(() => [
  { id: 'overview', label: t('vw_adaptive.tab_overview') },
  { id: 'patterns', label: t('vw_adaptive.tab_patterns') },
  { id: 'rules', label: t('vw_adaptive.tab_rules') },
  { id: 'config', label: t('vw_adaptive.tab_config') },
  { id: 'reports', label: t('vw_adaptive.tab_reports') },
])

async function load() {
  loading.value = true
  try {
    data.value = await api('/api/v1/adaptive-defense')
    if (data.value?.config) {
      form.mode = data.value.config.mode || 'assisted'
      form.baseline_pps = data.value.config.baseline_pps || 2000
      form.burst_multiplier = data.value.config.burst_multiplier || 3.0
      form.default_ttl_secs = data.value.config.default_ttl_secs || 600
      form.xdp_acceleration_enabled = !!data.value.config.xdp_acceleration_enabled
    }
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function saveConfig() {
  try {
    await api('/api/v1/adaptive-defense/config', 'POST', { ...form })
    notify(t('vw_adaptive.saved_ok'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function rollbackRule(id: string) {
  try {
    await api('/api/v1/adaptive-defense/rollback', 'POST', { id })
    notify(t('vw_adaptive.rollback_ok'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function emergencyStop() {
  try {
    await api('/api/v1/adaptive-defense/emergency-stop', 'POST', {})
    notify(t('vw_adaptive.emergency_ok'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

function exportJson() {
  downloadText('aegis-adaptive-defense.json', JSON.stringify(data.value || {}, null, 2), 'application/json')
}

function exportCsv() {
  const rows = [['id', 'service', 'protocol', 'action', 'confidence', 'risk', 'enforcement_state']]
  for (const r of data.value?.rules || []) {
    rows.push([r.id, r.service, r.protocol, r.action, String(r.confidence), String(r.risk), r.enforcement_state])
  }
  downloadText('aegis-adaptive-defense.csv', rows.map(r => r.join(',')).join('\n'), 'text/csv')
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      :title="t('vw_adaptive.title')"
      :subtitle="t('vw_adaptive.subtitle')"
      :status-label="data?.enforcement_state || 'released'"
      :status-tone="data?.enforcement_state === 'failed' ? 'err' : (data?.active_mitigations > 0 ? 'warn' : 'ok')"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-danger" @click="emergencyStop">{{ t('vw_adaptive.btn_emergency') }}</button>
      </template>
    </PageHeader>

    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'overview'">
      <div class="grid g-4 mb-2">
        <MetricCard :label="t('vw_adaptive.mc_state')" :value="data?.enforcement_state || 'released'" :hint="data?.nft_table || 'inet aegis_adaptive_defense'" icon="shield" :tone="data?.enforcement_state === 'failed' ? 'err' : 'ok'" />
        <MetricCard :label="t('vw_adaptive.mc_active')" :value="data?.active_mitigations ?? 0" :hint="data?.config?.mode || 'assisted'" icon="shield-alert" :tone="(data?.active_mitigations || 0) > 0 ? 'warn' : 'ok'" />
        <MetricCard :label="t('vw_adaptive.mc_conntrack')" :value="data?.conntrack?.available ? `${data.conntrack.usage_pct}%` : 'N/A'" :hint="`${data?.conntrack?.count ?? 0} / ${data?.conntrack?.max ?? 0}`" icon="activity" :tone="data?.conntrack?.status === 'critical' ? 'err' : (data?.conntrack?.status === 'warning' ? 'warn' : 'ok')" />
        <MetricCard :label="t('vw_adaptive.mc_patterns')" :value="data?.patterns_count ?? 0" :hint="data?.capabilities?.compatibility_fallback || 'nftables'" icon="radar" tone="accent" />
      </div>

      <div class="grid g-2">
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_adaptive.cap_title') }}</h2><span class="pill info">{{ data?.capabilities?.kernel_release || '-' }}</span></div>
          <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Interface</th><th>Driver</th><th>Generic XDP</th><th>Native XDP</th></tr></thead><tbody>
            <tr v-for="i in (data?.capabilities?.interfaces || [])" :key="i.interface"><td class="mono">{{ i.interface }}</td><td class="mono">{{ i.driver }}</td><td><StatusPill :label="i.generic_xdp ? 'yes' : 'no'" :tone="i.generic_xdp ? 'ok' : 'muted'" /></td><td><StatusPill :label="i.native_xdp ? 'yes' : 'no'" :tone="i.native_xdp ? 'ok' : 'muted'" /></td></tr>
          </tbody></table></div>
        </div>
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_adaptive.upstream_title') }}</h2><StatusPill :label="data?.upstream?.status || 'disabled'" :tone="data?.upstream?.enabled ? 'ok' : 'muted'" /></div>
          <div class="tbl-wrap"><table class="tbl"><tbody>
            <tr><td>Provider</td><td class="mono">{{ data?.upstream?.provider || 'cloudflare' }}</td></tr>
            <tr><td>Scope</td><td class="mono">{{ data?.upstream?.scope || 'app_l7_waf' }}</td></tr>
            <tr><td>Fallback</td><td class="mono">{{ data?.capabilities?.compatibility_fallback || 'nftables' }}</td></tr>
          </tbody></table></div>
        </div>
      </div>
    </div>

    <div v-else-if="tab === 'patterns'" class="card">
      <div v-if="(data?.patterns || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_adaptive.col_class') }}</th><th>{{ t('vw_adaptive.col_service') }}</th><th>{{ t('vw_adaptive.col_proto') }}</th><th>PPS</th><th>{{ t('vw_adaptive.col_conf') }}</th><th>{{ t('vw_adaptive.col_evidence') }}</th></tr></thead><tbody>
        <tr v-for="p in data.patterns" :key="p.id"><td class="mono">{{ p.threat_class }}</td><td>{{ p.service }}</td><td class="mono">{{ p.protocol }}</td><td class="mono">{{ p.pps }}</td><td>{{ p.confidence }}%</td><td class="mono" style="font-size:11px">{{ (p.evidence || []).join('; ') }}</td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_adaptive.empty_patterns') }}</div>
    </div>

    <div v-else-if="tab === 'rules'" class="card">
      <div v-if="(data?.rules || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>ID</th><th>{{ t('vw_adaptive.col_service') }}</th><th>Match</th><th>{{ t('vw_adaptive.col_action') }}</th><th>State</th><th>{{ t('vw_adaptive.col_expires') }}</th><th>{{ t('vw_adaptive.btn_rollback') }}</th></tr></thead><tbody>
        <tr v-for="r in data.rules" :key="r.id"><td class="mono">{{ r.id }}</td><td>{{ r.service }}</td><td class="mono">{{ r.match_criteria }}</td><td class="mono">{{ r.action }}</td><td><StatusPill :label="r.enforcement_state" :tone="r.active ? 'warn' : 'muted'" /></td><td class="mono">{{ fmtEpoch(r.expires_at) }}</td><td><button v-if="r.active" class="btn btn-sm btn-danger" @click="rollbackRule(r.id)">{{ t('vw_adaptive.btn_rollback') }}</button></td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_adaptive.empty_rules') }}</div>
    </div>

    <div v-else-if="tab === 'config'" class="card">
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_adaptive.mode_lbl') }}</label><select v-model="form.mode" class="select"><option value="monitor_only">monitor_only</option><option value="advisory">advisory</option><option value="assisted">assisted</option><option value="autonomous">autonomous</option></select></div>
        <div class="field"><label>{{ t('vw_adaptive.baseline_lbl') }}</label><input v-model.number="form.baseline_pps" type="number" class="input" /></div>
        <div class="field"><label>{{ t('vw_adaptive.burst_lbl') }}</label><input v-model.number="form.burst_multiplier" type="number" step="0.5" class="input" /></div>
        <div class="field"><label>{{ t('vw_adaptive.ttl_lbl') }}</label><input v-model.number="form.default_ttl_secs" type="number" class="input" /></div>
        <div class="field"><label>{{ t('vw_adaptive.xdp_lbl') }}</label><select v-model="form.xdp_acceleration_enabled" class="select"><option :value="false">disabled</option><option :value="true">enabled</option></select></div>
      </div>
      <div class="mt-2"><button class="btn btn-primary" @click="saveConfig">{{ t('vw_adaptive.btn_save') }}</button></div>
    </div>

    <div v-else-if="tab === 'reports'" class="card">
      <div class="flex" style="gap:8px">
        <button class="btn btn-primary" @click="exportJson">{{ t('vw_adaptive.btn_export_json') }}</button>
        <button class="btn btn-sec" @click="exportCsv">{{ t('vw_adaptive.btn_export_csv') }}</button>
      </div>
    </div>
  </div>
</template>
