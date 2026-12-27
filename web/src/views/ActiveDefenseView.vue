<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, fmtEpoch, fmtDuration, notify } from '../api/client'
import { t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'
import TabBar from '../components/TabBar.vue'
import ModalDialog from '../components/ModalDialog.vue'
import BarChart from '../charts/BarChart.vue'

const tab = ref('overview')
const loading = ref(false)
const data = ref<any>(null)
const err = ref('')
const filterQ = ref('')
const showBlockModal = ref(false)
const showWlModal = ref(false)
const invIp = ref('')
const invResult = ref<any>(null)

const blockForm = reactive({ ip: '', reason: '', category: 'manual', score: 85, ttl_secs: 3600 })
const wlForm = reactive({ ip: '', label: '' })
const cfgForm = reactive({ enabled: true, mode: 'assisted', score_threshold: 70, default_ttl_secs: 3600, community_feed_opt_in: false })

const tabs = computed(() => [
  { id: 'overview', label: t('vw_activedefense.tab_overview') },
  { id: 'threats', label: t('vw_activedefense.tab_threats'), count: data.value?.threats_count ?? 0 },
  { id: 'timeline', label: t('vw_activedefense.tab_timeline') },
  { id: 'blocked', label: t('vw_activedefense.tab_blocked'), count: data.value?.active_blocks ?? 0 },
  { id: 'blacklist', label: t('vw_activedefense.tab_blacklist') },
  { id: 'whitelist', label: t('vw_activedefense.tab_whitelist'), count: (data.value?.whitelist || []).length },
  { id: 'investigate', label: t('vw_activedefense.tab_investigate') },
  { id: 'policies', label: t('vw_activedefense.tab_policies') },
  { id: 'auto', label: t('vw_activedefense.tab_auto') },
  { id: 'community', label: t('vw_activedefense.tab_community') },
  { id: 'history', label: t('vw_activedefense.tab_history'), count: (data.value?.history || []).length },
])

async function load() {
  loading.value = true; err.value = ''
  try {
    const r = await api('/api/v1/active-defense')
    data.value = r
    cfgForm.enabled = !!r.enabled
    cfgForm.mode = r.mode || 'assisted'
    cfgForm.score_threshold = r.score_threshold ?? 70
    cfgForm.default_ttl_secs = r.default_ttl_secs ?? 3600
    cfgForm.community_feed_opt_in = !!r.community_feed_opt_in
  } catch (e: any) { err.value = e.message }
  finally { loading.value = false }
}

const teIp = ref('')
const teIndicators = ref<string[]>([])

async function loadTe() {
  try {
    const r = await api('/api/v1/threat-exchange/indicators')
    teIndicators.value = r.indicators || []
  } catch {}
}

async function teApprove() {
  try {
    await api('/api/v1/threat-exchange/approve', 'POST', { ip: teIp.value })
    teIp.value = ''
    await loadTe()
  } catch (e: any) { notify(e.message, 'err') }
}

async function teRetract(ip: string) {
  try {
    await api('/api/v1/threat-exchange/retract', 'POST', { ip })
    await loadTe()
  } catch (e: any) { notify(e.message, 'err') }
}

async function doBlock() {
  try {
    await api('/api/v1/active-defense/block', 'POST', { ...blockForm })
    notify(t('vw_activedefense.ip_blocked', { ip: blockForm.ip }), 'ok')
    showBlockModal.value = false
    blockForm.ip = ''; blockForm.reason = ''
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function doUnblock(ip: string) {
  if (!confirm(t('vw_activedefense.confirm_unblock', { ip }))) return
  try {
    await api('/api/v1/active-defense/unblock', 'POST', { ip })
    notify(t('vw_activedefense.ip_unblocked', { ip }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function doAddWl() {
  try {
    await api('/api/v1/active-defense/whitelist', 'POST', { ...wlForm })
    notify(t('vw_activedefense.wl_added', { ip: wlForm.ip }), 'ok')
    showWlModal.value = false
    wlForm.ip = ''; wlForm.label = ''
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function doRmWl(ip: string) {
  try {
    await api('/api/v1/active-defense/whitelist/delete', 'POST', { ip })
    notify(t('vw_activedefense.wl_removed', { ip }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function doInvestigate(ip?: string) {
  const target = (ip || invIp.value).trim()
  if (!target) return
  invIp.value = target
  tab.value = 'investigate'
  try {
    invResult.value = await api('/api/v1/active-defense/investigate', 'POST', { ip: target })
  } catch (e: any) { notify(e.message, 'err') }
}

async function syncNft() {
  try {
    const r = await api('/api/v1/active-defense/sync', 'POST', {})
    notify(r.data?.synced ? t('vw_activedefense.sync_ok', { v4: r.data.v4_count, v6: r.data.v6_count }) : t('vw_activedefense.sync_dry_run'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function saveCfg() {
  try {
    await api('/api/v1/active-defense/config', 'POST', { ...cfgForm })
    notify(t('vw_activedefense.cfg_saved'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function togglePolicy(pol: any) {
  try {
    await api('/api/v1/active-defense/policies', 'POST', { id: pol.id, enabled: !pol.enabled })
    notify(t('vw_activedefense.policy_updated', { name: pol.name }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

const catBars = computed(() => (data.value?.categories || []).map((c: any) => ({
  label: c.category, value: c.count, color: c.category === 'ipc_violation' ? 'var(--err)' : (c.category === 'ai_injection' ? 'var(--warn)' : 'var(--accent)'),
})))

const filteredBlacklist = computed(() => {
  const q = filterQ.value.trim().toLowerCase()
  return (data.value?.blacklist || []).filter((b: any) => !q || b.ip.toLowerCase().includes(q) || b.reason.toLowerCase().includes(q) || b.category.toLowerCase().includes(q))
})

onMounted(load)
</script>
<template>
  <div>
    <PageHeader
      title="AEGIS Active Defense"
      :subtitle="t('vw_activedefense.subtitle')"
      :status-label="data?.enabled ? t('vw_activedefense.status_active_mode', { mode: data.mode }) : t('vw_activedefense.status_disabled')"
      :status-tone="data?.enabled ? 'ok' : 'warn'"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-sec" @click="syncNft">{{ t('vw_activedefense.btn_sync_nft') }}</button>
        <button class="btn btn-sec" @click="showWlModal = true">{{ t('vw_activedefense.btn_add_wl') }}</button>
        <button class="btn btn-primary" @click="showBlockModal = true">{{ t('vw_activedefense.btn_block_ip') }}</button>
      </template>
    </PageHeader>

    <div v-if="err" class="notice err mb-2">{{ err }}</div>
    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'overview'">
      <div class="grid g-4">
        <MetricCard :label="t('vw_activedefense.mc_active_blocks')" :value="data?.active_blocks ?? 0" :hint="t('vw_activedefense.mc_active_blocks_hint', { v4: data?.active_v4_count ?? 0, v6: data?.active_v6_count ?? 0 })" icon="shield-alert" :tone="(data?.active_blocks || 0) > 0 ? 'warn' : 'ok'" />
        <MetricCard :label="t('vw_activedefense.mc_real_threats')" :value="data?.threats_count ?? 0" :hint="data?.suricata_eve_present ? t('vw_activedefense.mc_threats_suricata') : t('vw_activedefense.mc_threats_audit')" icon="activity" tone="accent" />
        <MetricCard :label="t('vw_activedefense.mc_score_threshold')" :value="data?.score_threshold ?? 70" :hint="t('vw_activedefense.mc_default_ttl_hint', { ttl: fmtDuration(data?.default_ttl_secs) })" icon="gauge" tone="accent" />
        <MetricCard :label="t('vw_activedefense.mc_nft_state')" :value="data?.nft_last_status === 'synced' ? t('vw_activedefense.nft_synced') : (data?.nft_last_status || t('vw_activedefense.nft_pending'))" :hint="data?.nft_table || 'inet aegis_active_defense'" icon="flame" :tone="data?.nft_last_status === 'synced' ? 'ok' : 'info'" />
      </div>
      <div class="grid g-2 mt-2">
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.real_event_categories') }}</h2></div>
          <BarChart :data="catBars" />
        </div>
        <div class="card">
          <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.quick_ip_inv') }}</h2></div>
          <div class="flex">
            <input v-model="invIp" class="input mono" :placeholder="t('vw_activedefense.quick_ip_placeholder')" @keydown.enter="doInvestigate()" />
            <button class="btn btn-primary" @click="doInvestigate()">{{ t('vw_activedefense.investigate_btn') }}</button>
          </div>
          <div class="notice info mt-2">{{ t('vw_activedefense.protected_notice_pre') }}<code>127.0.0.1</code>, <code>::1</code>, <code>10.120.1.104</code>{{ t('vw_activedefense.protected_notice_post') }}</div>
        </div>
      </div>
    </div>

    <div v-else-if="tab === 'threats' || tab === 'timeline'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.real_security_events') }}</h2></div>
      <div v-if="(data?.threats || []).length" class="tbl-wrap">
        <table class="tbl"><thead><tr><th>{{ t('vw_activedefense.col_timestamp') }}</th><th>{{ t('vw_activedefense.col_source') }}</th><th>{{ t('vw_activedefense.col_ip_actor') }}</th><th>{{ t('vw_activedefense.col_category') }}</th><th>{{ t('vw_activedefense.col_service') }}</th><th>{{ t('vw_activedefense.col_score') }}</th><th>{{ t('vw_activedefense.col_detail') }}</th><th>{{ t('vw_activedefense.col_action') }}</th></tr></thead><tbody>
          <tr v-for="(tr, i) in data.threats" :key="i">
            <td class="mono">{{ fmtEpoch(tr.ts) }}</td>
            <td><StatusPill :label="tr.source" tone="info" /></td>
            <td class="mono">{{ tr.ip }}</td>
            <td>{{ tr.category }}</td>
            <td>{{ tr.service }}</td>
            <td><StatusPill :label="String(tr.score)" :tone="tr.score >= 75 ? 'err' : 'warn'" /></td>
            <td>{{ tr.detail }}</td>
            <td><button class="btn btn-sm btn-sec" @click="doInvestigate(tr.ip)">{{ t('vw_activedefense.investigate_btn') }}</button></td>
          </tr>
        </tbody></table>
      </div>
      <div v-else class="empty"><strong>{{ t('vw_activedefense.threats_empty_title') }}</strong>{{ t('vw_activedefense.threats_empty_desc') }}</div>
    </div>

    <div v-else-if="tab === 'blocked' || tab === 'blacklist'" class="card">
      <div class="card-hdr">
        <h2 class="card-title">{{ t('vw_activedefense.persistent_blacklist') }}</h2>
        <input v-model="filterQ" class="input" style="max-width:260px" :placeholder="t('vw_activedefense.filter_placeholder')" />
      </div>
      <div v-if="filteredBlacklist.length" class="tbl-wrap">
        <table class="tbl"><thead><tr><th>{{ t('vw_activedefense.col_ip_cidr') }}</th><th>{{ t('vw_activedefense.col_reason') }}</th><th>{{ t('vw_activedefense.col_category') }}</th><th>{{ t('vw_activedefense.col_score') }}</th><th>{{ t('vw_activedefense.col_remaining') }}</th><th>{{ t('vw_activedefense.col_status') }}</th><th>{{ t('vw_activedefense.col_actions') }}</th></tr></thead><tbody>
          <tr v-for="b in filteredBlacklist" :key="b.ip">
            <td class="mono"><strong>{{ b.ip }}</strong></td>
            <td>{{ b.reason }}</td>
            <td>{{ b.category }}</td>
            <td><StatusPill :label="String(b.score)" :tone="b.score >= 75 ? 'err' : 'warn'" /></td>
            <td>{{ b.remaining_secs !== null ? fmtDuration(b.remaining_secs) : t('vw_activedefense.permanent') }}</td>
            <td><StatusPill :label="b.status === 'active' ? t('vw_activedefense.status_active') : t('vw_activedefense.status_expired')" :tone="b.status === 'active' ? 'err' : 'muted'" /></td>
            <td class="flex">
              <button class="btn btn-sm btn-sec" @click="doInvestigate(b.ip)">{{ t('vw_activedefense.investigate_btn') }}</button>
              <button class="btn btn-sm btn-danger" @click="doUnblock(b.ip)">{{ t('vw_activedefense.unblock_btn') }}</button>
            </td>
          </tr>
        </tbody></table>
      </div>
      <div v-else class="empty"><strong>{{ t('vw_activedefense.blacklist_empty_title') }}</strong>{{ t('vw_activedefense.blacklist_empty_pre') }} <em>{{ t('vw_activedefense.btn_block_ip') }}</em> {{ t('vw_activedefense.blacklist_empty_mid') }} <code>inet aegis_active_defense</code> {{ t('vw_activedefense.blacklist_empty_post') }}</div>
    </div>

    <div v-else-if="tab === 'whitelist'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.whitelist_title') }}</h2><button class="btn btn-sm btn-primary" @click="showWlModal = true">{{ t('vw_activedefense.add_ip_btn') }}</button></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_activedefense.col_ip_cidr') }}</th><th>{{ t('vw_activedefense.col_label') }}</th><th>{{ t('vw_activedefense.col_added_by') }}</th><th>{{ t('vw_activedefense.col_protection') }}</th><th>{{ t('vw_activedefense.col_action') }}</th></tr></thead><tbody>
        <tr v-for="w in data?.whitelist || []" :key="w.ip">
          <td class="mono"><strong>{{ w.ip }}</strong></td>
          <td>{{ w.label }}</td>
          <td>{{ w.added_by }}</td>
          <td><StatusPill :label="w.protected ? t('vw_activedefense.prot_system') : t('vw_activedefense.prot_custom')" :tone="w.protected ? 'ok' : 'info'" /></td>
          <td><button v-if="!w.protected" class="btn btn-sm btn-danger" @click="doRmWl(w.ip)">{{ t('vw_activedefense.remove_btn') }}</button><span v-else class="card-sub">{{ t('vw_activedefense.protected_label') }}</span></td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'investigate'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.inv_title') }}</h2></div>
      <div class="flex mb-2">
        <input v-model="invIp" class="input mono" :placeholder="t('vw_activedefense.inv_placeholder')" @keydown.enter="doInvestigate()" />
        <button class="btn btn-primary" @click="doInvestigate()">{{ t('vw_activedefense.inv_now_btn') }}</button>
      </div>
      <div v-if="invResult" class="mt-2">
        <div class="grid g-3">
          <MetricCard :label="t('vw_activedefense.mc_analyzed_ip')" :value="invResult.ip" :hint="invResult.whitelisted ? t('vw_activedefense.in_whitelist') : t('vw_activedefense.external_unlisted')" icon="search" :tone="invResult.whitelisted ? 'ok' : 'accent'" />
          <MetricCard :label="t('vw_activedefense.mc_local_score')" :value="invResult.threat_score" :hint="tp('vw_activedefense.correlated_events', invResult.events_found)" icon="shield-alert" :tone="invResult.threat_score >= 70 ? 'err' : 'ok'" />
          <MetricCard :label="t('vw_activedefense.mc_recommendation')" :value="invResult.blacklist_entry ? t('vw_activedefense.blocked_label') : t('vw_activedefense.evaluate_label')" :hint="invResult.recommendation" icon="activity" tone="accent" />
        </div>
        <div class="mt-2 flex" v-if="!invResult.whitelisted && !invResult.blacklist_entry">
          <button class="btn btn-danger" @click="blockForm.ip = invResult.ip; blockForm.reason = t('vw_activedefense.blocked_after_inv'); showBlockModal = true">{{ t('vw_activedefense.block_this_ip_btn') }}</button>
        </div>
      </div>
    </div>

    <div v-else-if="tab === 'policies'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.policies_title') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_activedefense.col_policy') }}</th><th>{{ t('vw_activedefense.col_category') }}</th><th>{{ t('vw_activedefense.col_threshold') }}</th><th>{{ t('vw_activedefense.col_duration') }}</th><th>{{ t('vw_activedefense.col_action') }}</th><th>{{ t('vw_activedefense.col_state') }}</th></tr></thead><tbody>
        <tr v-for="p in data?.policies || []" :key="p.id">
          <td><strong>{{ p.name }}</strong></td>
          <td class="mono">{{ p.category }}</td>
          <td>{{ p.score_threshold }}</td>
          <td>{{ fmtDuration(p.duration_secs) }}</td>
          <td><StatusPill :label="p.action" :tone="p.action === 'block' ? 'err' : 'warn'" /></td>
          <td><input type="checkbox" class="toggle" :checked="p.enabled" @change="togglePolicy(p)" /></td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'auto'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.auto_title') }}</h2></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_activedefense.op_mode') }}</label>
          <select v-model="cfgForm.mode" class="select">
            <option value="detect">{{ t('vw_activedefense.mode_detect') }}</option>
            <option value="assisted">{{ t('vw_activedefense.mode_assisted') }}</option>
            <option value="autonomous">{{ t('vw_activedefense.mode_autonomous') }}</option>
          </select>
        </div>
        <div class="field"><label>{{ t('vw_activedefense.global_threshold') }}</label><input v-model.number="cfgForm.score_threshold" type="number" min="10" max="100" class="input" /></div>
        <div class="field"><label>{{ t('vw_activedefense.default_block_ttl') }}</label><input v-model.number="cfgForm.default_ttl_secs" type="number" min="60" class="input" /></div>
      </div>
      <div class="switch-row mt-2"><div><strong>{{ t('vw_activedefense.enable_engine') }}</strong><span>{{ t('vw_activedefense.enable_engine_desc') }}</span></div><input type="checkbox" class="toggle" v-model="cfgForm.enabled" /></div>
      <div class="mt-2"><button class="btn btn-primary" @click="saveCfg">{{ t('vw_activedefense.save_cfg_btn') }}</button></div>
    </div>

    <div v-else-if="tab === 'community'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.community_title') }}</h2><StatusPill :label="t('vw_activedefense.on_prem_default')" tone="ok" /></div>
      <div class="notice info mb-2">{{ t('vw_activedefense.community_notice_pre') }} <strong>{{ t('vw_activedefense.community_notice_strong') }}</strong>{{ t('vw_activedefense.community_notice_post') }}</div>
      <div class="switch-row"><div><strong>{{ t('vw_activedefense.community_optin') }}</strong><span>{{ t('vw_activedefense.community_optin_desc') }}</span></div><input type="checkbox" class="toggle" v-model="cfgForm.community_feed_opt_in" /></div>
      <div class="mt-2 mb-2"><button class="btn btn-primary" @click="saveCfg">{{ t('vw_activedefense.save_pref_btn') }}</button></div>
      <div class="flex mb-2" style="gap:8px;align-items:center">
        <input v-model="teIp" class="input mono" style="max-width:220px" placeholder="8.8.4.4" />
        <button class="btn btn-sec btn-sm" @click="teApprove">{{ t('vw_activedefense.te_approve_btn') }}</button>
        <button class="btn btn-sec btn-sm" @click="loadTe">{{ t('common.refresh') }}</button>
      </div>
      <div v-if="teIndicators.length" class="tbl-wrap"><table class="tbl"><tbody>
        <tr v-for="ip in teIndicators" :key="ip"><td class="mono">{{ ip }}</td><td><button class="btn btn-xs btn-danger" @click="teRetract(ip)">{{ t('common.revoke') }}</button></td></tr>
      </tbody></table></div>
    </div>

    <div v-else class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_activedefense.history_title') }}</h2></div>
      <div v-if="(data?.history || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_activedefense.col_date') }}</th><th>{{ t('vw_activedefense.col_actor') }}</th><th>{{ t('vw_activedefense.col_action') }}</th><th>{{ t('vw_activedefense.col_target') }}</th><th>{{ t('vw_activedefense.col_result') }}</th><th>{{ t('vw_activedefense.col_detail') }}</th></tr></thead><tbody>
        <tr v-for="(h, i) in data.history" :key="i"><td class="mono">{{ fmtEpoch(h.ts) }}</td><td>{{ h.actor }}</td><td class="mono">{{ h.action }}</td><td class="mono">{{ h.target }}</td><td><StatusPill :label="h.result" :tone="h.result === 'ok' ? 'ok' : 'err'" /></td><td>{{ h.detail }}</td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_activedefense.history_empty') }}</div>
    </div>

    <!-- MODAL BLOQUEAR IP -->
    <ModalDialog :open="showBlockModal" :title="t('vw_activedefense.modal_block_title')" @close="showBlockModal = false">
      <div class="form-grid">
        <div class="field full"><label>{{ t('vw_activedefense.field_ip_cidr') }}</label><input v-model="blockForm.ip" class="input mono" :placeholder="t('vw_activedefense.field_ip_placeholder')" /></div>
        <div class="field full"><label>{{ t('vw_activedefense.field_reason') }}</label><input v-model="blockForm.reason" class="input" :placeholder="t('vw_activedefense.field_reason_placeholder')" /></div>
        <div class="field"><label>{{ t('vw_activedefense.field_category') }}</label><select v-model="blockForm.category" class="select"><option value="manual">{{ t('vw_activedefense.cat_manual') }}</option><option value="auth_brute_force">{{ t('vw_activedefense.cat_brute_force') }}</option><option value="port_scan">{{ t('vw_activedefense.cat_port_scan') }}</option><option value="ids_alert">{{ t('vw_activedefense.cat_ids_alert') }}</option><option value="malware_c2">{{ t('vw_activedefense.cat_malware_c2') }}</option></select></div>
        <div class="field"><label>{{ t('vw_activedefense.field_expiration') }}</label><input v-model.number="blockForm.ttl_secs" type="number" min="0" class="input" /></div>
      </div>
      <template #footer>
        <button class="btn btn-sec" @click="showBlockModal = false">{{ t('vw_activedefense.cancel_btn') }}</button>
        <button class="btn btn-danger" @click="doBlock">{{ t('vw_activedefense.confirm_block_btn') }}</button>
      </template>
    </ModalDialog>

    <!-- MODAL WHITELIST -->
    <ModalDialog :open="showWlModal" :title="t('vw_activedefense.modal_wl_title')" @close="showWlModal = false">
      <div class="form-grid">
        <div class="field full"><label>{{ t('vw_activedefense.field_ip_cidr') }}</label><input v-model="wlForm.ip" class="input mono" :placeholder="t('vw_activedefense.field_wl_placeholder')" /></div>
        <div class="field full"><label>{{ t('vw_activedefense.field_label') }}</label><input v-model="wlForm.label" class="input" :placeholder="t('vw_activedefense.field_label_placeholder')" /></div>
      </div>
      <template #footer>
        <button class="btn btn-sec" @click="showWlModal = false">{{ t('vw_activedefense.cancel_btn') }}</button>
        <button class="btn btn-primary" @click="doAddWl">{{ t('vw_activedefense.add_btn') }}</button>
      </template>
    </ModalDialog>
  </div>
</template>
