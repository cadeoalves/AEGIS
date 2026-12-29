<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, notify } from '../api/client'
import { fmtLocaleNumber, t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('overview')
const loading = ref(false)
const data = ref<any>(null)
const testDom = ref('ads-test.aegis.lab')
const testRes = ref<any>(null)
const newAllow = ref('')
const newBlock = ref('')

const tabs = computed(() => [
  { id: 'overview', label: t('vw_dnss.tab_overview') },
  { id: 'lists', label: t('vw_dnss.tab_lists') },
  { id: 'sources', label: t('vw_dnss.tab_sources') },
  { id: 'queries', label: t('vw_dnss.tab_queries') },
  { id: 'test', label: t('vw_dnss.tab_test') },
])

async function load() {
  loading.value = true
  try { data.value = await api('/api/v1/dns-shield') }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function saveAndApply() {
  try {
    await api('/api/v1/dns-shield', 'POST', data.value.config)
    const ap = await api('/api/v1/dns-shield/apply', 'POST', {})
    notify(t('vw_dnss.applied_msg', { status: ap.status || 'ok' }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function toggleCat(id: string) {
  data.value.config.categories[id] = !data.value.config.categories[id]
}

async function addDomain(kind: 'allowlist' | 'blocklist') {
  const val = (kind === 'allowlist' ? newAllow.value : newBlock.value).trim()
  if (!val) return
  data.value.config[kind] = [...(data.value.config[kind] || []), val]
  if (kind === 'allowlist') newAllow.value = ''; else newBlock.value = ''
  await saveAndApply()
}

async function removeDomain(kind: 'allowlist' | 'blocklist', idx: number) {
  data.value.config[kind].splice(idx, 1)
  await saveAndApply()
}

async function runTest() {
  try { testRes.value = await api('/api/v1/dns-shield/test', 'POST', { domain: testDom.value }) }
  catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      title="AEGIS DNS Shield"
      :subtitle="t('vw_dnss.subtitle')"
      :status-label="data?.config?.enabled && data?.resolver_active ? t('vw_dnss.active') : t('vw_dnss.disabled')"
      :status-tone="data?.config?.enabled && data?.resolver_active ? 'ok' : 'muted'"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-primary" @click="saveAndApply">{{ t('vw_dnss.save_apply') }}</button>
      </template>
    </PageHeader>

    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_dnss.real_queries')" :value="fmtLocaleNumber(data?.stats?.total_queries ?? 0)" :hint="t('vw_dnss.via_journald')" icon="globe" />
      <MetricCard :label="t(data?.stats?.counter_semantics?.startsWith('observed') ? 'vw_dnss.policy_matches' : 'vw_dnss.blocked')" :value="fmtLocaleNumber(data?.stats?.counter_semantics?.startsWith('observed') ? (data?.stats?.policy_matches ?? 0) : (data?.stats?.blocked_queries ?? 0))" :hint="data?.stats?.counter_semantics?.startsWith('observed') ? t('vw_dnss.policy_not_confirmed') : t('vw_dnss.pct_total', { pct: fmtLocaleNumber(data?.stats?.block_percent ?? 0, 1) })" icon="shield" tone="ok" />
      <MetricCard :label="t('vw_dnss.cache_hits')" :value="fmtLocaleNumber(data?.stats?.cached_queries ?? 0)" :hint="t('vw_dnss.hit_rate', { pct: fmtLocaleNumber(data?.stats?.cache_hit_percent ?? 0, 1) })" icon="activity" tone="accent" />
      <MetricCard :label="t('vw_dnss.active_file')" :value="data?.shield_file_exists ? t('vw_dnss.file_active') : t('vw_dnss.file_pending')" :hint="data?.shield_file" icon="server" :tone="data?.shield_file_exists ? 'ok' : 'warn'" />
    </div>

    <div v-if="data" class="card mb-2">
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_dnss.ai_control') }}</label>
          <strong>{{ data.ai_observation?.mode || data.ai_mode }}</strong>
          <small>{{ data.ai_observation?.error || (data.ai_observation?.automatic ? t('vw_dnss.ai_auto') : t('vw_dnss.ai_not_auto')) }}</small>
        </div>
        <div class="field"><label>{{ t('vw_dnss.ai_temporary') }}</label>
          <strong>{{ data.ai_observation?.rules?.length ?? 0 }}</strong>
        </div>
        <div class="field"><label>{{ t('vw_dnss.ai_analysis') }}</label>
          <select v-model="data.config.ai_async_classification" class="select"><option :value="true">{{ t('vw_dnss.yes_enforce') }}</option><option :value="false">{{ t('vw_dnss.no') }}</option></select>
        </div>
      </div>
      <div v-if="data.ai_observation?.rules?.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_dnss.col_domain') }}</th><th>{{ t('vw_dnss.ai_evidence') }}</th><th>{{ t('vw_dnss.ai_expiration') }}</th></tr></thead><tbody>
        <tr v-for="r in data.ai_observation.rules" :key="r.domain"><td>{{ r.domain }}</td><td>{{ r.evidence?.join('; ') }}</td><td>{{ new Date(r.expires_at * 1000).toLocaleString() }}</td></tr>
      </tbody></table></div>
    </div>
    <div v-if="data?.config?.enabled && data?.config?.block_external_dns_53" class="notice mb-2" :class="data?.enforcement?.redirect_verified ? 'ok' : 'warn'">
      {{ t(data?.enforcement?.redirect_verified ? 'vw_dnss.enforce_ready' : 'vw_dnss.enforce_pending') }}
      {{ data?.enforcement?.verified_count ?? 0 }}/{{ data?.enforcement?.lan_count ?? data?.lan_resolvers?.length ?? 0 }}
      <div v-for="l in data?.lan_resolvers || []" :key="l.interface"><code>{{ l.interface }}: {{ l.address }}:53</code></div>
    </div>
    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'overview' && data" class="card">
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_dnss.enable_lbl') }}</label><select v-model="data.config.enabled" class="select"><option :value="true">{{ t('vw_dnss.yes_enforce') }}</option><option :value="false">{{ t('vw_dnss.no') }}</option></select></div>
        <div class="field"><label>{{ t('vw_dnss.resp_mode') }}</label><select v-model="data.config.response_mode" class="select"><option value="nxdomain">NXDOMAIN</option><option value="zero_ip">0.0.0.0</option></select></div>
        <div class="field"><label>{{ t('vw_dnss.enforce_dns') }}</label><select v-model="data.config.block_external_dns_53" class="select"><option :value="true">{{ t('vw_dnss.yes_enforce') }}</option><option :value="false">{{ t('vw_dnss.no') }}</option></select></div>
        <div class="field"><label>{{ t('vw_dnss.upstream_prof') }}</label><select v-model="data.config.upstream_profile" class="select"><option v-for="u in data.upstream_profiles" :key="u.id" :value="u.id">{{ u.name }} ({{ u.servers }})</option></select></div>
      </div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_dnss.col_cat') }}</th><th>{{ t('vw_dnss.col_desc') }}</th><th>{{ t('vw_dnss.col_seed') }}</th><th>{{ t('vw_dnss.col_state') }}</th></tr></thead><tbody>
        <tr v-for="c in data.categories_meta" :key="c.id">
          <td><strong>{{ c.name }}</strong></td>
          <td>{{ c.description }}</td>
          <td>{{ c.seed_count }}</td>
          <td><button class="btn btn-sm" :class="data.config.categories[c.id] ? 'btn-primary' : 'btn-sec'" @click="toggleCat(c.id)">{{ data.config.categories[c.id] ? 'ON' : 'OFF' }}</button></td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'lists' && data" class="grid g-2">
      <div class="card">
        <strong style="display:block;margin-bottom:8px">{{ t('vw_dnss.allow_hdr') }}</strong>
        <div class="flex mb-2" style="gap:6px"><input v-model="newAllow" class="input mono" placeholder="example.com" /><button class="btn btn-sm btn-primary" @click="addDomain('allowlist')">+</button></div>
        <div class="tbl-wrap"><table class="tbl"><tbody><tr v-for="(d,i) in data.config.allowlist" :key="d"><td class="mono">{{ d }}</td><td style="text-align:right"><button class="btn btn-sm btn-danger" @click="removeDomain('allowlist', Number(i))">{{ t('vw_dnss.remove') }}</button></td></tr></tbody></table></div>
      </div>
      <div class="card">
        <strong style="display:block;margin-bottom:8px">{{ t('vw_dnss.block_hdr') }}</strong>
        <div class="flex mb-2" style="gap:6px"><input v-model="newBlock" class="input mono" placeholder="ads.example.com" /><button class="btn btn-sm btn-primary" @click="addDomain('blocklist')">+</button></div>
        <div class="tbl-wrap"><table class="tbl"><tbody><tr v-for="(d,i) in data.config.blocklist" :key="d"><td class="mono">{{ d }}</td><td style="text-align:right"><button class="btn btn-sm btn-danger" @click="removeDomain('blocklist', Number(i))">{{ t('vw_dnss.remove') }}</button></td></tr></tbody></table></div>
      </div>
    </div>

    <div v-else-if="tab === 'sources' && data" class="card">
      <p class="muted mb-2">{{ t('vw_dnss.feed_help') }}</p>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_dnss.col_source') }}</th><th>{{ t('vw_dnss.col_format') }}</th><th>{{ t('vw_dnss.col_license') }}</th><th>{{ t('vw_dnss.feed_domains') }}</th><th>{{ t('vw_dnss.feed_sync') }}</th><th>{{ t('vw_dnss.col_active') }}</th></tr></thead><tbody>
        <tr v-for="s in data.config.sources" :key="s.id">
          <td><strong>{{ s.name }}</strong><div class="mono muted" style="font-size:11px;overflow-wrap:anywhere">{{ s.url }}</div></td><td>{{ s.format }}</td><td>{{ s.license }}</td>
          <td>{{ fmtLocaleNumber(s.last_count ?? 0) }}</td>
          <td><StatusPill :label="s.state || 'pending'" :tone="s.state === 'cached' ? 'ok' : s.state === 'error' || s.state === 'stale' ? 'warn' : 'muted'" /><div v-if="s.last_success">{{ new Date(s.last_success * 1000).toLocaleString() }}</div><small v-if="s.error">{{ s.error }}</small></td>
          <td><button class="btn btn-sm" :class="(s.managed_by_category ? data.config.categories.adult : s.enabled) ? 'btn-primary' : 'btn-sec'" @click="s.managed_by_category ? toggleCat('adult') : s.enabled = !s.enabled">{{ (s.managed_by_category ? data.config.categories.adult : s.enabled) ? 'ON' : 'OFF' }}</button></td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'queries' && data" class="card">
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_dnss.col_event') }}</th><th>{{ t('vw_dnss.col_domain') }}</th><th>{{ t('vw_dnss.col_client') }}</th></tr></thead><tbody>
        <tr v-for="(e,i) in (data.stats?.recent_events || [])" :key="i">
          <td><StatusPill :label="e.event" :tone="e.event === 'blocked' ? 'err' : 'ok'" /></td>
          <td class="mono">{{ e.domain }}</td>
          <td class="mono">{{ e.client || '—' }}</td>
        </tr>
        <tr v-if="!(data.stats?.recent_events || []).length"><td colspan="3" class="empty">{{ t('vw_dnss.no_queries') }}</td></tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'test'" class="card">
      <div class="flex mb-2" style="gap:8px"><input v-model="testDom" class="input mono" style="max-width:300px" /><button class="btn btn-primary" @click="runTest">{{ t('vw_dnss.test_btn') }}</button></div>
      <div v-if="testRes" class="notice" :class="testRes.decision === 'block' ? 'warn' : 'ok'">
        <strong>{{ testRes.domain }} → {{ testRes.decision.toUpperCase() }}</strong> · {{ t('vw_dnss.layer') }}: {{ testRes.layer }} · {{ t('vw_dnss.cat') }}: {{ testRes.category || '—' }} · {{ testRes.reason }}
        <div>{{ t('vw_dnss.live_test') }} — {{ testRes.resolver }}</div>
        <div v-for="p in testRes.probes || []" :key="p.type"><code>{{ p.type }}: {{ p.error || (p.rcode === 3 ? 'NXDOMAIN' : p.rcode === 0 ? 'NOERROR' : 'RCODE ' + p.rcode) }} / {{ p.answers ?? '—' }}</code></div>
        <div v-if="testRes.decision === 'block'">{{ t(testRes.matches_block_response ? 'vw_dnss.block_confirmed' : 'vw_dnss.block_not_confirmed') }}</div>
      </div>
    </div>
  </div>
</template>
