<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, fmtEpoch, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('overview')
const loading = ref(false)
const data = ref<any>(null)
const enrollLabel = ref('nginx-lab-01')
const lastToken = ref('')
const enrollForm = reactive({ token: '', hostname: 'nginx-01', platform: 'debian-13', capabilities: 'nginx,egress,baseline' })
const ngxForm = reactive({ req_rate: '20r/s', burst: 40, max_body_mb: 16, trust_cf_tunnel: false })
const ngxPreview = ref('')
const polForm = reactive({ policy_id: 'pol-nginx', version: 1, target: 'nginx-01', allow_from: 'edge-proxy', allow_egress: '10.120.1.0/24' })
const blDir = ref('/etc/aegis')
const blResult = ref<any>(null)
const incForm = reactive({ application: 'nginx-proxy', waf_event: '', runtime_event: '', egress_dst: '' })
const cntForm = reactive({ target: '', scope: 'application', reason: 'Scoped incident containment' })

const tabs = computed(() => [
  { id: 'overview', label: t('vw_defensefabric.tab_overview') },
  { id: 'agents', label: t('vw_defensefabric.tab_agents') },
  { id: 'apps', label: t('vw_defensefabric.tab_apps') },
  { id: 'coverage', label: t('vw_defensefabric.tab_coverage') },
  { id: 'graph', label: t('vw_defensefabric.tab_graph') },
  { id: 'nginx', label: t('vw_defensefabric.tab_nginx') },
  { id: 'policies', label: t('vw_defensefabric.tab_policies') },
  { id: 'baselines', label: t('vw_defensefabric.tab_baselines') },
  { id: 'incidents', label: t('vw_defensefabric.tab_incidents') },
  { id: 'platforms', label: t('vw_defensefabric.tab_platforms') },
])

async function load() {
  loading.value = true
  try {
    data.value = await api('/api/v1/defense-fabric')
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function discover() {
  try {
    const r = await api('/api/v1/defense-fabric/discover', 'POST', {})
    notify(t('vw_defensefabric.notify_discover', { count: (r.applications || []).length }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function issueToken() {
  try {
    const r = await api('/api/v1/defense-fabric/enrollment/token', 'POST', { label: enrollLabel.value, ttl_secs: 900 })
    lastToken.value = r.enrollment_token
    enrollForm.token = r.enrollment_token
    notify(t('vw_defensefabric.notify_token'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function enroll() {
  try {
    const caps = enrollForm.capabilities.split(',').map(s => s.trim()).filter(Boolean)
    const r = await api('/api/v1/defense-fabric/agents/enroll', 'POST', { ...enrollForm, capabilities: caps })
    notify(t('vw_defensefabric.notify_enroll', { id: r.agent_id }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function approve(agent_id: string) {
  try { await api('/api/v1/defense-fabric/agents/approve', 'POST', { agent_id }); notify(t('vw_defensefabric.notify_approve', { id: agent_id }), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}

async function revoke(agent_id: string) {
  try { await api('/api/v1/defense-fabric/agents/revoke', 'POST', { agent_id, reason: 'Admin revocation' }); notify(t('vw_defensefabric.notify_revoke', { id: agent_id }), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}

async function previewNginx() {
  try {
    const r = await api('/api/v1/defense-fabric/nginx/preview', 'POST', { ...ngxForm })
    ngxPreview.value = r.dropin
    notify(t('vw_defensefabric.notify_nginx_preview'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function createPolicy() {
  try {
    const r = await api('/api/v1/defense-fabric/policies', 'POST', { ...polForm })
    notify(t('vw_defensefabric.notify_policy_created', { id: r.policy_id, version: r.version }), 'ok')
    polForm.version += 1
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function createBaseline() {
  try {
    const r = await api('/api/v1/defense-fabric/baseline/create', 'POST', { directory: blDir.value })
    notify(t('vw_defensefabric.notify_baseline_saved', { count: r.file_count }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function checkBaseline() {
  try {
    blResult.value = await api('/api/v1/defense-fabric/baseline/check', 'POST', { directory: blDir.value })
    notify(blResult.value.in_compliance ? t('vw_defensefabric.notify_baseline_ok') : t('vw_defensefabric.notify_baseline_drift'), blResult.value.in_compliance ? 'ok' : 'err')
  } catch (e: any) { notify(e.message, 'err') }
}

async function correlate() {
  try {
    const r = await api('/api/v1/defense-fabric/incidents/correlate', 'POST', { ...incForm })
    notify(t('vw_defensefabric.notify_incident', { id: r.incident_id, severity: r.severity }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function contain() {
  if (!cntForm.target.trim()) return
  try {
    const r = await api('/api/v1/defense-fabric/containment', 'POST', { ...cntForm })
    notify(t('vw_defensefabric.notify_contain', { id: r.containment_id }), 'ok')
    cntForm.target = ''
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function recover(containment_id: string) {
  try {
    await api('/api/v1/defense-fabric/containment/recover', 'POST', { containment_id })
    notify(t('vw_defensefabric.notify_recover', { id: containment_id }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function setProfile(profile: string) {
  try {
    await api('/api/v1/defense-fabric/profile', 'POST', { profile })
    notify(t('vw_defensefabric.notify_profile', { profile }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader
      :title="t('vw_defensefabric.title')"
      :subtitle="t('vw_defensefabric.subtitle')"
      :status-label="data?.active_profile || 'enterprise_defense_fabric'"
      status-tone="ok"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-primary" @click="discover">{{ t('vw_defensefabric.btn_discover') }}</button>
      </template>
    </PageHeader>

    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_defensefabric.metric_agents')" :value="`${data?.approved_agents ?? 0}/${data?.agent_count ?? 0}`" :hint="t('vw_defensefabric.metric_agents_hint')" icon="server" tone="ok" />
      <MetricCard :label="t('vw_defensefabric.metric_apps')" :value="(data?.discovered_apps || []).length" :hint="t('vw_defensefabric.metric_apps_hint')" icon="layers" tone="info" />
      <MetricCard :label="t('vw_defensefabric.metric_nginx')" :value="data?.nginx?.site_count ?? 0" :hint="data?.nginx?.config_valid ? 'nginx -t OK' : t('vw_defensefabric.metric_nginx_audit')" icon="globe" tone="accent" />
      <MetricCard :label="t('vw_defensefabric.metric_incidents')" :value="(data?.incidents || []).length" :hint="t('vw_defensefabric.metric_incidents_hint')" icon="shield-alert" :tone="(data?.incidents || []).length > 0 ? 'warn' : 'ok'" />
    </div>

    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'overview'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.overview_title') }}</h2><StatusPill :label="t('vw_defensefabric.overview_pill')" tone="ok" /></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_defensefabric.col_layer') }}</th><th>{{ t('vw_defensefabric.col_mechanism') }}</th><th>{{ t('vw_defensefabric.col_note') }}</th></tr></thead><tbody>
        <tr><td><strong>Edge &amp; Network</strong></td><td class="mono">nftables / Cloudflare</td><td>{{ t('vw_defensefabric.layer_edge_note') }}</td></tr>
        <tr><td><strong>{{ t('vw_defensefabric.layer_access_title') }}</strong></td><td class="mono">{{ t('vw_defensefabric.layer_access_mech') }}</td><td>{{ t('vw_defensefabric.layer_access_note') }}</td></tr>
        <tr><td><strong>{{ t('vw_defensefabric.layer_nginx_title') }}</strong></td><td class="mono">{{ t('vw_defensefabric.layer_nginx_mech') }}</td><td>{{ t('vw_defensefabric.layer_nginx_note') }}</td></tr>
        <tr><td><strong>Host &amp; Integrity</strong></td><td class="mono">aegis-agent / ACB SHA-256</td><td>{{ t('vw_defensefabric.layer_host_note') }}</td></tr>
        <tr><td><strong>Runtime &amp; Egress</strong></td><td class="mono">inet aegis_app_egress</td><td>{{ t('vw_defensefabric.layer_runtime_note') }}</td></tr>
        <tr><td><strong>Containers &amp; K8s</strong></td><td class="mono">{{ t('vw_defensefabric.layer_k8s_mech') }}</td><td>Docker: <code>{{ data?.containers?.docker_status }}</code> · K8s: <code>{{ data?.containers?.kubernetes_status }}</code></td></tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'agents'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.agents_title') }}</h2></div>
      <div class="flex mb-2" style="gap: 8px; max-width: 480px;">
        <input v-model="enrollLabel" class="input" :placeholder="t('vw_defensefabric.agents_label_ph')" />
        <button class="btn btn-primary" @click="issueToken">{{ t('vw_defensefabric.agents_issue_token') }}</button>
      </div>
      <div v-if="lastToken" class="notice ok mb-2"><strong>{{ t('vw_defensefabric.agents_ephemeral') }}</strong> <code class="mono">{{ lastToken }}</code></div>
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_defensefabric.field_token') }}</label><input v-model="enrollForm.token" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_hostname') }}</label><input v-model="enrollForm.hostname" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_platform') }}</label><input v-model="enrollForm.platform" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_capabilities') }}</label><input v-model="enrollForm.capabilities" class="input mono" /></div>
      </div>
      <button class="btn btn-sec mb-2" @click="enroll">{{ t('vw_defensefabric.agents_enroll_btn') }}</button>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_defensefabric.col_id') }}</th><th>{{ t('vw_defensefabric.field_hostname') }}</th><th>{{ t('vw_defensefabric.field_platform') }}</th><th>{{ t('vw_defensefabric.col_status') }}</th><th>{{ t('vw_defensefabric.col_actions') }}</th></tr></thead><tbody>
        <tr v-if="!(data?.agents || []).length"><td colspan="5" class="card-sub">{{ t('vw_defensefabric.agents_empty') }}</td></tr>
        <tr v-for="a in (data?.agents || [])" :key="a.agent_id">
          <td class="mono">{{ a.agent_id }}</td><td>{{ a.hostname }}</td><td class="mono">{{ a.platform }}</td>
          <td><StatusPill :label="a.status" :tone="a.status === 'approved' ? 'ok' : a.status === 'revoked' ? 'err' : 'warn'" /></td>
          <td class="flex" style="gap: 4px;">
            <button v-if="a.status === 'pending_approval'" class="btn btn-sm btn-primary" @click="approve(a.agent_id)">{{ t('vw_defensefabric.btn_approve') }}</button>
            <button v-if="a.status !== 'revoked'" class="btn btn-sm btn-sec" @click="revoke(a.agent_id)">{{ t('vw_defensefabric.btn_revoke') }}</button>
          </td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'apps'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.apps_title') }}</h2><span class="card-sub">{{ data?.last_discovery_at ? fmtEpoch(data.last_discovery_at) : t('vw_defensefabric.apps_hint') }}</span></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_defensefabric.col_process') }}</th><th>{{ t('vw_defensefabric.col_local_addr') }}</th><th>{{ t('vw_defensefabric.col_port') }}</th><th>{{ t('vw_defensefabric.col_exposure') }}</th><th>{{ t('vw_defensefabric.col_profile') }}</th></tr></thead><tbody>
        <tr v-if="!(data?.discovered_apps || []).length"><td colspan="5" class="card-sub">{{ t('vw_defensefabric.apps_empty') }}</td></tr>
        <tr v-for="(app, i) in (data?.discovered_apps || [])" :key="i">
          <td class="mono"><strong>{{ app.name }}</strong></td><td class="mono">{{ app.local_addr }}</td><td class="mono">{{ app.port }}</td>
          <td><StatusPill :label="app.exposure" :tone="app.exposure === 'loopback' ? 'ok' : 'warn'" /></td><td class="mono">{{ app.profile }}</td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'coverage'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.coverage_title') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_defensefabric.col_asset') }}</th><th>Network</th><th>WAF</th><th>API</th><th>Runtime</th><th>Egress</th><th>Identity</th><th>Integrity</th><th>Containment</th><th>Recovery</th></tr></thead><tbody>
        <tr v-for="c in (data?.coverage_matrix || [])" :key="c.asset">
          <td><strong>{{ c.asset }}</strong></td>
          <td v-for="k in ['network','waf','api','runtime','egress','identity','integrity','containment','recovery']" :key="k">
            <StatusPill :label="c[k]" :tone="c[k] === 'validated' || c[k] === 'active' ? 'ok' : c[k] === 'configured' || c[k] === 'available' ? 'info' : 'muted'" />
          </td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'graph'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.graph_title') }}</h2><StatusPill :label="t('vw_defensefabric.graph_pill')" tone="warn" /></div>
      <p class="card-sub mb-2">{{ t('vw_defensefabric.graph_desc') }}</p>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_defensefabric.col_src') }}</th><th>{{ t('vw_defensefabric.col_dst') }}</th><th>{{ t('vw_defensefabric.col_policy') }}</th><th>{{ t('vw_defensefabric.col_status') }}</th></tr></thead><tbody>
        <tr v-if="!(data?.approved_edges || []).length"><td colspan="4" class="card-sub">{{ t('vw_defensefabric.graph_empty') }}</td></tr>
        <tr v-for="(e, i) in (data?.approved_edges || [])" :key="i">
          <td class="mono">{{ e.src }}</td><td class="mono">{{ e.dst }}</td><td class="mono">{{ e.policy_id }}</td><td><StatusPill :label="t('vw_defensefabric.pill_approved')" tone="ok" /></td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'nginx'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.nginx_title') }}</h2><StatusPill :label="data?.nginx?.config_valid ? 'nginx -t OK' : t('vw_defensefabric.nginx_inspect')" :tone="data?.nginx?.config_valid ? 'ok' : 'warn'" /></div>
      <div class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>{{ t('vw_defensefabric.col_file') }}</th><th>server_name</th><th>{{ t('vw_defensefabric.col_upstreams') }}</th><th>TLS</th><th>HSTS</th><th>CSP</th></tr></thead><tbody>
        <tr v-if="!(data?.nginx?.sites || []).length"><td colspan="6" class="card-sub">{{ t('vw_defensefabric.nginx_empty') }}</td></tr>
        <tr v-for="s in (data?.nginx?.sites || [])" :key="s.file">
          <td class="mono">{{ s.file }}</td><td class="mono">{{ (s.server_names || []).join(', ') || '-' }}</td>
          <td class="mono">{{ (s.upstreams || []).join(', ') || '-' }}</td>
          <td><StatusPill :label="s.tls ? 'TLS' : 'HTTP'" :tone="s.tls ? 'ok' : 'warn'" /></td>
          <td><StatusPill :label="s.hsts ? 'OK' : '-'" :tone="s.hsts ? 'ok' : 'muted'" /></td>
          <td><StatusPill :label="s.csp ? 'OK' : '-'" :tone="s.csp ? 'ok' : 'muted'" /></td>
        </tr>
      </tbody></table></div>
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_defensefabric.field_rate_limit') }}</label><input v-model="ngxForm.req_rate" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_burst') }}</label><input v-model.number="ngxForm.burst" type="number" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_max_body') }}</label><input v-model.number="ngxForm.max_body_mb" type="number" class="input mono" /></div>
      </div>
      <div class="switch-row mb-2"><div><strong>{{ t('vw_defensefabric.nginx_cf_title') }}</strong><span>{{ t('vw_defensefabric.nginx_cf_sub') }}</span></div><input type="checkbox" class="toggle" v-model="ngxForm.trust_cf_tunnel" /></div>
      <button class="btn btn-primary mb-2" @click="previewNginx">{{ t('vw_defensefabric.nginx_preview_btn') }}</button>
      <pre v-if="ngxPreview" class="raw-code">{{ ngxPreview }}</pre>
    </div>

    <div v-else-if="tab === 'policies'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.policies_title') }}</h2></div>
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_defensefabric.field_policy_id') }}</label><input v-model="polForm.policy_id" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_version') }}</label><input v-model.number="polForm.version" type="number" min="1" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_target') }}</label><input v-model="polForm.target" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_allow_from') }}</label><input v-model="polForm.allow_from" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_allow_egress') }}</label><input v-model="polForm.allow_egress" class="input mono" /></div>
      </div>
      <button class="btn btn-primary mb-2" @click="createPolicy">{{ t('vw_defensefabric.policies_publish_btn') }}</button>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_defensefabric.field_policy_id') }}</th><th>{{ t('vw_defensefabric.field_version') }}</th><th>{{ t('vw_defensefabric.field_target') }}</th><th>{{ t('vw_defensefabric.col_src') }}</th><th>Egress</th><th>{{ t('vw_defensefabric.col_signature') }}</th></tr></thead><tbody>
        <tr v-if="!(data?.policies || []).length"><td colspan="6" class="card-sub">{{ t('vw_defensefabric.policies_empty') }}</td></tr>
        <tr v-for="(p, i) in (data?.policies || [])" :key="i">
          <td class="mono">{{ p.policy_id }}</td><td class="mono">v{{ p.version }}</td><td class="mono">{{ p.target }}</td><td class="mono">{{ p.allow_from }}</td><td class="mono">{{ p.allow_egress }}</td><td class="mono">{{ p.signature_alg }}</td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'baselines'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.baselines_title') }}</h2></div>
      <div class="flex mb-2" style="gap: 8px; max-width: 520px;">
        <select v-model="blDir" class="select mono">
          <option value="/etc/aegis">/etc/aegis</option>
          <option value="/etc/nginx/conf.d">/etc/nginx/conf.d</option>
          <option value="/etc/nginx/sites-enabled">/etc/nginx/sites-enabled</option>
        </select>
        <button class="btn btn-primary" @click="createBaseline">{{ t('vw_defensefabric.baselines_create_btn') }}</button>
        <button class="btn btn-sec" @click="checkBaseline">{{ t('vw_defensefabric.baselines_check_btn') }}</button>
      </div>
      <div v-if="blResult" class="notice" :class="blResult.in_compliance ? 'ok' : 'err'">
        {{ t('vw_defensefabric.baselines_summary', { unchanged: blResult.unchanged_count, drifted: blResult.drifted_count, missing: blResult.missing_count }) }}
      </div>
    </div>

    <div v-else-if="tab === 'incidents'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.incidents_title') }}</h2></div>
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_defensefabric.field_application') }}</label><input v-model="incForm.application" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_waf_event') }}</label><input v-model="incForm.waf_event" class="input" :placeholder="t('vw_defensefabric.ph_waf_event')" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_runtime_event') }}</label><input v-model="incForm.runtime_event" class="input" :placeholder="t('vw_defensefabric.ph_runtime_event')" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_egress_dst') }}</label><input v-model="incForm.egress_dst" class="input mono" placeholder="198.51.100.9" /></div>
      </div>
      <button class="btn btn-primary mb-2" @click="correlate">{{ t('vw_defensefabric.incidents_correlate_btn') }}</button>
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_defensefabric.field_contain_target') }}</label><input v-model="cntForm.target" class="input mono" :placeholder="t('vw_defensefabric.ph_contain_target')" /></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_scope') }}</label><select v-model="cntForm.scope" class="select"><option value="application">application</option><option value="destination">destination</option><option value="container">container</option><option value="host">host</option></select></div>
        <div class="field"><label>{{ t('vw_defensefabric.field_reason') }}</label><input v-model="cntForm.reason" class="input" /></div>
      </div>
      <button class="btn btn-sec mb-2" @click="contain">{{ t('vw_defensefabric.incidents_contain_btn') }}</button>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_defensefabric.col_id') }}</th><th>{{ t('vw_defensefabric.field_target') }}</th><th>{{ t('vw_defensefabric.field_scope') }}</th><th>{{ t('vw_defensefabric.col_status') }}</th><th>{{ t('vw_defensefabric.col_action') }}</th></tr></thead><tbody>
        <tr v-if="!(data?.containments || []).length"><td colspan="5" class="card-sub">{{ t('vw_defensefabric.incidents_empty') }}</td></tr>
        <tr v-for="c in (data?.containments || [])" :key="c.containment_id">
          <td class="mono">{{ c.containment_id }}</td><td class="mono">{{ c.target }}</td><td class="mono">{{ c.scope }}</td>
          <td><StatusPill :label="c.status" :tone="c.status === 'active' ? 'warn' : 'ok'" /></td>
          <td><button v-if="c.status === 'active'" class="btn btn-sm btn-primary" @click="recover(c.containment_id)">{{ t('vw_defensefabric.btn_recover') }}</button></td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'platforms'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_defensefabric.platforms_title') }}</h2></div>
      <div class="notice warn mb-2">{{ data?.containers?.disclaimer }}</div>
      <div class="flex mb-2" style="gap: 8px; flex-wrap: wrap;">
        <button v-for="p in (data?.available_profiles || [])" :key="p" class="chip" :class="{ active: data?.active_profile === p }" @click="setProfile(p)">{{ p }}</button>
      </div>
    </div>
  </div>
</template>
