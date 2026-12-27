<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import TabBar from '../components/TabBar.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('wizard')
const loading = ref(false)
const data = ref<any>(null)
const catalog = ref<any[]>([])
const form = reactive({ enabled: false, server_url: '', host_name: 'aegis-fw-01', host_group: 'Firewalls/AEGIS', poll_interval_secs: 60, mode: 'http_agent_pull', api_token: '' })

const tabs = computed(() => [
  { id: 'wizard', label: t('vw_zabbix.tab_wizard') },
  { id: 'template', label: t('vw_zabbix.tab_template') },
  { id: 'catalog', label: t('vw_zabbix.tab_catalog') },
  { id: 'triggers', label: t('vw_zabbix.tab_triggers') },
])

async function load() {
  loading.value = true
  try {
    const [z, c] = await Promise.all([api('/api/v1/integrations/zabbix'), api('/api/v1/telemetry/catalog')])
    data.value = z
    Object.assign(form, { enabled: !!z.enabled, server_url: z.server_url || '', host_name: z.host_name || 'aegis-fw-01', host_group: z.host_group || 'Firewalls/AEGIS', poll_interval_secs: z.poll_interval_secs || 60, mode: z.mode || 'http_agent_pull', api_token: '' })
    catalog.value = c.metrics || []
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function save() {
  try {
    await api('/api/v1/integrations/zabbix/config', 'POST', { ...form })
    notify(t('vw_zabbix.saved'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader
      title="Zabbix"
      :subtitle="t('vw_zabbix.subtitle')"
      :status-label="data?.enabled ? t('vw_zabbix.configured') : t('vw_zabbix.not_configured')"
      :status-tone="data?.enabled ? 'info' : 'muted'"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <a class="btn btn-sec" href="/api/v1/integrations/zabbix/template.yaml" download="template_aegis_by_http.yaml">{{ t('vw_zabbix.download_template') }}</a>
        <button class="btn btn-primary" @click="save">{{ t('vw_zabbix.save_config') }}</button>
      </template>
    </PageHeader>
    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_zabbix.mc_mode')" :value="form.mode === 'http_agent_pull' ? 'HTTP Agent' : t('vw_zabbix.push_trap')" :hint="t('vw_zabbix.mc_mode_hint')" icon="bar-chart" tone="accent" />
      <MetricCard :label="t('vw_zabbix.mc_host')" :value="form.host_name" :hint="form.host_group" icon="server" tone="accent" />
      <MetricCard :label="t('vw_zabbix.mc_token')" :value="data?.token_configured ? t('vw_zabbix.stored') : t('vw_zabbix.missing')" hint="secrets.json (0600)" icon="key" :tone="data?.token_configured ? 'ok' : 'warn'" />
      <MetricCard :label="t('vw_zabbix.mc_catalog')" :value="catalog.length" hint="JSONPath / OpenMetrics" icon="database" tone="ok" />
    </div>
    <TabBar v-model="tab" :tabs="tabs" />
    <div v-if="tab === 'wizard'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_zabbix.wizard_title') }}</h2></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_zabbix.server_url') }}</label><input v-model="form.server_url" class="input" placeholder="https://zabbix.empresa.local" /></div>
        <div class="field"><label>{{ t('vw_zabbix.api_token') }}</label><input v-model="form.api_token" type="password" class="input" :placeholder="data?.token_configured ? t('vw_zabbix.token_saved_ph') : t('vw_zabbix.token_ph')" /></div>
        <div class="field"><label>{{ t('vw_zabbix.host_name') }}</label><input v-model="form.host_name" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_zabbix.host_group') }}</label><input v-model="form.host_group" class="input" /></div>
        <div class="field"><label>{{ t('vw_zabbix.poll_interval') }}</label><input v-model.number="form.poll_interval_secs" type="number" min="15" max="3600" class="input" /></div>
        <div class="field"><label>{{ t('vw_zabbix.mode') }}</label><select v-model="form.mode" class="select"><option value="http_agent_pull">{{ t('vw_zabbix.mode_pull') }}</option><option value="trapper_push">{{ t('vw_zabbix.mode_push') }}</option></select></div>
      </div>
      <div class="switch-row mt-2"><div><strong>{{ t('vw_zabbix.enable_integration') }}</strong><span>{{ t('vw_zabbix.consumed_endpoint') }}<code>https://10.120.1.104/api/v1/telemetry/snapshot</code></span></div><input type="checkbox" class="toggle" v-model="form.enabled" /></div>
      <div class="mt-2"><button class="btn btn-primary" @click="save">{{ t('vw_zabbix.save_connection') }}</button></div>
    </div>
    <div v-else-if="tab === 'template'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_zabbix.template_title') }}</h2></div>
      <p style="color:var(--text-secondary)">{{ t('vw_zabbix.template_desc_1') }}<strong>Data collection → Templates → Import</strong>{{ t('vw_zabbix.template_desc_2') }}<code>{$AEGIS.TOKEN}</code>{{ t('vw_zabbix.template_desc_3') }}</p>
      <div class="flex flex-wrap mt-2">
        <a class="btn btn-primary" href="/api/v1/integrations/zabbix/template.yaml" download="template_aegis_by_http.yaml">{{ t('vw_zabbix.download_yaml_btn') }}</a>
        <a class="btn btn-sec" href="/api/v1/monitoring/zabbix" target="_blank">{{ t('vw_zabbix.view_json') }}</a>
      </div>
    </div>
    <div v-else-if="tab === 'catalog'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_zabbix.catalog_title') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_zabbix.col_key') }}</th><th>{{ t('vw_zabbix.col_type') }}</th><th>{{ t('vw_zabbix.col_unit') }}</th><th>{{ t('vw_zabbix.col_desc') }}</th></tr></thead><tbody>
        <tr v-for="m in catalog" :key="m.name || m.key"><td class="mono"><strong>{{ m.name || m.key }}</strong></td><td><StatusPill :label="m.type || 'gauge'" tone="info" /></td><td>{{ m.unit || '-' }}</td><td>{{ m.description || m.help || '-' }}</td></tr>
      </tbody></table></div>
    </div>
    <div v-else class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_zabbix.triggers_title') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_zabbix.col_trigger') }}</th><th>{{ t('vw_zabbix.col_expr') }}</th><th>{{ t('vw_zabbix.col_severity') }}</th></tr></thead><tbody>
        <tr><td>{{ t('vw_zabbix.trig_cpu') }}</td><td class="mono">{{ 'avg(/AEGIS/cpu_percent,5m) > 85' }}</td><td><StatusPill :label="t('vw_zabbix.sev_high')" tone="warn" /></td></tr>
        <tr><td>{{ t('vw_zabbix.trig_mem') }}</td><td class="mono">mem_available_pct &lt; 10</td><td><StatusPill :label="t('vw_zabbix.sev_high')" tone="err" /></td></tr>
        <tr><td>{{ t('vw_zabbix.trig_quorum') }}</td><td class="mono">aegis_cluster_quorum_ok == 0</td><td><StatusPill :label="t('vw_zabbix.sev_disaster')" tone="err" /></td></tr>
        <tr><td>{{ t('vw_zabbix.trig_svc') }}</td><td class="mono">aegis_service_up == 0</td><td><StatusPill :label="t('vw_zabbix.sev_high')" tone="err" /></td></tr>
      </tbody></table></div>
    </div>
  </div>
</template>
