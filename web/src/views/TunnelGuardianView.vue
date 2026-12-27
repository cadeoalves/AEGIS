<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('overview')
const loading = ref(false)
const data = ref<any>(null)
const authForm = reactive({ name: '', provider: 'cloudflare_tunnel', source_ip: '', port: 7844 })

const tabs = computed(() => [
  { id: 'overview', label: t('vw_tg.tab_overview') },
  { id: 'authorized', label: t('vw_tg.tab_authorized') },
  { id: 'detected', label: t('vw_tg.tab_detected') },
  { id: 'preview', label: t('vw_tg.tab_preview') },
])

async function load() {
  loading.value = true
  try { data.value = await api('/api/v1/tunnel-guardian') }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function saveAndApply() {
  try {
    await api('/api/v1/tunnel-guardian', 'POST', data.value.config)
    await api('/api/v1/tunnel-guardian/apply', 'POST', {})
    notify(t('vw_tg.applied_msg'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function addAuth() {
  if (!authForm.source_ip.trim()) return
  data.value.config.authorized_tunnels = [
    ...(data.value.config.authorized_tunnels || []),
    { id: `tg-${Date.now()}`, name: authForm.name || 'Authorized connector', provider: authForm.provider, source_ip: authForm.source_ip.trim(), port: Number(authForm.port) || 7844, enabled: true, revoked: false },
  ]
  authForm.name = ''; authForm.source_ip = ''
  await saveAndApply()
}

async function revokeAuth(idx: number) {
  data.value.config.authorized_tunnels[idx].revoked = true
  data.value.config.authorized_tunnels[idx].enabled = false
  await saveAndApply()
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      title="AEGIS Tunnel Guardian (ATG)"
      :subtitle="t('vw_tg.subtitle')"
      :status-label="data?.config?.mode || 'balanced'"
      status-tone="ok"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-primary" @click="saveAndApply">{{ t('vw_tg.save_apply') }}</button>
      </template>
    </PageHeader>

    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_tg.egress_mode')" :value="data?.config?.mode || 'balanced'" icon="shield" tone="ok" />
      <MetricCard label="Cloudflare :7844" :value="data?.config?.block_unauthorized_cloudflared_7844 ? t('vw_tg.restricted') : t('vw_tg.open')" :hint="t('vw_tg.https_preserved')" icon="cloud" tone="ok" />
      <MetricCard :label="t('vw_tg.authorized_cnt')" :value="(data?.config?.authorized_tunnels || []).filter((x:any)=>!x.revoked).length" icon="lock" tone="accent" />
      <MetricCard :label="t('vw_tg.detections_cnt')" :value="(data?.detected_tunnels || []).length" hint="OBSERVED_PORT_MATCH" icon="activity" />
    </div>

    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'overview' && data" class="card">
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_tg.prot_mode') }}</label><select v-model="data.config.mode" class="select"><option v-for="m in data.modes" :key="m" :value="m">{{ m }}</option></select></div>
        <div class="field"><label>Cloudflare Tunnel (:7844)</label><select v-model="data.config.block_unauthorized_cloudflared_7844" class="select"><option :value="true">{{ t('vw_tg.block_unauth') }}</option><option :value="false">{{ t('vw_tg.allow') }}</option></select></div>
        <div class="field"><label>Tor (9001/9050)</label><select v-model="data.config.block_unauthorized_tor" class="select"><option :value="true">{{ t('vw_tg.block') }}</option><option :value="false">{{ t('vw_tg.allow') }}</option></select></div>
        <div class="field"><label>Proxies (1080/3128)</label><select v-model="data.config.block_unauthorized_proxies" class="select"><option :value="true">{{ t('vw_tg.block') }}</option><option :value="false">{{ t('vw_tg.allow') }}</option></select></div>
        <div class="field"><label>VPNs (51820/1194/500/4500)</label><select v-model="data.config.block_unauthorized_vpn" class="select"><option :value="true">{{ t('vw_tg.block') }}</option><option :value="false">{{ t('vw_tg.allow') }}</option></select></div>
      </div>
      <ul style="margin:0;padding-left:18px;font-size:12px;color:#64748b"><li v-for="l in data.limitations" :key="l">{{ l }}</li></ul>
    </div>

    <div v-else-if="tab === 'authorized' && data" class="card">
      <div class="flex flex-wrap mb-2" style="gap:8px">
        <input v-model="authForm.name" class="input" style="max-width:190px" :placeholder="t('vw_tg.conn_name_ph')" />
        <input v-model="authForm.source_ip" class="input mono" style="max-width:170px" :placeholder="t('vw_tg.src_ip_ph')" />
        <input v-model.number="authForm.port" type="number" class="input mono" style="max-width:110px" />
        <button class="btn btn-primary" @click="addAuth">{{ t('vw_tg.authorize_btn') }}</button>
      </div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_tg.col_name') }}</th><th>{{ t('vw_tg.col_provider') }}</th><th>{{ t('vw_tg.col_src') }}</th><th>{{ t('vw_tg.col_port') }}</th><th>{{ t('common.status') }}</th><th></th></tr></thead><tbody>
        <tr v-for="(item, i) in (data.config.authorized_tunnels || [])" :key="item.id">
          <td><strong>{{ item.name }}</strong></td><td>{{ item.provider }}</td><td class="mono">{{ item.source_ip }}</td><td class="mono">{{ item.port }}</td>
          <td><StatusPill :label="item.revoked ? 'REVOKED' : 'ACTIVE'" :tone="item.revoked ? 'err' : 'ok'" /></td>
          <td><button v-if="!item.revoked" class="btn btn-sm btn-danger" @click="revokeAuth(Number(i))">{{ t('vw_tg.revoke') }}</button></td>
        </tr>
        <tr v-if="!(data.config.authorized_tunnels || []).length"><td colspan="6" class="empty">{{ t('vw_tg.empty_auth') }}</td></tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'detected' && data" class="card">
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_tg.col_sig') }}</th><th>{{ t('vw_tg.col_conf') }}</th><th>{{ t('vw_tg.col_proto') }}</th><th>{{ t('vw_tg.col_src') }}</th><th>{{ t('vw_tg.col_dst') }}</th><th>{{ t('vw_tg.col_port') }}</th></tr></thead><tbody>
        <tr v-for="(d, i) in (data.detected_tunnels || [])" :key="i">
          <td><strong>{{ d.label }}</strong></td><td><StatusPill :label="d.confidence" tone="warn" /></td><td class="mono">{{ d.proto }}</td><td class="mono">{{ d.src }}</td><td class="mono">{{ d.dst }}</td><td class="mono">{{ d.dport }}</td>
        </tr>
        <tr v-if="!(data.detected_tunnels || []).length"><td colspan="6" class="empty">{{ t('vw_tg.empty_det') }}</td></tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'preview' && data" class="card">
      <pre class="raw-code">{{ data.nft_preview }}</pre>
    </div>
  </div>
</template>
