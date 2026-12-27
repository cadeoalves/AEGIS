<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'

const loading = ref(false)
const data = ref<any>(null)
const form = reactive({ enabled: true, local_server: false, pools: '', allow_networks: '10.120.1.0/24', nts_enabled: false })

async function load() {
  loading.value = true
  try {
    const r = await api('/api/v1/services/ntp')
    data.value = r
    Object.assign(form, { enabled: !!r.enabled, local_server: !!r.local_server, pools: r.pools || '', allow_networks: r.allow_networks || '', nts_enabled: !!r.nts_enabled })
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}
async function save() {
  try { await api('/api/v1/services/ntp', 'POST', { ...form }); notify(t('vw_ntp.saved'), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}
async function applyOs() {
  try {
    const r = await api('/api/v1/services/ntp/apply', 'POST', {})
    notify(t('vw_ntp.applied', { status: r.status, state: r.state }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}
onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_ntp.title')" :subtitle="t('vw_ntp.subtitle')" :status-label="data?.runtime?.service_state || 'chrony'" :status-tone="data?.runtime?.service_state === 'active' ? 'ok' : 'warn'" :loading="loading" @refresh="load">
      <template #actions><button class="btn btn-primary" @click="save">{{ t('vw_ntp.save_config') }}</button>
        <button class="btn btn-sec" @click="applyOs">{{ t('vw_ntp.apply_os') }}</button></template>
    </PageHeader>
    <div class="card">
      <div class="form-grid">
        <div class="field full"><label>{{ t('vw_ntp.pools_label') }}</label><input v-model="form.pools" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_ntp.allow_networks') }}</label><input v-model="form.allow_networks" class="input mono" /></div>
      </div>
      <div class="switch-row mt-2"><div><strong>{{ t('vw_ntp.serve_lan') }}</strong><span>{{ t('vw_ntp.serve_lan_hint') }}</span></div><input type="checkbox" class="toggle" v-model="form.local_server" /></div>
      <div class="switch-row mt-1"><div><strong>{{ t('vw_ntp.nts_title') }}</strong><span>{{ t('vw_ntp.nts_hint') }}</span></div><input type="checkbox" class="toggle" v-model="form.nts_enabled" /></div>
    </div>
    <div class="card" v-if="data?.runtime?.tracking">
      <div class="card-hdr"><h2 class="card-title">chronyc tracking</h2><StatusPill :label="t('vw_ntp.live_pill')" tone="ok" /></div>
      <pre class="raw-code">{{ data.runtime.tracking }}</pre>
    </div>
  </div>
</template>
