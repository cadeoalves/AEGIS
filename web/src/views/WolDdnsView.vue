<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'

const ddns = reactive({ enabled: false, provider: 'cloudflare', hostname: '', interface: '', interval_secs: 300, ipv6: false, token: '' })
const tokenConfigured = ref(false)
const wol = reactive({ mac: '', broadcast: '' })

async function load() {
  try {
    const r = await api('/api/v1/services/ddns')
    Object.assign(ddns, { enabled: !!r.enabled, provider: r.provider || 'cloudflare', hostname: r.hostname || '', interface: r.interface || '', interval_secs: r.interval_secs || 300, ipv6: !!r.ipv6, token: '' })
    tokenConfigured.value = !!r.token_configured
  } catch (e: any) { notify(e.message, 'err') }
}
async function saveDdns() {
  try { await api('/api/v1/services/ddns', 'POST', { ...ddns }); notify(t('vw_wolddns.ddns_saved'), 'ok'); await load() }
  catch (e: any) { notify(e.message, 'err') }
}
async function sendWol() {
  try { await api('/api/v1/services/wol', 'POST', { ...wol }); notify(t('vw_wolddns.wol_sent', { mac: wol.mac }), 'ok') }
  catch (e: any) { notify(e.message, 'err') }
}
onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_wolddns.title')" :subtitle="t('vw_wolddns.subtitle')" :status-label="t('vw_wolddns.utilities')" status-tone="info" @refresh="load" />
    <div class="grid g-2">
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_wolddns.ddns_title') }}</h2></div>
        <div class="form-grid">
          <div class="field"><label>{{ t('vw_wolddns.provider') }}</label><select v-model="ddns.provider" class="select"><option value="cloudflare">Cloudflare</option><option value="duckdns">DuckDNS</option><option value="noip">No-IP</option><option value="dynu">Dynu</option><option value="custom">{{ t('vw_wolddns.provider_custom') }}</option></select></div>
          <div class="field"><label>{{ t('vw_wolddns.hostname') }}</label><input v-model="ddns.hostname" class="input mono" :placeholder="t('vw_wolddns.hostname_ph')" /></div>
          <div class="field"><label>{{ t('vw_wolddns.iface') }}</label><InterfaceSelect v-model="ddns.interface" /></div>
          <div class="field"><label>{{ t('vw_wolddns.token_label') }}</label><input v-model="ddns.token" type="password" class="input" :placeholder="tokenConfigured ? t('vw_wolddns.token_saved_ph') : t('vw_wolddns.token_ph')" /></div>
        </div>
        <div class="switch-row mt-2"><div><strong>{{ t('vw_wolddns.enable_ddns') }}</strong><span>{{ t('vw_wolddns.interval_hint', { secs: ddns.interval_secs }) }}</span></div><input type="checkbox" class="toggle" v-model="ddns.enabled" /></div>
        <div class="mt-2"><button class="btn btn-primary" @click="saveDdns">{{ t('vw_wolddns.save_ddns') }}</button></div>
      </div>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_wolddns.wol_title') }}</h2></div>
        <div class="field mb-2"><label>{{ t('vw_wolddns.mac_addr') }}</label><input v-model="wol.mac" class="input mono" placeholder="AA:BB:CC:DD:EE:FF" /></div>
        <div class="field mb-2"><label>{{ t('vw_wolddns.broadcast') }}</label><input v-model="wol.broadcast" class="input mono" /></div>
        <button class="btn btn-primary" @click="sendWol">{{ t('vw_wolddns.send_wol') }}</button>
      </div>
    </div>
  </div>
</template>
