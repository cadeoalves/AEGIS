<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'

const loading = ref(false)
const form = reactive({ ra_mode: 'disabled', interface: '', prefix: '', router_lifetime_secs: 1800, managed_flag: false, other_flag: false, rdnss: '', dnssl: '', dhcpv6_enabled: false, dhcpv6_pool_start: '', dhcpv6_pool_end: '' })

async function load() {
  loading.value = true
  try { Object.assign(form, await api('/api/v1/services/dhcpv6')) }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}
async function save() {
  try { await api('/api/v1/services/dhcpv6', 'POST', { ...form }); notify(t('vw_dhcpv6ra.saved'), 'ok') }
  catch (e: any) { notify(e.message, 'err') }
}
async function applyOs() { try { const r = await api("/api/v1/services/dhcpv6/apply", "POST", {}); notify(t('vw_dhcpv6ra.applied', { status: r.status, state: r.state }), "ok") } catch (e: any) { notify(e.message, "err") } }
onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_dhcpv6ra.title')" :subtitle="t('vw_dhcpv6ra.subtitle')" :status-label="form.ra_mode" status-tone="info" :loading="loading" @refresh="load">
      <template #actions><button class="btn btn-primary" @click="save">{{ t('vw_dhcpv6ra.save_config') }}</button><button class="btn btn-sec" @click="applyOs">{{ t('vw_dhcpv6ra.apply_os') }}</button></template>
    </PageHeader>
    <div class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_dhcpv6ra.ra_card_title') }}</h2></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_dhcpv6ra.ra_mode') }}</label><select v-model="form.ra_mode" class="select"><option value="disabled">{{ t('vw_dhcpv6ra.mode_disabled') }}</option><option value="router_only">{{ t('vw_dhcpv6ra.mode_router_only') }}</option><option value="slaac">SLAAC</option><option value="stateless">{{ t('vw_dhcpv6ra.mode_stateless') }}</option><option value="stateful">{{ t('vw_dhcpv6ra.mode_stateful') }}</option><option value="assisted">{{ t('vw_dhcpv6ra.mode_assisted') }}</option></select></div>
        <div class="field"><label>{{ t('vw_dhcpv6ra.interface') }}</label><InterfaceSelect v-model="form.interface" /></div>
        <div class="field"><label>{{ t('vw_dhcpv6ra.prefix') }}</label><input v-model="form.prefix" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_dhcpv6ra.router_lifetime') }}</label><input v-model.number="form.router_lifetime_secs" type="number" class="input" /></div>
        <div class="field"><label>{{ t('vw_dhcpv6ra.rdnss') }}</label><input v-model="form.rdnss" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_dhcpv6ra.dnssl') }}</label><input v-model="form.dnssl" class="input mono" /></div>
      </div>
      <div class="switch-row mt-2"><div><strong>{{ t('vw_dhcpv6ra.managed_flag') }}</strong><span>{{ t('vw_dhcpv6ra.managed_flag_hint') }}</span></div><input type="checkbox" class="toggle" v-model="form.managed_flag" /></div>
      <div class="switch-row mt-1"><div><strong>{{ t('vw_dhcpv6ra.other_flag') }}</strong><span>{{ t('vw_dhcpv6ra.other_flag_hint') }}</span></div><input type="checkbox" class="toggle" v-model="form.other_flag" /></div>
      <div class="switch-row mt-1"><div><strong>{{ t('vw_dhcpv6ra.enable_dhcpv6') }}</strong><span>{{ t('vw_dhcpv6ra.enable_dhcpv6_hint') }}</span></div><input type="checkbox" class="toggle" v-model="form.dhcpv6_enabled" /></div>
    </div>
  </div>
</template>
