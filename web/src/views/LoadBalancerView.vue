<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'

const loading = ref(false)
const busy = ref(false)
const pkgInfo = ref<any>(null)
const svcState = ref('unknown')
const lbCfg = ref<any>({ enabled: false, frontends: [], backends: [] })
const lbForm = reactive({ name: 'web_app', listen_port: 8443, balance: 'roundrobin', servers: '127.0.0.1:8080' })

async function load() {
  loading.value = true
  try {
    const [a, l, c] = await Promise.all([
      api('/api/v1/services/apt').catch(() => ({ packages: [] })),
      api('/api/v1/lb').catch(() => ({ enabled: false, frontends: [], backends: [] })),
      api('/api/v1/services/catalog').catch(() => ({ services: [] })),
    ])
    const pkgs = a.data?.packages || a.packages || []
    pkgInfo.value = pkgs.find((p: any) => p.package === 'haproxy') || { package: 'haproxy', installed: false }
    const svc = (c.services || []).find((s: any) => s.id === 'haproxy')
    svcState.value = svc?.state || 'unknown'
    lbCfg.value = l
    if (l.frontends?.length) {
      const bind = l.frontends[0].bind || ':8443'
      const port = Number(bind.split(':').pop())
      if (port) lbForm.listen_port = port
    }
    if (l.backends?.length) {
      lbForm.name = l.backends[0].name || lbForm.name
      lbForm.balance = l.backends[0].balance || lbForm.balance
      if (l.backends[0].servers?.length) {
        lbForm.servers = l.backends[0].servers.map((s: any) => s.address).join(', ')
      }
    }
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function aptOp(action: 'install' | 'remove') {
  busy.value = true
  try {
    await api('/api/v1/services/apt', 'POST', { action, package: 'haproxy' })
    await load()
    notify(`haproxy: ${action} OK`, 'ok')
  } catch (e: any) { notify(e.message, 'err') }
  finally { busy.value = false }
}

async function ctl(action: 'start' | 'restart' | 'stop') {
  busy.value = true
  try {
    const r = await api('/api/v1/services/control', 'POST', { unit: 'haproxy', action })
    await load()
    notify(`haproxy: ${r.state || action}`, 'ok')
  } catch (e: any) { notify(e.message, 'err') }
  finally { busy.value = false }
}

async function saveAndApplyLb(applyNow: boolean) {
  busy.value = true
  try {
    const srvs = lbForm.servers.split(',').map((s: string) => s.trim()).filter(Boolean)
    const next = {
      enabled: lbCfg.value.enabled,
      frontends: [{ name: `${lbForm.name}_fe`, bind: `0.0.0.0:${lbForm.listen_port}`, mode: 'http', backend: lbForm.name }],
      backends: [{ name: lbForm.name, mode: 'http', balance: lbForm.balance, health_check: '/health', servers: srvs.map((addr: string, i: number) => ({ name: `srv${i+1}`, address: addr, drain: false })) }],
    }
    await api('/api/v1/lb', 'POST', next)
    if (applyNow) {
      const r = await api('/api/v1/lb/apply', 'POST', {})
      notify(t('vw_servicescatalog.lb_applied', { state: r.data?.state || r.state || 'ok' }), 'ok')
    } else {
      notify(t('vw_servicescatalog.lb_saved'), 'ok')
    }
    await load()
  } catch (e: any) { notify(e.message, 'err') }
  finally { busy.value = false }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_servicescatalog.lb_title')" subtitle="HAProxy L4/L7" :status-label="svcState" :status-tone="svcState === 'active' ? 'ok' : 'muted'" :loading="loading" @refresh="load" />
    <div class="card mb-2">
      <div class="card-hdr">
        <h2 class="card-title">haproxy</h2>
        <div class="flex" style="gap:6px;flex-wrap:wrap;align-items:center">
          <StatusPill :label="pkgInfo?.installed ? t('vw_servicescatalog.filter_installed') : t('vw_servicescatalog.state_not_installed')" :tone="pkgInfo?.installed ? 'ok' : 'muted'" />
          <button v-if="!pkgInfo?.installed" class="btn btn-sm btn-primary" :disabled="busy" @click="aptOp('install')">{{ t('vw_servicescatalog.apt_install') }}</button>
          <button v-else class="btn btn-sm btn-danger" :disabled="busy" @click="aptOp('remove')">{{ t('vw_servicescatalog.apt_remove') }}</button>
          <button v-if="pkgInfo?.installed" class="btn btn-sm btn-primary" :disabled="busy" @click="ctl('start')">{{ t('vw_servicescatalog.btn_start') }}</button>
          <button v-if="pkgInfo?.installed" class="btn btn-sm btn-sec" :disabled="busy" @click="ctl('restart')">{{ t('vw_servicescatalog.btn_restart') }}</button>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-hdr">
        <h2 class="card-title">{{ t('vw_servicescatalog.lb_title') }}</h2>
        <div class="flex" style="gap:8px">
          <label class="flex" style="gap:6px;align-items:center"><input type="checkbox" class="toggle" v-model="lbCfg.enabled" /><span>{{ t('vw_servicescatalog.lb_enable') }}</span></label>
          <button class="btn btn-sec" :disabled="busy" @click="saveAndApplyLb(false)">{{ t('vw_servicescatalog.lb_save_btn') }}</button>
          <button class="btn btn-primary" :disabled="busy" @click="saveAndApplyLb(true)">{{ t('vw_servicescatalog.lb_apply_btn') }}</button>
        </div>
      </div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_servicescatalog.lb_name') }}</label><input v-model="lbForm.name" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_servicescatalog.lb_port') }}</label><input v-model.number="lbForm.listen_port" type="number" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_servicescatalog.lb_algo') }}</label><select v-model="lbForm.balance" class="select"><option value="roundrobin">roundrobin</option><option value="leastconn">leastconn</option><option value="source">source</option></select></div>
        <div class="field"><label>{{ t('vw_servicescatalog.lb_servers') }}</label><input v-model="lbForm.servers" class="input mono" placeholder="10.200.10.10:8080, 10.200.10.11:8080" /></div>
      </div>
    </div>
  </div>
</template>
