<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'
import TabBar from '../components/TabBar.vue'

const tab = ref('os')
const loading = ref(false)
const osInfo = ref<any>(null)
const kern = ref<any>(null)
const hw = ref<any>(null)
const kernVal = ref<any>(null)

async function validateKernel() {
  try {
    kernVal.value = await api('/api/v1/system/kernel/validate', 'POST', {})
    notify(kernVal.value.ok ? t('vw_os.val_ok') : t('vw_os.val_warn'), kernVal.value.ok ? 'ok' : 'err')
  } catch (e: any) { notify(e.message, 'err') }
}

const tabs = computed(() => [
  { id: 'os', label: t('vw_os.tab_os') },
  { id: 'kernel', label: t('vw_os.tab_kernel') },
  { id: 'hardware', label: t('vw_os.tab_hardware') },
])

async function load() {
  loading.value = true
  try {
    const [o, k, h] = await Promise.all([api('/api/v1/system/os'), api('/api/v1/system/kernel'), api('/api/v1/system/hardware')])
    osInfo.value = o; kern.value = k; hw.value = h
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_os.title')" :subtitle="t('vw_os.subtitle')" :status-label="osInfo?.boot_mode || 'Debian 13'" status-tone="ok" :loading="loading" @refresh="load" />
    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_os.base_os')" :value="osInfo?.pretty_name || 'Debian 13'" :hint="osInfo?.architecture || 'amd64'" icon="server" tone="ok" />
      <MetricCard :label="t('vw_os.active_kernel')" :value="kern?.running || t('common.na')" :hint="t('vw_os.channel_hint', { channel: kern?.channel || 'debian-stable' })" icon="cpu" tone="accent" />
      <MetricCard :label="t('vw_os.cpu_aes')" :value="`${hw?.cpu_cores ?? t('common.na')} / ${hw?.aes_ni ? t('vw_os.yes') : t('vw_os.no')}`" :hint="hw?.cpu_model || ''" icon="cpu" tone="accent" />
      <MetricCard :label="t('vw_os.tpm_uefi')" :value="`${hw?.tpm_present ? t('vw_os.yes') : t('vw_os.no')} / ${hw?.uefi_present ? 'UEFI' : 'BIOS'}`" :hint="osInfo?.reboot_required ? t('vw_os.reboot_pending') : t('vw_os.no_reboot')" icon="shield" :tone="osInfo?.reboot_required ? 'warn' : 'ok'" />
    </div>
    <TabBar v-model="tab" :tabs="tabs" />
    <div v-if="tab === 'os'" class="card">
      <div class="tbl-wrap"><table class="tbl"><tbody>
        <tr><td>{{ t('vw_os.hostname') }}</td><td class="mono">{{ osInfo?.hostname }}</td></tr>
        <tr><td>{{ t('vw_os.aegis_version') }}</td><td class="mono">{{ osInfo?.aegis_version || '0.6.5' }}</td></tr>
        <tr><td>{{ t('vw_os.kernel_channel') }}</td><td class="mono">{{ kern?.channel || 'debian-stable' }}</td></tr>
        <tr><td>{{ t('vw_os.recovery_guard') }}</td><td><StatusPill :label="(kern?.installed_kernels || []).length > 1 ? t('vw_os.recovery_ready') : t('vw_os.single_kernel')" :tone="(kern?.installed_kernels || []).length > 1 ? 'ok' : 'info'" /></td></tr>
        <tr><td>{{ t('vw_os.boot_mode') }}</td><td><StatusPill :label="osInfo?.boot_mode || t('common.na')" tone="info" /></td></tr>
        <tr><td>{{ t('vw_os.apt_sources') }}</td><td><StatusPill :label="osInfo?.apt_sources_present ? t('vw_os.apt_configured') : t('vw_os.apt_missing')" :tone="osInfo?.apt_sources_present ? 'ok' : 'warn'" /></td></tr>
      </tbody></table></div>
    </div>
    <div v-else-if="tab === 'kernel'" class="grid g-2">
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_os.installed_kernels') }}</h2><button class="btn btn-sm btn-primary" @click="validateKernel">{{ t('vw_os.validate_btn') }}</button></div>
        <pre v-if="kernVal" class="raw-code mb-2">{{ JSON.stringify({ ok: kernVal.ok, running: kernVal.running, grub: kernVal.grub_cfg_present, modules: kernVal.modules_present, initrd: kernVal.initrd_present }, null, 2) }}</pre>
        <div class="tbl-wrap" v-if="(kern?.installed_kernels || []).length"><table class="tbl"><thead><tr><th>{{ t('vw_os.col_version') }}</th><th>{{ t('vw_os.col_initrd') }}</th><th>{{ t('vw_os.col_state') }}</th></tr></thead><tbody>
          <tr v-for="k in kern.installed_kernels" :key="k.version"><td class="mono"><strong>{{ k.version }}</strong></td><td>{{ k.initrd_present ? 'OK' : t('vw_os.apt_missing') }}</td><td><StatusPill :label="k.running ? t('vw_os.running_protected') : t('vw_os.recovery')" :tone="k.running ? 'ok' : 'info'" /></td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_os.no_kernels') }}</div>
      </div>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_os.net_modules') }}</h2></div>
        <div class="grid g-2">
          <div v-for="m in kern?.networking_modules || []" :key="m.module" class="switch-row">
            <span class="mono">{{ m.module }}</span>
            <StatusPill :label="m.loaded ? t('vw_os.loaded') : t('vw_os.inactive')" :tone="m.loaded ? 'ok' : 'muted'" />
          </div>
        </div>
      </div>
    </div>
    <div v-else class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_os.detected_ifaces') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_os.col_iface') }}</th><th>{{ t('vw_os.col_state') }}</th><th>{{ t('vw_os.col_mtu') }}</th><th>{{ t('vw_os.col_driver') }}</th></tr></thead><tbody>
        <tr v-for="n in hw?.interfaces || []" :key="n.name"><td class="mono"><strong>{{ n.name }}</strong></td><td><StatusPill :label="n.operstate" :tone="n.operstate === 'up' ? 'ok' : 'warn'" /></td><td>{{ n.mtu }}</td><td class="mono">{{ n.driver }}</td></tr>
      </tbody></table></div>
    </div>
  </div>
</template>
