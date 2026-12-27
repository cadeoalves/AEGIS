<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import MetricCard from '../components/MetricCard.vue'

const loading = ref(false)
const data = ref<any>(null)
const form = reactive({ label: '', browser: 'Chrome / Edge (MV3)' })

async function load() {
  loading.value = true
  try { data.value = await api('/api/v1/browser-shield') }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function enroll() {
  if (!form.label.trim()) return
  try {
    await api('/api/v1/browser-shield/enroll', 'POST', { ...form })
    form.label = ''
    notify(t('vw_browsershield.enrolled'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function revoke(id: string) {
  try {
    await api('/api/v1/browser-shield/revoke', 'POST', { id })
    notify(t('vw_browsershield.revoked'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      title="AEGIS Browser Shield"
      :subtitle="t('vw_browsershield.subtitle')"
      :status-label="t('vw_browsershield.policy_status', { version: data?.state?.policy_version ?? 1 })"
      status-tone="ok"
      :loading="loading"
      @refresh="load"
    />
    <div class="grid g-3 mb-2">
      <MetricCard :label="t('vw_browsershield.policy_version')" :value="`v${data?.state?.policy_version ?? 1}`" icon="shield" tone="ok" />
      <MetricCard :label="t('vw_browsershield.active_devices')" :value="(data?.state?.devices || []).filter((d:any)=>!d.revoked).length" icon="network" tone="accent" />
      <MetricCard :label="t('vw_browsershield.privacy')" :value="t('vw_browsershield.local_only')" :hint="t('vw_browsershield.zero_history')" icon="lock" tone="ok" />
    </div>
    <div class="grid g-2 mb-2">
      <div class="card">
        <strong style="display:block;margin-bottom:8px">{{ t('vw_browsershield.browser_compat') }}</strong>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_browsershield.col_browser') }}</th><th>API</th><th>{{ t('vw_browsershield.col_status') }}</th></tr></thead><tbody>
          <tr v-for="b in (data?.browsers || [])" :key="b.name"><td><strong>{{ b.name }}</strong></td><td>{{ b.api }}</td><td><StatusPill :label="b.status" :tone="b.status === 'DEV_PACKAGE_READY' ? 'ok' : 'warn'" /></td></tr>
        </tbody></table></div>
      </div>
      <div class="card">
        <strong style="display:block;margin-bottom:8px">{{ t('vw_browsershield.enrollment_title') }}</strong>
        <div class="flex flex-wrap mb-2" style="gap:6px">
          <input v-model="form.label" class="input" :placeholder="t('vw_browsershield.label_placeholder')" />
          <select v-model="form.browser" class="select">
            <option value="Chrome / Edge (MV3)">{{ t('vw_browsershield.browser_chrome') }}</option>
            <option value="Firefox (WebExtensions)">{{ t('vw_browsershield.browser_firefox') }}</option>
          </select>
          <button class="btn btn-primary" @click="enroll">{{ t('vw_browsershield.register') }}</button>
        </div>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>ID</th><th>{{ t('vw_browsershield.col_name') }}</th><th>{{ t('vw_browsershield.col_browser') }}</th><th>{{ t('vw_browsershield.col_status') }}</th><th></th></tr></thead><tbody>
          <tr v-for="d in (data?.state?.devices || [])" :key="d.id">
            <td class="mono">{{ d.id }}</td><td>{{ d.label }}</td><td>{{ d.browser }}</td>
            <td><StatusPill :label="d.status" :tone="d.revoked ? 'err' : 'ok'" /></td>
            <td><button v-if="!d.revoked" class="btn btn-sm btn-danger" @click="revoke(d.id)">{{ t('vw_browsershield.revoke') }}</button></td>
          </tr>
          <tr v-if="!(data?.state?.devices || []).length"><td colspan="5" class="empty">{{ t('vw_browsershield.empty_devices') }}</td></tr>
        </tbody></table></div>
      </div>
    </div>
  </div>
</template>
