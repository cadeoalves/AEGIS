<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, fmtEpoch, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const loading = ref(false)
const data = ref<any>(null)
const form = reactive({ id: '', name: '', site: 'hq', endpoint: 'https://', version: '0.8.0-rc.4', config_hash: '', expected_hash: '' })

async function load() {
  loading.value = true
  try { data.value = await api('/api/v1/local-manager/appliances') }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function enroll() {
  try {
    data.value = await api('/api/v1/local-manager/appliances', 'POST', { ...form })
    notify(t('vw_lm.enrolled_ok'), 'ok')
    form.id = ''; form.name = ''
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_lm.title')" :subtitle="t('vw_lm.subtitle')" :status-label="t('vw_lm.offline_ok')" status-tone="ok" :loading="loading" @refresh="load" />
    <div class="grid g-3 mb-2">
      <MetricCard :label="t('vw_lm.mc_total')" :value="data?.total_appliances ?? 0" icon="server" tone="accent" />
      <MetricCard :label="t('vw_lm.mc_drifted')" :value="data?.drifted_appliances ?? 0" icon="activity" :tone="(data?.drifted_appliances ?? 0) > 0 ? 'warn' : 'ok'" />
      <MetricCard :label="t('vw_lm.mc_cloud')" :value="t('vw_lm.no_cloud')" icon="lock" tone="ok" />
    </div>
    <div class="card mb-2">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_lm.enroll_title') }}</h2></div>
      <div class="form-grid">
        <div class="field"><label>ID</label><input v-model="form.id" class="input mono" placeholder="fw-02" /></div>
        <div class="field"><label>{{ t('vw_lm.col_name') }}</label><input v-model="form.name" class="input" placeholder="AEGIS-FIREWALL-02" /></div>
        <div class="field"><label>{{ t('vw_lm.col_site') }}</label><input v-model="form.site" class="input" /></div>
        <div class="field"><label>Endpoint</label><input v-model="form.endpoint" class="input mono" placeholder="https://10.120.1.108" /></div>
        <div class="field"><label>{{ t('vw_lm.col_hash') }}</label><input v-model="form.config_hash" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_lm.col_expected') }}</label><input v-model="form.expected_hash" class="input mono" /></div>
      </div>
      <div class="mt-2"><button class="btn btn-primary" @click="enroll">{{ t('vw_lm.enroll_btn') }}</button></div>
    </div>
    <div class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_lm.inv_title') }}</h2></div>
      <div v-if="(data?.appliances || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>ID</th><th>{{ t('vw_lm.col_name') }}</th><th>{{ t('vw_lm.col_site') }}</th><th>Endpoint</th><th>{{ t('vw_lm.col_drift') }}</th><th>{{ t('vw_lm.col_seen') }}</th></tr></thead><tbody>
        <tr v-for="a in data.appliances" :key="a.id">
          <td class="mono"><strong>{{ a.id }}</strong></td>
          <td>{{ a.name }}</td>
          <td>{{ a.site }}</td>
          <td class="mono">{{ a.endpoint }}</td>
          <td><StatusPill :label="a.drift_detected ? t('vw_lm.drift_yes') : t('vw_lm.drift_no')" :tone="a.drift_detected ? 'warn' : 'ok'" /></td>
          <td>{{ fmtEpoch(a.last_seen) }}</td>
        </tr>
      </tbody></table></div>
      <div v-else class="empty"><strong>{{ t('vw_lm.empty_title') }}</strong>{{ t('vw_lm.empty_desc') }}</div>
    </div>
  </div>
</template>
