<script setup lang="ts">
import { reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import StatusPill from '../components/StatusPill.vue'

const form = reactive({ src: '', dst: '', port: 443, protocol: 'tcp', interface: '' })
const result = ref<any>(null)
const running = ref(false)

async function trace() {
  if (!form.src || !form.dst || !form.interface) return
  running.value = true
  try {
    result.value = await api('/api/v1/tools/trace', 'POST', { ...form })
  } catch (e: any) { notify(e.message, 'err') }
  finally { running.value = false }
}
</script>
<template>
  <div>
    <PageHeader :title="t('vw_connectiontrace.title')" :subtitle="t('vw_connectiontrace.subtitle')" :status-label="t('vw_connectiontrace.status_label')" status-tone="info" :loading="running" @refresh="trace" />
    <div class="card">
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_connectiontrace.src_ip') }}</label><input v-model="form.src" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_connectiontrace.dst_ip') }}</label><input v-model="form.dst" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_connectiontrace.port') }}</label><input v-model.number="form.port" type="number" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_connectiontrace.protocol') }}</label><select v-model="form.protocol" class="select"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select></div>
        <div class="field"><label>{{ t('vw_connectiontrace.ingress_iface') }}</label><InterfaceSelect v-model="form.interface" /></div>
      </div>
      <div class="mt-2"><button class="btn btn-primary" :disabled="running || !form.src || !form.dst || !form.interface" @click="trace">{{ t('vw_connectiontrace.run_trace') }}</button></div>
    </div>
    <div v-if="result" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_connectiontrace.result_title', { src: result.src, dst: result.dst, port: result.port, protocol: result.protocol }) }}</h2><StatusPill :label="result.verdict" :tone="result.verdict === 'DROP' ? 'err' : result.verdict === 'ALLOW' ? 'ok' : 'info'" /></div>
      <div class="notice info mb-2"><strong>{{ t('vw_connectiontrace.mode_label') }}</strong> {{ result.mode }} {{ t('vw_connectiontrace.mode_note') }}</div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>#</th><th>{{ t('vw_connectiontrace.col_stage') }}</th><th>{{ t('vw_connectiontrace.col_result') }}</th><th>{{ t('vw_connectiontrace.col_details') }}</th></tr></thead><tbody>
        <tr v-for="st in result.stages" :key="st.stage"><td class="mono">{{ st.stage }}</td><td><strong>{{ st.name }}</strong></td><td><StatusPill :label="st.result" :tone="st.result === 'blocked' || st.result === 'DROP' || st.result === 'drop' ? 'err' : (st.result === 'whitelisted' || st.result === 'consistent' || st.result.startsWith('ALLOW') ? 'ok' : 'info')" /></td><td>{{ st.detail }}</td></tr>
      </tbody></table></div>
    </div>
  </div>
</template>
