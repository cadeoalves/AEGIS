<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'

const loading = ref(false)
const tools = ref<any[]>([])
const tool = ref('interfaces')
const target = ref('')
const result = ref<any>(null)
const running = ref(false)

async function load() {
  loading.value = true
  try {
    const r = await api('/api/v1/diagnostics/jobs')
    tools.value = r.allowed_tools || ['interfaces', 'routes', 'arp', 'services', 'disk', 'memory', 'uptime', 'agp_info', 'cluster_quorum', 'nft_status', 'ping', 'dig']
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function runJob() {
  running.value = true; result.value = null
  try {
    result.value = await api('/api/v1/diagnostics/jobs', 'POST', { tool: tool.value, target: target.value.trim() })
    notify(t('vw_cmd.job_done', { tool: tool.value }), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
  finally { running.value = false }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader title="Command Center" :subtitle="t('vw_cmd.subtitle')" :status-label="t('vw_cmd.status_safe')" status-tone="ok" :loading="loading" @refresh="load" />
    <div class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_cmd.run_card') }}</h2></div>
      <div class="flex flex-wrap">
        <select v-model="tool" class="select" style="max-width:220px">
          <option v-for="tl in tools" :key="tl" :value="tl">{{ tl }}</option>
        </select>
        <input v-if="tool === 'ping' || tool === 'dig'" v-model="target" class="input mono" style="max-width:260px" :placeholder="tool === 'ping' ? '10.120.1.1' : 'example.com'" />
        <button class="btn btn-primary" :disabled="running" @click="runJob">{{ running ? t('vw_cmd.running') : t('vw_cmd.run') }}</button>
      </div>
      <div v-if="result" class="mt-3">
        <div class="flex between mb-2"><strong>{{ t('vw_cmd.output_of') }} <code>{{ result.tool }}</code></strong><StatusPill :label="result.exit_code === 0 ? t('vw_cmd.success') : t('vw_cmd.exit_code', { code: result.exit_code })" :tone="result.exit_code === 0 ? 'ok' : 'warn'" /></div>
        <pre class="raw-code">{{ result.output || result.stdout || t('vw_cmd.no_output') }}</pre>
      </div>
    </div>
    <div class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_cmd.pty_title') }}</h2><StatusPill :label="t('vw_cmd.policy_disabled')" tone="warn" /></div>
      <div class="notice warn">
        <strong>{{ t('vw_cmd.pty_notice_title') }}</strong> {{ t('vw_cmd.pty_notice_body') }}
      </div>
    </div>
  </div>
</template>
