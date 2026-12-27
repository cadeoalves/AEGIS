<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { api, downloadText, fmtEpoch, notify } from '../api/client'
import { t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('journal')
const loading = ref(false)
const liveTail = ref(true)
const unit = ref('all')
const sev = ref('ALL')
const q = ref('')
const logs = ref<any>(null)
const audit = ref<any[]>([])
let timer: number | undefined

const tabs = computed(() => [
  { id: 'journal', label: t('vw_logs.tab_journal') },
  { id: 'audit', label: t('vw_logs.tab_audit') },
])

function sevTone(s: string) {
  if (s === 'ERR' || s === 'CRIT' || s === 'ALERT' || s === 'EMERG') return 'err'
  if (s === 'WARN') return 'warn'
  return 'ok'
}

async function load() {
  loading.value = true
  try {
    const qs = `?unit=${encodeURIComponent(unit.value)}&severity=${encodeURIComponent(sev.value)}&q=${encodeURIComponent(q.value.trim())}&limit=120`
    const [jl, au] = await Promise.all([
      api(`/api/v1/logs${qs}`),
      api('/api/v1/audit').catch(() => ({ entries: [] })),
    ])
    logs.value = jl
    audit.value = au.entries || []
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

function exportJson() {
  downloadText('aegis-logs.json', JSON.stringify(logs.value?.entries || [], null, 2), 'application/json')
}

function exportCsv() {
  const esc = (s: any) => `"${String(s ?? '').replace(/"/g, '""')}"`
  const rows = ['timestamp_epoch,unit,severity,message']
  for (const e of (logs.value?.entries || [])) rows.push([e.timestamp_epoch, esc(e.unit), esc(e.severity), esc(e.message)].join(','))
  downloadText('aegis-logs.csv', rows.join('\n'), 'text/csv;charset=utf-8')
}

onMounted(() => {
  load()
  timer = window.setInterval(() => { if (liveTail.value && tab.value === 'journal') load() }, 6000)
})
onUnmounted(() => { if (timer) window.clearInterval(timer) })
</script>

<template>
  <div>
    <PageHeader
      :title="t('vw_logs.title')"
      :subtitle="t('vw_logs.subtitle')"
      :status-label="tp('vw_logs.events_count', logs?.count ?? 0)"
      status-tone="ok"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <label style="font-size:12px;display:flex;align-items:center;gap:5px"><input type="checkbox" v-model="liveTail" /> {{ t('vw_logs.live_6s') }}</label>
        <button class="btn btn-sec" @click="exportJson">JSON</button>
        <button class="btn btn-sec" @click="exportCsv">CSV</button>
        <button class="btn btn-primary" @click="load">{{ t('vw_logs.refresh') }}</button>
      </template>
    </PageHeader>

    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'journal'" class="card">
      <div class="flex flex-wrap mb-2" style="gap:8px;align-items:center">
        <select v-model="unit" class="select" style="width:auto" @change="load">
          <option v-for="u in (logs?.available_units || ['all'])" :key="u" :value="u">{{ u === 'all' ? t('vw_logs.all_services') : u }}</option>
        </select>
        <select v-model="sev" class="select" style="width:auto" @change="load">
          <option value="ALL">{{ t('vw_logs.all_severities') }}</option>
          <option value="ERR">ERR</option>
          <option value="WARN">WARN</option>
          <option value="NOTICE">NOTICE</option>
          <option value="INFO">INFO</option>
        </select>
        <input v-model="q" class="input" style="max-width:260px" :placeholder="t('vw_logs.filter_placeholder')" @keyup.enter="load" />
        <button class="btn btn-sm btn-primary" @click="load">{{ t('vw_logs.filter_btn') }}</button>
      </div>
      <div v-if="logs?.error" class="notice warn mb-2">{{ logs.error }}</div>
      <div class="tbl-wrap">
        <table class="tbl">
          <thead><tr><th>{{ t('vw_logs.col_timestamp') }}</th><th>{{ t('vw_logs.col_unit') }}</th><th>{{ t('vw_logs.col_level') }}</th><th>{{ t('vw_logs.col_message') }}</th></tr></thead>
          <tbody>
            <tr v-for="(e, idx) in (logs?.entries || [])" :key="idx">
              <td class="mono" style="white-space:nowrap;font-size:11.5px">{{ fmtEpoch(e.timestamp_epoch) }}</td>
              <td class="mono" style="font-size:11.5px">{{ e.unit }}</td>
              <td><StatusPill :label="e.severity" :tone="sevTone(e.severity)" /></td>
              <td class="mono" style="font-size:11.5px">{{ e.message }}</td>
            </tr>
            <tr v-if="!(logs?.entries || []).length">
              <td colspan="4" class="empty">{{ t('vw_logs.empty_journal') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-else class="card">
      <div class="tbl-wrap">
        <table class="tbl">
          <thead><tr><th>{{ t('vw_logs.col_timestamp') }}</th><th>{{ t('vw_logs.col_user') }}</th><th>{{ t('vw_logs.col_action') }}</th><th>{{ t('vw_logs.col_target') }}</th><th>{{ t('vw_logs.col_result') }}</th><th>{{ t('vw_logs.col_detail') }}</th></tr></thead>
          <tbody>
            <tr v-for="(a, idx) in audit" :key="idx">
              <td class="mono" style="white-space:nowrap;font-size:11.5px">{{ a.timestamp || fmtEpoch(a.ts) }}</td>
              <td>{{ a.actor || a.username }}</td>
              <td class="mono">{{ a.action }}</td>
              <td class="mono">{{ a.target }}</td>
              <td><StatusPill :label="a.result || 'ok'" :tone="a.result === 'ok' ? 'ok' : 'warn'" /></td>
              <td style="font-size:12px">{{ a.detail || a.message || '—' }}</td>
            </tr>
            <tr v-if="!audit.length"><td colspan="6" class="empty">{{ t('vw_logs.empty_audit') }}</td></tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
