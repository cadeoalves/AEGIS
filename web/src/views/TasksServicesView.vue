<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, fmtEpoch, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import TabBar from '../components/TabBar.vue'

const tab = ref('services')
const loading = ref(false)
const services = ref<any[]>([])
const tasks = ref<any[]>([])
const timers = ref<any[]>([])
const taskForm = reactive({ name: t('vw_tasksservices.default_task_name'), category: 'integrity_check' })

const tabs = computed(() => [
  { id: 'services', label: t('vw_tasksservices.tab_services'), count: services.value.length },
  { id: 'tasks', label: t('vw_tasksservices.tab_tasks'), count: tasks.value.length },
])

async function load() {
  loading.value = true
  try {
    const [s, tk] = await Promise.all([api('/api/v1/system/services'), api('/api/v1/system/tasks')])
    services.value = s.services || []
    tasks.value = tk.tasks || []; timers.value = tk.systemd_timers || []
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

const selectedLogs = ref<string[]>([])

async function enqueue() {
  try {
    await api('/api/v1/system/tasks', 'POST', { ...taskForm })
    notify(t('vw_tasksservices.task_enqueued'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function taskOp(op: 'run' | 'retry' | 'cancel', id: string) {
  try {
    const r = await api(`/api/v1/system/tasks/${op}`, 'POST', { id })
    selectedLogs.value = r.logs || []
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_tasksservices.title')" :subtitle="t('vw_tasksservices.subtitle')" :status-label="t('vw_tasksservices.status_audited')" status-tone="ok" :loading="loading" @refresh="load" />
    <TabBar v-model="tab" :tabs="tabs" />
    <div v-if="tab === 'services'" class="card">
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_tasksservices.col_service') }}</th><th>{{ t('vw_tasksservices.col_description') }}</th><th>{{ t('vw_tasksservices.col_state') }}</th><th>{{ t('vw_tasksservices.col_boot') }}</th><th>{{ t('vw_tasksservices.col_protection') }}</th></tr></thead><tbody>
        <tr v-for="s in services" :key="s.name">
          <td class="mono"><strong>{{ s.name }}</strong></td>
          <td>{{ s.description }}</td>
          <td><StatusPill :label="s.state" :tone="s.state === 'active' ? 'ok' : 'warn'" /></td>
          <td>{{ s.enabled }}</td>
          <td><StatusPill :label="s.protected ? t('vw_tasksservices.prot_critical') : t('vw_tasksservices.prot_optional')" :tone="s.protected ? 'info' : 'muted'" /></td>
        </tr>
      </tbody></table></div>
    </div>
    <div v-else>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_tasksservices.enqueue_title') }}</h2></div>
        <div class="flex flex-wrap">
          <input v-model="taskForm.name" class="input" style="max-width:280px" />
          <select v-model="taskForm.category" class="select" style="max-width:220px">
            <option value="integrity_check">{{ t('vw_tasksservices.cat_integrity') }}</option>
            <option value="backup_verify">{{ t('vw_tasksservices.cat_backup') }}</option>
            <option value="feed_refresh">{{ t('vw_tasksservices.cat_feeds') }}</option>
            <option value="kernel_check">{{ t('vw_tasksservices.cat_kernel') }}</option>
            <option value="diagnostics">{{ t('vw_tasksservices.cat_diagnostics') }}</option>
            <option value="report">{{ t('vw_tasksservices.cat_report') }}</option>
          </select>
          <button class="btn btn-primary" @click="enqueue">{{ t('vw_tasksservices.btn_enqueue') }}</button>
        </div>
      </div>
      <div class="card">
        <div class="tbl-wrap" v-if="tasks.length"><table class="tbl"><thead><tr><th>ID</th><th>{{ t('vw_tasksservices.col_task') }}</th><th>{{ t('vw_tasksservices.col_category') }}</th><th>{{ t('vw_tasksservices.col_progress') }}</th><th>{{ t('vw_tasksservices.col_state') }}</th><th>{{ t('vw_tasksservices.col_created') }}</th><th>{{ t('common.actions') }}</th></tr></thead><tbody>
          <tr v-for="tk in tasks" :key="tk.id" @click="selectedLogs = tk.logs || []" style="cursor:pointer">
            <td class="mono">{{ tk.id }}</td>
            <td><strong>{{ tk.name }}</strong></td>
            <td>{{ tk.category }}</td>
            <td class="mono">{{ tk.progress ?? 0 }}%</td>
            <td><StatusPill :label="tk.state" :tone="tk.state === 'completed' ? 'ok' : (tk.state === 'failed' || tk.state === 'cancelled' ? 'warn' : 'info')" /></td>
            <td>{{ fmtEpoch(tk.created_at) }}</td>
            <td>
              <div class="flex" style="gap:4px">
                <button v-if="tk.state === 'queued'" class="btn btn-sm btn-primary" @click.stop="taskOp('run', tk.id)">{{ t('vw_tasksservices.btn_run') }}</button>
                <button v-if="tk.state === 'queued' || tk.state === 'running'" class="btn btn-sm btn-danger" @click.stop="taskOp('cancel', tk.id)">{{ t('vw_tasksservices.btn_cancel') }}</button>
                <button v-if="tk.state !== 'running'" class="btn btn-sm btn-sec" @click.stop="taskOp('retry', tk.id)">{{ t('vw_tasksservices.btn_retry') }}</button>
              </div>
            </td>
          </tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_tasksservices.empty_tasks') }}</div>
        <div v-if="selectedLogs.length" class="mt-2">
          <strong style="display:block;margin-bottom:4px">{{ t('vw_tasksservices.logs_title') }}</strong>
          <pre class="raw-code">{{ selectedLogs.join('\n') }}</pre>
        </div>
      </div>
      <div class="card" style="margin-top:14px">
        <strong style="display:block;margin-bottom:8px">{{ t('vw_tasksservices.timers_title') }}</strong>
        <div v-if="timers.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>Timer</th><th>{{ t('vw_tasksservices.col_activates') }}</th><th>{{ t('vw_tasksservices.col_last_run') }}</th><th>{{ t('vw_tasksservices.col_next_run') }}</th></tr></thead><tbody>
          <tr v-for="tm in timers" :key="tm.unit"><td class="mono">{{ tm.unit }}</td><td class="mono">{{ tm.activates }}</td><td>{{ tm.last_usec ? fmtEpoch(Math.floor(tm.last_usec/1000000)) : "—" }}</td><td>{{ tm.next_usec ? fmtEpoch(Math.floor(tm.next_usec/1000000)) : "—" }}</td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_tasksservices.empty_timers') }}</div>
      </div>
    </div>
  </div>
</template>
