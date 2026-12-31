<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { api, apiPoll, csrfToken, fmtDuration, fmtEpoch, notify } from '../api/client'
import { currentLocale, t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import InterfaceSelect from '../components/InterfaceSelect.vue'
import StatusPill from '../components/StatusPill.vue'
import MetricCard from '../components/MetricCard.vue'
import TabBar from '../components/TabBar.vue'

const props = defineProps<{ moduleId: string }>()
const loading = ref(false)
const data = ref<any>(null)
const userForm = reactive({ username: '', password: '', role: 'auditor' })
const aglCode = ref('zone lan { subnet 10.120.1.0/24; }\nrule allow_https from lan to any port 443 proto tcp;')
const aglOut = ref<any>(null)
const migFormat = ref('opnsense')
const migRaw = ref('')
const migOut = ref<any>(null)
const tiForm = reactive({ kind: 'ip', value: '' })
const auditQ = ref('')
const updResult = ref<any>(null)
const quantumTest = ref<any>(null)
const backupPw = ref('')
const restorePw = ref('')
const restoreFile = ref<File | null>(null)
const restoreOut = ref<any>(null)
const clusterName = ref('aegis-ha-cluster')
const updTab = ref('overview')
const updNotes = ref<any>(null)
const updImpact = ref<any>(null)
const updDiag = ref<any>(null)
const updSettings = reactive({ provider: 'onprem', github_repo: 'cadeoalves/AEGIS', server_url: 'https://10.120.1.108:9444', channel: 'stable', automatic_check: true, check_interval_minutes: 1440, automatic_download: true, verify_tls: true, rollback_enabled: true })
const offlineAgpFile = ref<File | null>(null)
const updBusy = ref(false)
const activeUpdateChannel = computed(() => data.value?.config?.channel || updSettings.channel)
const channelOptions = computed<string[]>(() => {
  const reported = data.value?.channels ?? data.value?.available_channels
  const values = Array.isArray(reported) ? reported.filter((ch: unknown): ch is string => typeof ch === 'string') : []
  return [...new Set([ ...values, activeUpdateChannel.value ])]
})
const channelChangeDisabled = computed(() => loading.value || updBusy.value || !!data.value?.progress?.active || !data.value?.config?.channel)
const showConfirm = ref(false)
const impactLoading = ref(false)
const schedTime = ref('')
const updReconnecting = ref(false)
let updTimer: number | null = null

const progressPhase = computed(() => String(data.value?.progress?.stage_key || '').toLowerCase())
const conSearch = ref('')
const conLevel = ref('ALL')
const conAutoScroll = ref(true)
const conExpanded = ref(false)
const conFullscreen = ref(false)
const consoleBodyRef = ref<HTMLElement | null>(null)
const txLogs = ref<any[]>([])

const UPD_MODULE_TABS: Record<string, string> = {
  updates: 'overview',
  'debian-packages': 'debian',
  'security-updates': 'security',
  'kernel-management': 'kernel',
  'software-repos': 'repos',
  'vulnerability-intel': 'avi',
  'update-history': 'history',
}
const isUpdateModule = computed(() => props.moduleId in UPD_MODULE_TABS)

const avi = ref<any>(null)
const aviBusy = ref(false)
const aviSearch = ref('')
const aviStateFilter = ref('ALL')
const aviPage = ref(1)
const aviPlan = ref<any>(null)
const aviAiQuestion = ref('')
const aviAiAnswer = ref<any>(null)
async function loadAvi() {
  if (aviBusy.value) return
  aviBusy.value = true
  try {
    const params = new URLSearchParams({ page: String(aviPage.value), limit: '100' })
    if (aviSearch.value.trim()) params.set('q', aviSearch.value.trim())
    if (aviStateFilter.value && aviStateFilter.value !== 'ALL') params.set('state', aviStateFilter.value)
    avi.value = await api(`/api/v1/avi/findings?${params.toString()}`)
  }
  catch (e: any) { notify(e.message, 'err') }
  finally { aviBusy.value = false }
}
async function acceptAviRisk(cve: string) {
  try {
    await api('/api/v1/avi/accept-risk', 'POST', { cve, reason: 'Accepted via Web Admin' })
    notify(t('vw_system.avi_risk_accepted'), 'ok')
    await loadAvi()
  } catch (e: any) { notify(e.message, 'err') }
}
async function refreshAviFeed() {
  aviBusy.value = true
  try {
    avi.value = await api('/api/v1/avi/refresh', 'POST', {})
    notify('OK', 'ok')
  } catch (e: any) { notify(e.message, 'err') }
  finally { aviBusy.value = false }
}
async function loadAviPlan() {
  try {
    aviPlan.value = await api('/api/v1/avi/remediation-plan')
  } catch (e: any) { notify(e.message, 'err') }
}
async function askAviAi() {
  if (!aviAiQuestion.value.trim()) return
  try {
    aviAiAnswer.value = await api('/api/v1/avi/ai-analyze', 'POST', { question: aviAiQuestion.value.trim() })
  } catch (e: any) { notify(e.message, 'err') }
}
const aviStateLabel = (state: string) => ({
  affected: t('vw_system.avi_affected'),
  AFFECTED: t('vw_system.avi_affected'),
  FIX_AVAILABLE: t('vw_system.avi_fix_available'),
  fixed: t('vw_system.avi_fixed'),
  FIXED: t('vw_system.avi_fixed'),
  not_affected: t('vw_system.avi_not_affected'),
  NOT_AFFECTED: t('vw_system.avi_not_affected'),
  UNDER_INVESTIGATION: t('vw_system.avi_under_investigation'),
  STALE: t('vw_system.avi_stale_state'),
  ACCEPTED_RISK: t('vw_system.avi_accepted_risk'),
} as Record<string, string>)[state] || t('vw_system.avi_unknown')

const aptUpgradable = ref<any[]>([])
const aptInventory = ref<any[]>([])
const aptSearchQ = ref('')
const aptSearchRes = ref<any[]>([])
type AptConsoleTab = 'debian' | 'security'
const aptConsoleTab = computed<AptConsoleTab>(() => updTab.value === 'security' ? 'security' : 'debian')
const aptOutputs = reactive<Record<AptConsoleTab, string>>({ debian: '', security: '' })
const aptExpanded = reactive<Record<AptConsoleTab, boolean>>({ debian: false, security: false })
const aptSimOutput = computed({ get: () => aptOutputs[aptConsoleTab.value], set: (value: string) => { aptOutputs[aptConsoleTab.value] = value } })
const aptTermExpanded = computed({ get: () => aptExpanded[aptConsoleTab.value], set: (value: boolean) => { aptExpanded[aptConsoleTab.value] = value } })
const isAgpExecutionTab = computed(() => props.moduleId === 'updates' && (updTab.value === 'aegis' || updTab.value === 'offline'))
const aptHistory = ref<string[]>([])
const kernList = ref<any>(null)
const kernTermOutput = ref('')
const aptRepos = ref<any[]>([])
const newRepo = reactive({ uri: '', suite: 'trixie', components: 'main', signed_by: '/usr/share/keyrings/debian-archive-keyring.gpg' })

const filteredTxLogs = computed(() => {
  const list = txLogs.value.length ? txLogs.value : (data.value?.tx_logs || [])
  return list.filter((entry: any) => {
    const lvl = (entry?.level || 'INFO').toUpperCase()
    if (conLevel.value !== 'ALL' && lvl !== conLevel.value) return false
    if (conSearch.value.trim()) {
      const q = conSearch.value.trim().toLowerCase()
      const hay = `${entry?.phase || ''} ${entry?.message || ''} ${lvl}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})

const updTabs = computed(() => [
  { id: 'overview', label: t('vw_system.upd_tab_overview') },
  { id: 'aegis', label: t('vw_system.upd_tab_aegis') },
  { id: 'notes', label: t('vw_system.upd_tab_notes') },
  { id: 'debian', label: t('vw_system.upd_tab_debian') },
  { id: 'security', label: t('vw_system.upd_tab_security') },
  { id: 'avi', label: t('vw_system.avi_title') },
  { id: 'kernel', label: t('vw_system.upd_tab_kernel') },
  { id: 'repos', label: t('vw_system.upd_tab_repos') },
  { id: 'plan', label: t('vw_system.upd_tab_plan') },
  { id: 'schedule', label: t('vw_system.upd_tab_schedule') },
  { id: 'history', label: t('vw_system.upd_tab_history') },
  { id: 'offline', label: t('vw_system.upd_tab_offline') },
  { id: 'recovery', label: t('vw_system.upd_tab_recovery') },
  { id: 'diagnostics', label: t('vw_system.upd_tab_diagnostics') },
])

const noteCategories = computed(() => [
  { key: 'new_features', label: t('vw_system.upd_rn_new') },
  { key: 'improvements', label: t('vw_system.upd_rn_imp') },
  { key: 'bug_fixes', label: t('vw_system.upd_rn_fix') },
  { key: 'security_fixes', label: t('vw_system.upd_rn_sec') },
  { key: 'performance_improvements', label: t('vw_system.upd_rn_perf') },
  { key: 'protocol_changes', label: t('vw_system.upd_rn_proto') },
  { key: 'compatibility_changes', label: t('vw_system.upd_rn_compat') },
  { key: 'deprecated_features', label: t('vw_system.upd_rn_dep') },
  { key: 'breaking_changes', label: t('vw_system.upd_rn_break') },
  { key: 'migration_requirements', label: t('vw_system.upd_rn_mig') },
  { key: 'known_issues', label: t('vw_system.upd_rn_known') },
  { key: 'reboot_requirements', label: t('vw_system.upd_rn_reboot') },
])

function fmtBytes(b: number) {
  if (!b || b <= 0) return '0 B'
  if (b < 1024) return `${b} B`
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KiB`
  return `${(b / 1048576).toFixed(2)} MiB`
}

let updPollInFlight = false
let updPollGeneration = 0
function startUpdPoll(waitForWorker = false) {
  if (updTimer !== null) return
  const generation = ++updPollGeneration
  const startDeadline = waitForWorker ? Date.now() + 30000 : 0
  const previousTx = data.value?.progress?.tx_id
  updTimer = window.setInterval(async () => {
    if (updPollInFlight) return
    updPollInFlight = true
    try {
      const st = await apiPoll('/api/v1/updates/status')
      if (generation !== updPollGeneration) return
      updReconnecting.value = false
      if (!isUpdateModule.value) { stopUpdPoll(); return }
      data.value = st
      txLogs.value = st?.tx_logs || []
      if (conAutoScroll.value && consoleBodyRef.value) {
        consoleBodyRef.value.scrollTop = consoleBodyRef.value.scrollHeight
      }
      if (!st?.progress?.active && !st?.lock_present) {
        if (st?.progress?.tx_id === previousTx && Date.now() < startDeadline) return
        if (waitForWorker && st?.progress?.tx_id === previousTx) {
          notify(t('vw_system.upd_worker_unconfirmed'), 'err')
        }
        // A tab may still be executing the pre-upgrade JavaScript after service restart.
        // Reload only once the worker has released its lock; keep the current update tab.
        const loaded = document.querySelector<HTMLMetaElement>('meta[name="aegis-build-version"]')?.content
        const served = st?.version_reconciliation?.frontend_build_version
        const running = st?.version_reconciliation?.running_app_version
        if (loaded && served && served !== loaded && running === served) {
          const url = new URL(window.location.href)
          if (url.searchParams.get('ui') !== served) {
            try { sessionStorage.setItem('aegis_upd_tab', updTab.value) } catch {}
            url.searchParams.set('ui', served)
            window.location.replace(url.href)
          }
        }
        stopUpdPoll()
        updBusy.value = false
      }
    } catch {
      if (generation === updPollGeneration) updReconnecting.value = true
    } finally { updPollInFlight = false }
  }, 1500)
}

function stopUpdPoll() {
  ++updPollGeneration
  if (updTimer !== null) {
    clearInterval(updTimer)
    updTimer = null
  }
}

async function runQuantumTest() {
  try {
    quantumTest.value = await api('/api/v1/quantum/test', 'POST', {})
    notify(quantumTest.value?.ok ? t('vw_system.quantum_test_ok') : t('vw_system.quantum_test_fail'), quantumTest.value?.ok ? 'ok' : 'err')
  } catch (e: any) { notify(e.message, 'err') }
}

async function downloadEncryptedBackup() {
  if (!backupPw.value || backupPw.value.length < 8) {
    notify(t('vw_system.backup_pw_min'), 'err')
    return
  }
  try {
    const res = await fetch('/api/v1/configuration/backup/encrypted', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken.value },
      body: JSON.stringify({ password: backupPw.value }),
    })
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }))
      throw new Error(err.error || res.statusText)
    }
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'aegis-backup.aegbackup'
    a.click()
    URL.revokeObjectURL(url)
    notify(t('vw_system.backup_downloaded'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

function onRestoreFile(ev: Event) {
  const inp = ev.target as HTMLInputElement
  restoreFile.value = inp.files?.[0] || null
}

async function uploadEncryptedRestore() {
  if (!restoreFile.value) { notify(t('vw_system.restore_select_file'), 'err'); return }
  if (!restorePw.value || restorePw.value.length < 8) { notify(t('vw_system.backup_pw_min'), 'err'); return }
  try {
    const buf = new Uint8Array(await restoreFile.value.arrayBuffer())
    let hex = ''
    for (let i = 0; i < buf.length; i++) hex += buf[i].toString(16).padStart(2, '0')
    restoreOut.value = await api('/api/v1/configuration/restore', 'POST', { container_hex: hex, password: restorePw.value })
    notify(t('vw_system.restore_ok'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

const haJoin = reactive({ node_id: 'fw-02', address: '172.31.255.2:8095', invite_token: '', is_witness: false })
const haVip = reactive({ id: '', interface: '', address: '', vrid: 51, zone: 'lan' })
const haInviteToken = ref('')
const haPkgs = ref<any[]>([])
const haBusy = ref(false)
async function loadHaPkgs() {
  try {
    const r = await api('/api/v1/services/apt')
    const all = r.data?.packages || r.packages || []
    haPkgs.value = all.filter((p: any) => ['keepalived', 'conntrackd'].includes(p.package))
  } catch { haPkgs.value = [] }
}
async function haPkgOp(action: 'install' | 'remove', pkg: string) {
  haBusy.value = true
  try {
    await api('/api/v1/services/apt', 'POST', { action, package: pkg })
    await loadHaPkgs()
    await load()
    notify(`${pkg}: ${action} OK`, 'ok')
  } catch (e: any) { notify(e.message, 'err') }
  finally { haBusy.value = false }
}
async function haDaemonCtl(action: 'start' | 'restart' | 'stop') {
  haBusy.value = true
  try {
    const r = await api('/api/v1/services/control', 'POST', { unit: 'aegis-clusterd', action })
    await load()
    notify(`aegis-clusterd: ${r.state || action}`, 'ok')
  } catch (e: any) { notify(e.message, 'err') }
  finally { haBusy.value = false }
}

async function clusterAction(act: 'init' | 'sync' | 'failover' | 'invite' | 'join' | 'vip' | 'approve' | 'revoke' | 'maint', nodeId?: string, enabled?: boolean) {
  try {
    if (act === 'init') await api('/api/v1/cluster/init', 'POST', { cluster_id: clusterName.value, node_id: 'fw-01', address: '172.31.255.1:8095' })
    else if (act === 'sync') await api('/api/v1/cluster/sync', 'POST', {})
    else if (act === 'failover') await api('/api/v1/cluster/failover', 'POST', { target_node_id: nodeId || haJoin.node_id, reason: 'manual_admin_failover' })
    else if (act === 'invite') {
      const r = await api('/api/v1/cluster/invite', 'POST', {})
      haInviteToken.value = r.invite_token || ''
      haJoin.invite_token = haInviteToken.value
    }
    else if (act === 'join') await api('/api/v1/cluster/join', 'POST', { ...haJoin })
    else if (act === 'vip') await api('/api/v1/cluster/vips', 'POST', { ...haVip })
    else if (act === 'approve') await api('/api/v1/cluster/approve', 'POST', { node_id: nodeId })
    else if (act === 'revoke') await api('/api/v1/cluster/revoke', 'POST', { node_id: nodeId })
    else if (act === 'maint') await api('/api/v1/cluster/maintenance', 'POST', { node_id: nodeId, enabled: enabled ?? true })
    notify(t('vw_system.cluster_action_ok', { action: act }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

const metaMap = computed<Record<string, { title: string; sub: string; endpoint: string }>>(() => ({
  sysinfo: { title: t('vw_system.mod_sysinfo_title'), sub: t('vw_system.mod_sysinfo_sub'), endpoint: '/api/v1/system/status' },
  users: { title: t('vw_system.mod_users_title'), sub: t('vw_system.mod_users_sub'), endpoint: '/api/v1/users' },
  certificates: { title: t('vw_system.mod_certificates_title'), sub: t('vw_system.mod_certificates_sub'), endpoint: '/api/v1/system/certificates' },
  backup: { title: t('vw_system.mod_backup_title'), sub: t('vw_system.mod_backup_sub'), endpoint: '/api/v1/configuration/backup' },
  updates: { title: t('vw_system.mod_updates_title'), sub: t('vw_system.mod_updates_sub'), endpoint: '/api/v1/system/updates' },
  'debian-packages': { title: t('vw_system.upd_tab_debian'), sub: t('vw_system.mod_updates_sub'), endpoint: '/api/v1/system/updates' },
  'security-updates': { title: t('vw_system.upd_tab_security'), sub: t('vw_system.mod_updates_sub'), endpoint: '/api/v1/system/updates' },
  'kernel-management': { title: t('vw_system.upd_tab_kernel'), sub: t('vw_system.mod_updates_sub'), endpoint: '/api/v1/system/updates' },
  'software-repos': { title: t('vw_system.upd_tab_repos'), sub: t('vw_system.mod_updates_sub'), endpoint: '/api/v1/system/updates' },
  'vulnerability-intel': { title: t('vw_system.avi_title'), sub: t('vw_system.avi_description'), endpoint: '/api/v1/system/updates' },
  'update-history': { title: t('vw_system.upd_tab_history'), sub: t('vw_system.mod_updates_sub'), endpoint: '/api/v1/system/updates' },
  protocols: { title: t('vw_system.mod_protocols_title'), sub: t('vw_system.mod_protocols_sub'), endpoint: '/api/v1/protocols' },
  quantum: { title: t('vw_system.mod_quantum_title'), sub: t('vw_system.mod_quantum_sub'), endpoint: '/api/v1/quantum' },
  ha: { title: t('vw_system.mod_ha_title'), sub: t('vw_system.mod_ha_sub'), endpoint: '/api/v1/cluster/status' },
  agl: { title: t('vw_system.mod_agl_title'), sub: t('vw_system.mod_agl_sub'), endpoint: '/api/v1/protocols' },
  soc: { title: t('vw_system.mod_soc_title'), sub: t('vw_system.mod_soc_sub'), endpoint: '/api/v1/soc' },
  threatintel: { title: t('vw_system.mod_threatintel_title'), sub: t('vw_system.mod_threatintel_sub'), endpoint: '/api/v1/threat-intel' },
  audit: { title: t('vw_system.mod_audit_title'), sub: t('vw_system.mod_audit_sub'), endpoint: '/api/v1/audit' },
  migration: { title: t('vw_system.mod_migration_title'), sub: t('vw_system.mod_migration_sub'), endpoint: '/api/v1/protocols' },
}))

const meta = computed(() => metaMap.value[props.moduleId] || metaMap.value.sysinfo)

async function load() {
  loading.value = true; data.value = null
  try {
    data.value = await api(meta.value.endpoint)
    if (props.moduleId === 'ha') { await loadHaPkgs() }
    if (isUpdateModule.value && data.value?.config) {
      Object.assign(updSettings, {
        provider: data.value.config.provider || updSettings.provider,
        github_repo: data.value.config.github_repo || updSettings.github_repo,
        server_url: data.value.config.server_url || updSettings.server_url,
        channel: data.value.config.channel || updSettings.channel,
        automatic_check: data.value.config.automatic_check !== false,
        check_interval_minutes: data.value.config.check_interval_minutes || 1440,
        automatic_download: data.value.config.automatic_download !== false,
        verify_tls: data.value.config.verify_tls !== false,
        rollback_enabled: data.value.config.rollback_enabled !== false,
      })
      if (data.value?.progress?.active) startUpdPoll()
      if (data.value?.state === 'AVAILABLE' || data.value?.target_version) {
        apiPoll('/api/v1/updates/release-notes').then(r => { updNotes.value = r }).catch(() => {})
        apiPoll('/api/v1/updates/impact').then(r => { updImpact.value = r }).catch(() => {})
      }
    }
  }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function createUser() {
  try {
    await api('/api/v1/users', 'POST', { ...userForm })
    notify(t('vw_system.user_created'), 'ok'); userForm.username = ''; userForm.password = ''; await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function checkUpdates() {
  updBusy.value = true
  try {
    updResult.value = await api('/api/v1/updates/check', 'POST', {})
    updNotes.value = await api('/api/v1/updates/release-notes').catch(() => null)
    updImpact.value = await api('/api/v1/updates/impact').catch(() => null)
    notify(updResult.value.update_available ? t('vw_system.update_available_msg') : t('vw_system.system_up_to_date'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
  finally {
    await load().catch(() => {})
    updBusy.value = false
  }
}

function copyTxLogs() {
  const txt = filteredTxLogs.value.map((l: any) => `[${new Date((l.ts || 0) * 1000).toISOString()}] [${l.level}] [${l.phase}] ${l.message}`).join('\n')
  navigator.clipboard?.writeText(txt).then(() => notify('OK', 'ok')).catch(() => {})
}

function exportTxLogs() {
  const txt = filteredTxLogs.value.map((l: any) => `[${new Date((l.ts || 0) * 1000).toISOString()}] [${l.level}] [${l.phase}] ${l.message}`).join('\n')
  const blob = new Blob([txt], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `aegis-update-${data.value?.progress?.tx_id || 'tx'}.log`
  a.click()
  URL.revokeObjectURL(url)
}

function pkgData(result: any) { return result?.data ?? result }

async function loadAptUpgradable() {
  try {
    const [r, inv] = await Promise.all([
      api('/api/v1/system/apt/upgradable'),
      api('/api/v1/system/apt/inventory').catch(() => null),
    ])
    aptUpgradable.value = pkgData(r)?.upgradable || []
    aptInventory.value = pkgData(inv)?.packages || []
  } catch (e: any) { notify(e.message, 'err') }
}

function copyTermText(val: string) {
  if (!val) return
  navigator.clipboard?.writeText(val).then(() => notify('OK', 'ok')).catch(() => {})
}

async function refreshApt() {
  const owner = aptConsoleTab.value
  updBusy.value = true
  aptOutputs[owner] = `[${new Date().toLocaleTimeString()}] $ apt-get update\n`
  try {
    const r = await api('/api/v1/system/apt/refresh', 'POST', { mode: owner === 'security' ? 'security' : 'standard' })
    const out = pkgData(r)?.output || 'APT package index refreshed.'
    aptOutputs[owner] += out
    await loadAptUpgradable()
    notify('OK', 'ok')
  } catch (e: any) {
    aptOutputs[owner] += `ERROR: ${e.message}`
    notify(e.message, 'err')
  }
  finally { updBusy.value = false }
}

async function searchApt() {
  if (!aptSearchQ.value.trim()) return
  try {
    const r = await api(`/api/v1/system/apt/search?q=${encodeURIComponent(aptSearchQ.value.trim())}`)
    aptSearchRes.value = pkgData(r)?.results || []
  } catch (e: any) { notify(e.message, 'err') }
}

async function toggleHold(pkg: string, hold: boolean) {
  try {
    await api('/api/v1/system/apt/hold', 'POST', { package: pkg, hold })
    await loadAptUpgradable()
    notify('OK', 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function simulateApt(mode: string) {
  const owner = aptConsoleTab.value
  updBusy.value = true
  aptOutputs[owner] = `[${new Date().toLocaleTimeString()}] $ apt-get -s ${mode === 'full' ? 'full-upgrade' : 'upgrade'} (${mode})\n`
  try {
    const r = await api('/api/v1/system/apt/simulate', 'POST', { mode })
    aptOutputs[owner] += pkgData(r)?.output || ''
  } catch (e: any) {
    aptOutputs[owner] += `ERROR: ${e.message}`
    notify(e.message, 'err')
  }
  finally { updBusy.value = false }
}

async function runAptUpgrade(mode: string, download_only = false) {
  const owner = aptConsoleTab.value
  updBusy.value = true
  aptOutputs[owner] = `[${new Date().toLocaleTimeString()}] $ apt-get ${download_only ? '-d ' : ''}upgrade (${mode})\n`
  try {
    const r = await api('/api/v1/system/apt/upgrade', 'POST', { mode, download_only })
    aptOutputs[owner] += pkgData(r)?.output || 'OK'
    await loadAptUpgradable()
    notify('OK', 'ok')
  } catch (e: any) {
    aptOutputs[owner] += `ERROR: ${e.message}`
    notify(e.message, 'err')
  }
  finally { updBusy.value = false }
}

async function loadKernels() {
  try { kernList.value = pkgData(await api('/api/v1/system/kernel/list')) } catch (e: any) { notify(e.message, 'err') }
}

async function installKernel(pkg: string) {
  updBusy.value = true
  kernTermOutput.value = `[${new Date().toLocaleTimeString()}] $ apt-get install -y ${pkg}\n`
  try {
    const r = await api('/api/v1/system/kernel/install', 'POST', { kernel_version: pkg })
    kernTermOutput.value += pkgData(r)?.output || `Kernel ${pkg} installed.`
    await loadKernels()
    notify('OK', 'ok')
  } catch (e: any) {
    kernTermOutput.value += `ERROR: ${e.message}`
    notify(e.message, 'err')
  }
  finally { updBusy.value = false }
}

async function removeKernel(pkg: string) {
  updBusy.value = true
  kernTermOutput.value = `[${new Date().toLocaleTimeString()}] $ apt-get remove -y ${pkg}\n`
  try {
    const r = await api('/api/v1/system/kernel/remove', 'POST', { kernel_version: pkg })
    kernTermOutput.value += pkgData(r)?.output || `Kernel ${pkg} removed.`
    await loadKernels()
    notify('OK', 'ok')
  } catch (e: any) {
    kernTermOutput.value += `ERROR: ${e.message}`
    notify(e.message, 'err')
  }
  finally { updBusy.value = false }
}

async function loadRepos() {
  try {
    const r = await api('/api/v1/system/repos')
    aptRepos.value = pkgData(r)?.repositories || []
  } catch (e: any) { notify(e.message, 'err') }
}

async function toggleRepo(file: string, enabled: boolean) {
  try {
    await api('/api/v1/system/repos/toggle', 'POST', { file, enabled })
    await loadRepos()
    notify('OK', 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function addRepo() {
  try {
    await api('/api/v1/system/repos/add', 'POST', { ...newRepo })
    await loadRepos()
    notify('OK', 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function downloadUpdate() {
  updBusy.value = true
  conExpanded.value = true
  try {
    await api('/api/v1/updates/download', 'POST', {})
    notify(t('vw_system.upd_downloaded_ok'), 'ok')
    startUpdPoll(true)
  } catch (e: any) {
    updBusy.value = false
    notify(e.message, 'err')
  }
}

async function openConfirmModal() {
  showConfirm.value = true
  impactLoading.value = true
  try {
    if (!updNotes.value) updNotes.value = await api('/api/v1/updates/release-notes').catch(() => null)
    if (!updImpact.value) updImpact.value = await api('/api/v1/updates/impact').catch(() => null)
    if (!updImpact.value) {
      updImpact.value = {
        target_version: data.value?.target_version || updResult.value?.latest_version || '',
        requires_reboot: !!data.value?.reboot_required,
        affected_components: ['aegis', 'aegis-fw-agent', 'aegis-pkg', 'aegis-updater'],
        services_restarted: ['aegis-web', 'aegis-fw-agent', 'aegis-pkg'],
      }
    }
  } catch {}
  finally { impactLoading.value = false }
}

async function installUpdate() {
  if (impactLoading.value || updBusy.value || data.value?.lock_present) return
  showConfirm.value = false
  updBusy.value = true
  conExpanded.value = true
  try {
    await api('/api/v1/updates/install', 'POST', { confirm: true })
    notify(t('vw_system.upd_install_started'), 'ok')
    startUpdPoll(true)
  } catch (e: any) {
    updBusy.value = false
    notify(e.message, 'err')
  }
}

async function cancelUpdate() {
  try {
    await api('/api/v1/updates/cancel', 'POST', {})
    notify(t('vw_system.upd_cancel_requested'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function scheduleInstall() {
  try {
    await api('/api/v1/updates/schedule', 'POST', { scheduled_at: schedTime.value || '03:00' })
    showConfirm.value = false
    notify(t('vw_system.upd_settings_saved'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function saveUpdateSettings() {
  try {
    await api('/api/v1/updates/settings', 'POST', { ...updSettings })
    notify(t('vw_system.upd_settings_saved'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function onChannelChange(event: Event) {
  const select = event.target as HTMLSelectElement
  const requested = select.value
  if (channelChangeDisabled.value || !channelOptions.value.includes(requested) || requested === activeUpdateChannel.value) {
    select.value = activeUpdateChannel.value
    return
  }
  await setChannel(requested)
  select.value = activeUpdateChannel.value
}

async function setChannel(ch: string) {
  if (channelChangeDisabled.value || !channelOptions.value.includes(ch) || ch === activeUpdateChannel.value) return
  updBusy.value = true
  try {
    await api('/api/v1/updates/channel', 'POST', { channel: ch })
    updSettings.channel = ch
    updResult.value = null
    updNotes.value = null
    updImpact.value = null
    notify(t('vw_system.upd_channel_set', { channel: ch }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
  finally { updBusy.value = false }
}

async function runUpdateDiag() {
  try { updDiag.value = await api('/api/v1/updates/diagnostics') }
  catch (e: any) { notify(e.message, 'err') }
}

async function rollbackUpdate() {
  try {
    await api('/api/v1/updates/rollback', 'POST', {})
    notify(t('vw_system.upd_rollback_ok'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

function onOfflineAgpFile(ev: Event) {
  const inp = ev.target as HTMLInputElement
  offlineAgpFile.value = inp.files?.[0] || null
}

async function uploadOfflineAgp() {
  if (!offlineAgpFile.value) { notify(t('vw_system.upd_select_agp'), 'err'); return }
  updBusy.value = true
  conExpanded.value = true
  try {
    const res = await fetch('/api/v1/updates/offline', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-CSRF-Token': csrfToken.value,
      },
      body: offlineAgpFile.value,
    })
    const out = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error(out.error || res.statusText)
    notify(t('vw_system.upd_offline_ok'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
  finally { updBusy.value = false }
}

async function checkAgl() {
  try { aglOut.value = await api('/api/v1/agl/check', 'POST', { source: aglCode.value }) }
  catch (e: any) { notify(e.message, 'err') }
}

async function runMigration() {
  try { migOut.value = await api('/api/v1/migration/analyze', 'POST', { format: migFormat.value, content: migRaw.value }) }
  catch (e: any) { notify(e.message, 'err') }
}

async function addTi() {
  try {
    await api('/api/v1/threat-intel/indicators', 'POST', { ...tiForm })
    notify(t('vw_system.indicator_added'), 'ok'); tiForm.value = ''; await load()
  } catch (e: any) { notify(e.message, 'err') }
}

const filteredAudit = computed(() => {
  const q = auditQ.value.trim().toLowerCase()
  return (data.value?.events || data.value?.entries || []).filter((e: any) => !q || JSON.stringify(e).toLowerCase().includes(q)).slice(0, 120)
})

watch(() => props.moduleId, mod => {
  stopUpdPoll()
  updResult.value = null
  if (mod in UPD_MODULE_TABS) {
    updTab.value = UPD_MODULE_TABS[mod]
  }
  void load()
})
watch(updTab, tab => {
  if (!isAgpExecutionTab.value) conFullscreen.value = false
  if (!isUpdateModule.value) return
  if (tab === 'debian' || tab === 'security') void loadAptUpgradable()
  if (tab === 'avi') void loadAvi()
  if (tab === 'kernel') void loadKernels()
  if (tab === 'repos') void loadRepos()
  if (tab === 'notes') void apiPoll('/api/v1/updates/release-notes').then(r => { updNotes.value = r }).catch(e => notify(e.message, 'err'))
})
onMounted(() => {
  if (props.moduleId in UPD_MODULE_TABS && props.moduleId !== 'updates') {
    updTab.value = UPD_MODULE_TABS[props.moduleId]
  }
  try { const tab = sessionStorage.getItem('aegis_upd_tab'); if (tab) { updTab.value = tab; sessionStorage.removeItem('aegis_upd_tab') } } catch {}
  load()
})
onUnmounted(stopUpdPoll)
</script>
<template>
  <div>
    <PageHeader :title="meta.title" :subtitle="meta.sub" :status-label="t('vw_system.on_premises')" status-tone="ok" :loading="loading" @refresh="load" />

    <!-- SYSINFO -->
    <div v-if="moduleId === 'sysinfo'" class="grid g-3">
      <MetricCard :label="t('vw_system.installed_version')" :value="data?.version || t('vw_system.na')" icon="award" tone="ok" />
      <MetricCard :label="t('vw_system.uptime')" :value="fmtDuration(data?.uptime_secs)" icon="activity" tone="accent" />
      <MetricCard :label="t('vw_system.mode')" :value="t('vw_system.on_premises')" :hint="t('vw_system.zero_cloud')" icon="shield" tone="ok" />
    </div>

    <!-- USERS -->
    <div v-else-if="moduleId === 'users'">
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_system.create_user_title') }}</h2></div>
        <div class="form-grid">
          <div class="field"><label>{{ t('vw_system.username') }}</label><input v-model="userForm.username" class="input" /></div>
          <div class="field"><label>{{ t('vw_system.password_min') }}</label><input v-model="userForm.password" type="password" class="input" /></div>
          <div class="field"><label>{{ t('vw_system.role_rbac') }}</label><select v-model="userForm.role" class="select"><option value="admin">{{ t('vw_system.role_admin') }}</option><option value="operator">{{ t('vw_system.role_operator') }}</option><option value="auditor">{{ t('vw_system.role_auditor') }}</option></select></div>
        </div>
        <div class="mt-2"><button class="btn btn-primary" @click="createUser">{{ t('vw_system.create_user_btn') }}</button></div>
      </div>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_system.registered_accounts') }}</h2></div>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_system.username') }}</th><th>{{ t('vw_system.col_role') }}</th></tr></thead><tbody>
          <tr v-for="u in data?.users || []" :key="u.username"><td><strong>{{ u.username }}</strong></td><td><StatusPill :label="u.role" tone="info" /></td></tr>
        </tbody></table></div>
      </div>
    </div>

    <!-- CERTIFICATES -->
    <div v-else-if="moduleId === 'certificates'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_system.cert_https_title') }}</h2><StatusPill label="TLS 1.3" tone="ok" /></div>
      <div class="notice warn mb-2">
        <strong>{{ t('vw_system.cert_warn_title') }}</strong> {{ t('vw_system.cert_warn_body') }}
      </div>
      <div class="tbl-wrap"><table class="tbl"><tbody>
        <tr><td>Subject / CN</td><td class="mono">{{ data?.subject || '10.120.1.104' }}</td></tr>
        <tr><td>SANs</td><td class="mono">{{ Array.isArray(data?.sans) ? data.sans.join(', ') : (data?.sans || 'IP:10.120.1.104') }}</td></tr>
        <tr><td>{{ t('vw_system.col_status') }}</td><td><StatusPill :label="data?.exists ? t('vw_system.cert_present') : t('vw_system.cert_selfsigned')" tone="info" /></td></tr>
      </tbody></table></div>
    </div>

    <!-- UPDATES (AGP) -->
    <div v-else-if="isUpdateModule" class="card">
      <template v-if="moduleId === 'updates'">
      <TabBar v-model="updTab" :tabs="updTabs" />

      <div v-if="updTab === 'aegis'" class="card-hdr mt-2" data-update-actions="agp">
        <h2 class="card-title">{{ t('vw_system.updates_title') }}</h2>
        <div class="flex" style="gap:6px">
          <button class="btn btn-sec" :disabled="updBusy" @click="checkUpdates">{{ t('vw_system.check_updates_btn') }}</button>
          <button
            class="btn btn-primary"
            :disabled="updBusy || !(updResult?.update_available || data?.state === 'AVAILABLE') || data?.progress?.active"
            :title="!(updResult?.update_available || data?.state === 'AVAILABLE') ? t('vw_system.upd_install_disabled_reason') : ''"
            @click="openConfirmModal"
          >{{ t('vw_system.upd_install_btn') }}</button>
        </div>
      </div>

      <!-- REAL-TIME PROGRESS PANEL -->
      <div v-if="isAgpExecutionTab && (data?.progress?.active || ['failed', 'rolled_back', 'cancelled'].includes(progressPhase))" data-update-progress="agp" class="card mb-2" style="border-left:4px solid var(--im-accent)">
        <div class="card-hdr">
          <h3 class="card-title">{{ t('vw_system.upd_prog_title') }} — v{{ data?.progress?.target_version || data?.target_version }}</h3>
          <StatusPill :label="`${data?.progress?.progress_pct ?? 0}%`" :tone="progressPhase === 'failed' ? 'err' : data?.progress?.active ? 'info' : 'ok'" />
        </div>
        <div v-if="updReconnecting" class="notice warn mb-2">{{ t('vw_system.upd_prog_reconnecting') }}</div>
        <div style="background:var(--im-bg-muted,#e2e8f0);height:10px;border-radius:6px;overflow:hidden;margin-bottom:10px">
          <div :style="{ width: `${data?.progress?.progress_pct ?? 0}%`, height: '100%', background: progressPhase === 'failed' ? 'var(--im-err)' : 'var(--im-accent)', transition: 'width .3s ease' }"></div>
        </div>
        <div class="grid g-3 mb-2" style="font-size:12px">
          <div><strong>{{ t('vw_system.upd_prog_stage') }}:</strong> <span class="mono">{{ t(`vw_system.upd_st_${progressPhase || 'checking_compatibility'}`) }}</span></div>
          <div><strong>{{ t('vw_system.upd_prog_bytes') }}:</strong> <span class="mono">{{ fmtBytes(data?.progress?.bytes_downloaded) }} / {{ fmtBytes(data?.progress?.bytes_total) }}</span></div>
          <div><strong>{{ t('vw_system.upd_speed') }}:</strong> <span class="mono">{{ fmtBytes(data?.progress?.speed_bps || 0) }}/s</span> <span v-if="data?.progress?.eta_secs !== null && data?.progress?.eta_secs !== undefined" class="mono">({{ t('vw_system.upd_eta') }} {{ data.progress.eta_secs }}s)</span></div>
        </div>
        <div v-if="data?.progress?.error_details" class="notice err mb-2">{{ data.progress.error_details }}</div>
      </div>

      <!-- MACOS DARK GRAPHITE LIVE UPDATE CONSOLE -->
      <div v-if="isAgpExecutionTab && (filteredTxLogs.length || (data?.tx_logs || []).length || data?.progress?.active)" data-console="agp" class="mb-2" :style="conFullscreen ? 'position:fixed;inset:16px;z-index:1100;display:flex;flex-direction:column;border-radius:10px;overflow:hidden;box-shadow:0 24px 60px rgba(0,0,0,0.6)' : 'border-radius:10px;overflow:hidden;border:1px solid #30343c'">
        <div style="background:#1c1e22;color:#e5e7eb;padding:8px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;border-bottom:1px solid #2d3139">
          <div class="flex" style="align-items:center;gap:8px">
            <span style="width:10px;height:10px;border-radius:50%;background:#ef4444;display:inline-block"></span>
            <span style="width:10px;height:10px;border-radius:50%;background:#f59e0b;display:inline-block"></span>
            <span style="width:10px;height:10px;border-radius:50%;background:#22c55e;display:inline-block"></span>
            <span class="mono" style="font-size:12px;font-weight:600;margin-left:4px">{{ t('vw_system.upd_con_title') }}</span>
            <span class="mono" style="font-size:11px;color:#9ca3af">{{ data?.progress?.tx_id || 'idle' }}</span>
            <StatusPill v-if="updReconnecting" :label="t('vw_system.upd_reconnecting')" tone="warn" />
            <button v-if="data?.progress?.active && (data?.progress?.stage_index || 0) <= 4" class="btn btn-sm" style="background:#7f1d1d;color:#fecaca;border:1px solid #991b1b" @click="cancelUpdate">{{ t('vw_system.upd_cancel_btn') }}</button>
          </div>
          <div class="flex" style="gap:6px;align-items:center;flex-wrap:wrap">
            <input v-model="conSearch" :placeholder="t('vw_system.upd_con_search')" style="background:#262930;border:1px solid #3b404a;color:#e5e7eb;padding:3px 8px;border-radius:6px;font-size:11px;width:140px" />
            <select v-model="conLevel" style="background:#262930;border:1px solid #3b404a;color:#e5e7eb;padding:3px 6px;border-radius:6px;font-size:11px">
              <option value="ALL">ALL</option>
              <option value="INFO">INFO</option>
              <option value="SUCCESS">SUCCESS</option>
              <option value="WARNING">WARNING</option>
              <option value="ERROR">ERROR</option>
            </select>
            <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="conAutoScroll = !conAutoScroll">{{ conAutoScroll ? t('vw_system.upd_con_pause') : t('vw_system.upd_con_autoscroll') }}</button>
            <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="copyTxLogs">{{ t('vw_system.upd_con_copy') }}</button>
            <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="exportTxLogs">{{ t('vw_system.upd_con_export') }}</button>
            <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="conExpanded = !conExpanded">{{ conExpanded ? t('vw_system.upd_con_collapse') : t('vw_system.upd_con_expand') }}</button>
            <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="conFullscreen = !conFullscreen">{{ t('vw_system.upd_con_fullscreen') }}</button>
          </div>
        </div>
        <div ref="consoleBodyRef" class="mono" :style="{ background: '#141619', color: '#d1d5db', padding: '10px 12px', fontSize: '12px', lineHeight: '1.5', overflow: 'auto', height: conFullscreen ? '100%' : conExpanded ? '340px' : '160px' }">
          <div v-for="(entry, i) in filteredTxLogs" :key="i" style="white-space:pre-wrap;word-break:break-word">
            <span style="color:#6b7280">[{{ new Date((entry.ts || 0) * 1000).toLocaleTimeString() }}]</span>
            <span :style="{ color: entry.level === 'ERROR' ? '#f87171' : entry.level === 'WARNING' ? '#fbbf24' : entry.level === 'SUCCESS' ? '#4ade80' : '#60a5fa', fontWeight: 600 }"> [{{ entry.level }}]</span>
            <span style="color:#a78bfa"> [{{ entry.phase }}]</span>
            <span> {{ entry.message }}</span>
          </div>
        </div>
      </div>

      </template>

      <div v-if="updTab === 'overview'">
        <div class="grid g-4 mb-2">
          <MetricCard :label="t('vw_system.current_version')" :value="data?.installed_version || ''" icon="award" tone="ok" />
          <MetricCard :label="t('vw_system.upd_latest_ver')" :value="updResult?.latest_version || data?.target_version || data?.installed_version || ''" icon="download" :tone="updResult?.update_available || data?.state === 'AVAILABLE' ? 'info' : 'ok'" />
          <MetricCard :label="t('vw_system.channel')" :value="data?.config?.channel || 'stable'" icon="layers" tone="info" />
          <MetricCard :label="t('vw_system.signature')" :value="t('vw_system.upd_sig_ed25519_only')" :hint="data?.state || 'IDLE'" icon="lock" tone="ok" />
        </div>
        <div v-if="data?.check_meta?.repository_error" class="notice warn mb-2">{{ data.check_meta.repository_error }}</div>
        <div v-else-if="data?.state === 'AVAILABLE'" class="notice info mb-2">
          <strong>{{ t('vw_system.update_available_lbl') }}</strong> {{ data?.target_version }}
        </div>
        <div v-else-if="data?.state === 'IDLE' || data?.state === 'COMPLETED'" class="notice ok mb-2">
          <strong>{{ t('vw_system.system_updated_lbl') }}</strong> {{ data?.installed_version }}
        </div>
        <div v-else class="notice warn mb-2">{{ data?.last_state?.detail || data?.state || t('vw_system.na') }}</div>

        <h3 class="card-title mb-2" style="font-size:14px">{{ t('vw_system.upd_ver_reconcile') }}</h3>
        <div class="tbl-wrap mb-2"><table class="tbl"><tbody>
          <tr><td><strong>{{ t('vw_system.upd_app_ver') }}</strong></td><td class="mono">{{ data?.version_reconciliation?.running_app_version }}</td><td><strong>{{ t('vw_system.upd_pkg_ver') }}</strong></td><td class="mono">{{ data?.version_reconciliation?.installed_package_version }}</td></tr>
          <tr><td><strong>{{ t('vw_system.upd_fe_ver') }}</strong></td><td class="mono">{{ data?.version_reconciliation?.frontend_build_version }}</td><td><strong>{{ t('vw_system.upd_agent_ver') }}</strong></td><td class="mono">{{ data?.version_reconciliation?.updater_agent_version }}</td></tr>
          <tr><td><strong>{{ t('vw_system.upd_commit') }}</strong></td><td class="mono">{{ data?.version_reconciliation?.git_commit }}</td><td><strong>{{ t('vw_system.upd_schema_ver') }}</strong></td><td class="mono">{{ data?.version_reconciliation?.config_schema_version }}</td></tr>
        </tbody></table></div>
        <StatusPill :label="data?.version_reconciliation?.consistent === true ? t('vw_system.upd_consistent') : t('vw_system.upd_inconsistent')" :tone="data?.version_reconciliation?.consistent === true ? 'ok' : 'warn'" />

        <div class="grid g-4 mt-2">
          <MetricCard :label="t('vw_system.upd_sig_supported')" :value="(data?.signature_policy?.supported_algorithms || ['Ed25519']).join(', ')" icon="shield" tone="muted" />
          <MetricCard :label="t('vw_system.upd_sig_required')" :value="(data?.signature_policy?.required_by_policy || ['Ed25519']).join(', ')" icon="lock" tone="info" />
          <MetricCard :label="t('vw_system.upd_sig_present')" :value="(data?.signature_policy?.present_in_release || []).join(', ') || '-'" icon="file" tone="info" />
          <MetricCard :label="t('vw_system.upd_sig_verified')" :value="(data?.signature_policy?.verified_algorithms || []).join(', ') || '-'" icon="award" :tone="(data?.signature_policy?.verified_algorithms || []).length ? 'ok' : 'muted'" />
        </div>
      </div>

      <div v-else-if="updTab === 'aegis'">
        <div class="flex mb-2" style="gap:8px;flex-wrap:wrap">
          <button class="btn btn-primary" :disabled="updBusy" @click="checkUpdates">{{ t('vw_system.check_updates_btn') }}</button>
          <button class="btn btn-sec" :disabled="updBusy || !(updResult?.update_available || data?.state === 'AVAILABLE')" @click="downloadUpdate">{{ t('vw_system.upd_download_btn') }}</button>
          <button class="btn btn-sec" :disabled="!(updResult?.update_available || data?.state === 'AVAILABLE')" @click="updTab = 'plan'">{{ t('vw_system.upd_tab_plan') }}</button>
        </div>
        <div v-if="!(updResult?.update_available || data?.state === 'AVAILABLE')" class="notice ok mb-2">{{ t('vw_system.no_pending_updates') }} — {{ t('vw_system.upd_install_disabled_reason') }}</div>
        <div v-else class="notice info mb-2">
          <strong>{{ data?.target_version || updResult?.latest_version }}</strong> ({{ data?.config?.channel }}) · {{ fmtBytes(data?.check_meta?.target_size_bytes || 0) }}
        </div>
        <div class="field mb-2" style="max-width:320px">
          <label for="aegis-update-channel">{{ t('vw_system.channel') }}</label>
          <select id="aegis-update-channel" class="select" :value="activeUpdateChannel" :disabled="channelChangeDisabled" @change="onChannelChange">
            <option v-for="ch in channelOptions" :key="ch" :value="ch">{{ ch }}</option>
          </select>
        </div>
        <div class="grid g-2">
          <div class="field"><label>{{ t('vw_system.upd_provider') }}</label><select v-model="updSettings.provider" class="input"><option value="github">GitHub</option><option value="onprem">On-Premises</option><option value="custom">HTTPS</option></select></div>
          <div class="field"><label>{{ t('vw_system.upd_github_repo') }}</label><input v-model="updSettings.github_repo" class="input mono" /></div>
          <div class="field"><label>{{ t('vw_system.upd_server_url') }}</label><input v-model="updSettings.server_url" class="input mono" /></div>
          <div class="field"><label>{{ t('vw_system.upd_interval_min') }}</label><input v-model.number="updSettings.check_interval_minutes" type="number" class="input" /></div>
        </div>
        <button class="btn btn-primary mt-2" @click="saveUpdateSettings">{{ t('vw_system.upd_save_settings') }}</button>
      </div>

      <div v-else-if="updTab === 'avi'">
        <div class="flex mb-2" style="gap:8px;align-items:center;flex-wrap:wrap">
          <strong>{{ t('vw_system.avi_title') }}</strong>
          <input v-model="aviSearch" :placeholder="t('vw_system.avi_search_ph')" class="input" style="max-width:220px" @keyup.enter="loadAvi" />
          <select v-model="aviStateFilter" class="select" style="max-width:190px" @change="loadAvi">
            <option value="ALL">ALL</option>
            <option value="AFFECTED">AFFECTED</option>
            <option value="FIX_AVAILABLE">FIX_AVAILABLE</option>
            <option value="FIXED">FIXED</option>
            <option value="NOT_AFFECTED">NOT_AFFECTED</option>
            <option value="UNDER_INVESTIGATION">UNDER_INVESTIGATION</option>
            <option value="UNKNOWN">UNKNOWN</option>
            <option value="STALE">STALE</option>
            <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
          </select>
          <button class="btn btn-sec" :disabled="aviBusy" @click="loadAvi">{{ t('vw_system.refresh_btn') }}</button>
          <button class="btn btn-sec" :disabled="aviBusy" @click="refreshAviFeed">{{ t('vw_system.avi_refresh_feed') }}</button>
          <button class="btn btn-primary" :disabled="aviBusy" @click="loadAviPlan">{{ t('vw_system.avi_plan_btn') }}</button>
        </div>
        <p>{{ t('vw_system.avi_description') }}</p>
        <div v-if="avi?.status === 'snapshot' || avi?.status === 'stale'" class="grid g-4 mb-2">
          <MetricCard :label="t('vw_system.avi_unique_cves')" :value="String(avi.unique_cves ?? 0)" icon="alert-triangle" :tone="(avi.unique_cves || 0) > 0 ? 'warn' : 'ok'" />
          <MetricCard :label="t('vw_system.avi_fix_avail')" :value="String(avi.fix_available_cves ?? 0)" icon="download" tone="info" />
          <MetricCard :label="t('vw_system.avi_kernel_cves')" :value="String(avi.kernel_cves ?? 0)" icon="cpu" :tone="(avi.kernel_cves || 0) > 0 ? 'warn' : 'ok'" />
          <MetricCard :label="t('vw_system.avi_freshness')" :value="avi.freshness || avi.status" icon="clock" :tone="avi.freshness === 'fresh' ? 'ok' : 'warn'" />
        </div>
        <div v-if="avi?.status === 'unavailable'" class="notice err">{{ t('vw_system.avi_unavailable') }} ({{ avi.reason }})</div>
        <div v-else-if="avi?.status === 'stale'" class="notice err">{{ t('vw_system.avi_stale') }}</div>
        <div v-if="avi?.origin" class="notice info mb-2">{{ avi.origin }} · {{ fmtEpoch(avi.retrieved_at) }} · {{ avi.suite }}</div>
        <div v-if="avi?.truncated" class="notice info mb-2">{{ t('vw_system.avi_truncated') }}</div>
        <div v-if="aviPlan?.plan?.length" class="card mb-2" style="padding:12px">
          <strong>{{ t('vw_system.avi_plan_title') }} ({{ aviPlan.packages_to_upgrade }})</strong>
          <div class="tbl-wrap mt-1"><table class="tbl"><tbody>
            <tr v-for="p in aviPlan.plan.slice(0, 15)" :key="p.package">
              <td class="mono">{{ p.package }}</td><td class="mono">{{ p.cve_count }}</td><td><StatusPill :label="p.reboot_likely ? 'REBOOT' : 'NO_REBOOT'" :tone="p.reboot_likely ? 'warn' : 'ok'" /></td>
            </tr>
          </tbody></table></div>
        </div>
        <div class="flex mb-2" style="gap:8px;align-items:center">
          <input v-model="aviAiQuestion" :placeholder="t('vw_system.avi_ai_ph')" class="input" @keyup.enter="askAviAi" />
          <button class="btn btn-sec" @click="askAviAi">{{ t('vw_system.avi_ai_btn') }}</button>
        </div>
        <div v-if="aviAiAnswer?.answer" class="notice info mb-2">{{ aviAiAnswer.answer }}</div>
        <div v-if="avi?.findings?.length" style="overflow:auto">
          <table class="table">
            <thead><tr><th>CVE</th><th>{{ t('vw_system.avi_package') }}</th><th>{{ t('vw_system.avi_installed') }}</th><th>{{ t('vw_system.avi_fix_version') }}</th><th>{{ t('vw_system.avi_severity') }}</th><th>{{ t('vw_system.avi_status') }}</th><th>{{ t('vw_system.avi_action') }}</th></tr></thead>
            <tbody><tr v-for="row in avi.findings" :key="row.cve + ':' + row.package">
              <td class="mono">{{ row.cve }}</td><td>{{ row.package }} ({{ row.source }})</td><td class="mono">{{ row.installed_version }}</td><td class="mono">{{ row.fixed_version || '—' }}</td><td>{{ row.severity || 'unknown' }}</td><td>{{ aviStateLabel(row.state) }}</td>
              <td><button v-if="row.state !== 'ACCEPTED_RISK' && row.state !== 'FIXED'" class="btn btn-sm btn-sec" @click="acceptAviRisk(row.cve)">{{ t('vw_system.avi_accept_btn') }}</button></td>
            </tr></tbody>
          </table>
        </div>
        <p v-else-if="avi?.status === 'snapshot'">{{ t('vw_system.avi_empty') }}</p>
      </div>

      <div v-else-if="updTab === 'debian' || updTab === 'security'">
        <div class="flex mb-2" style="gap:8px;flex-wrap:wrap">
          <button class="btn btn-primary" :disabled="updBusy" @click="refreshApt">{{ t('vw_system.apt_refresh') }}</button>
          <button class="btn btn-sec" :disabled="updBusy" @click="loadAptUpgradable">{{ t('vw_system.refresh_btn') }}</button>
          <button class="btn btn-sec" :disabled="updBusy" @click="simulateApt(updTab === 'security' ? 'security' : 'standard')">{{ updTab === 'security' ? t('vw_system.apt_sim_sec') : t('vw_system.apt_sim_std') }}</button>
          <button v-if="updTab === 'debian'" class="btn btn-sec" :disabled="updBusy" @click="simulateApt('full')">{{ t('vw_system.apt_sim_full') }}</button>
          <button class="btn btn-sec" :disabled="updBusy" @click="runAptUpgrade(updTab === 'security' ? 'security' : 'standard', true)">{{ t('vw_system.apt_dl_only') }}</button>
          <button class="btn btn-primary" :disabled="updBusy" @click="runAptUpgrade(updTab === 'security' ? 'security' : 'standard', false)">{{ updTab === 'security' ? t('vw_system.apt_upg_sec') : t('vw_system.apt_upg_std') }}</button>
          <button v-if="updTab === 'debian'" class="btn btn-primary" :disabled="updBusy" @click="runAptUpgrade('full', false)">{{ t('vw_system.apt_upg_full') }}</button>
        </div>
        <div v-if="updTab === 'debian'" class="flex mb-2" style="gap:6px">
          <input v-model="aptSearchQ" :placeholder="t('vw_system.apt_search_ph')" class="input" @keyup.enter="searchApt" />
          <button class="btn btn-sec" @click="searchApt">{{ t('vw_system.refresh_btn') }}</button>
        </div>
        <div v-if="aptSimOutput" data-console="apt" :data-console-owner="aptConsoleTab" class="mb-2" style="border-radius:10px;overflow:hidden;border:1px solid #30343c">
          <div style="background:#1c1e22;color:#e5e7eb;padding:7px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;border-bottom:1px solid #2d3139">
            <div class="flex" style="align-items:center;gap:8px">
              <span style="width:10px;height:10px;border-radius:50%;background:#ef4444;display:inline-block"></span>
              <span style="width:10px;height:10px;border-radius:50%;background:#f59e0b;display:inline-block"></span>
              <span style="width:10px;height:10px;border-radius:50%;background:#22c55e;display:inline-block"></span>
              <span class="mono" style="font-size:12px;font-weight:600;margin-left:4px">apt-get terminal</span>
            </div>
            <div class="flex" style="gap:6px">
              <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="copyTermText(aptSimOutput)">{{ t('vw_system.upd_con_copy') }}</button>
              <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="aptTermExpanded = !aptTermExpanded">{{ aptTermExpanded ? t('vw_system.upd_con_collapse') : t('vw_system.upd_con_expand') }}</button>
              <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="aptSimOutput = ''">×</button>
            </div>
          </div>
          <pre class="mono" :style="{ margin: 0, background: '#141619', color: '#d1d5db', padding: '10px 12px', fontSize: '12px', lineHeight: '1.5', whiteSpace: 'pre-wrap', wordBreak: 'break-word', overflow: 'auto', maxHeight: aptTermExpanded ? '420px' : '200px' }">{{ aptSimOutput }}</pre>
        </div>
        <div class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>Package</th><th>Installed</th><th>Candidate</th><th>Origin</th><th>Status</th><th></th></tr></thead><tbody>
          <tr v-for="p in aptUpgradable.filter((x: any) => updTab !== 'security' || x.security)" :key="p.package">
            <td class="mono">{{ p.package }}</td>
            <td class="mono">{{ p.installed_version }}</td>
            <td class="mono">{{ p.candidate_version }}</td>
            <td class="mono">{{ p.origin }}</td>
            <td><StatusPill :label="p.security ? 'SECURITY' : p.held ? 'HELD' : 'UPGRADABLE'" :tone="p.security ? 'warn' : p.held ? 'muted' : 'info'" /></td>
            <td><button class="btn btn-sm btn-sec" @click="toggleHold(p.package, !p.held)">{{ p.held ? t('vw_system.apt_unhold') : t('vw_system.apt_hold') }}</button></td>
          </tr>
        </tbody></table></div>
        <div v-if="updTab === 'debian' && aptInventory.length" class="tbl-wrap mt-2" style="max-height:260px;overflow:auto"><table class="tbl"><thead><tr><th>{{ t('vw_system.avi_package') }}</th><th>{{ t('vw_system.avi_installed') }}</th><th>Arch</th><th>{{ t('vw_system.avi_status') }}</th></tr></thead><tbody>
          <tr v-for="pkg in aptInventory.slice(0, 60)" :key="pkg.package">
            <td class="mono">{{ pkg.package }}</td>
            <td class="mono">{{ pkg.version }}</td>
            <td class="mono">{{ pkg.architecture }}</td>
            <td><StatusPill :label="pkg.protected ? 'PROTECTED' : 'INSTALLED'" :tone="pkg.protected ? 'warn' : 'ok'" /></td>
          </tr>
        </tbody></table></div>
      </div>

      <div v-else-if="updTab === 'kernel'">
        <div class="flex mb-2" style="gap:8px">
          <button class="btn btn-primary" @click="loadKernels">{{ t('vw_system.refresh_btn') }}</button>
          <button class="btn btn-sec" @click="installKernel('linux-image-amd64')">{{ t('vw_system.kern_install') }}</button>
        </div>
        <div v-if="kernTermOutput" data-console="kernel" class="mb-2" style="border-radius:10px;overflow:hidden;border:1px solid #30343c">
          <div style="background:#1c1e22;color:#e5e7eb;padding:7px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;border-bottom:1px solid #2d3139">
            <div class="flex" style="align-items:center;gap:8px">
              <span style="width:10px;height:10px;border-radius:50%;background:#ef4444;display:inline-block"></span>
              <span style="width:10px;height:10px;border-radius:50%;background:#f59e0b;display:inline-block"></span>
              <span style="width:10px;height:10px;border-radius:50%;background:#22c55e;display:inline-block"></span>
              <span class="mono" style="font-size:12px;font-weight:600;margin-left:4px">kernel terminal</span>
            </div>
            <div class="flex" style="gap:6px">
              <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="copyTermText(kernTermOutput)">{{ t('vw_system.upd_con_copy') }}</button>
              <button class="btn btn-sm" style="background:#262930;color:#e5e7eb;border:1px solid #3b404a" @click="kernTermOutput = ''">×</button>
            </div>
          </div>
          <pre class="mono" style="margin:0;background:#141619;color:#d1d5db;padding:10px 12px;font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-word;overflow:auto;max-height:220px">{{ kernTermOutput }}</pre>
        </div>
        <div v-if="kernList" class="tbl-wrap"><table class="tbl"><thead><tr><th>Kernel</th><th>Package</th><th>Initramfs</th><th>Status</th><th></th></tr></thead><tbody>
          <tr v-for="k in (kernList.installed_kernels || [])" :key="k.version">
            <td class="mono">{{ k.version }}</td>
            <td class="mono">{{ k.package }}</td>
            <td><StatusPill :label="k.initramfs_present ? 'OK' : 'MISSING'" :tone="k.initramfs_present ? 'ok' : 'err'" /></td>
            <td><StatusPill :label="k.running ? 'RUNNING' : 'RECOVERY'" :tone="k.running ? 'ok' : 'info'" /></td>
            <td><button class="btn btn-sm btn-danger" :disabled="k.running" @click="removeKernel(k.package)">{{ t('vw_system.kern_remove') }}</button></td>
          </tr>
        </tbody></table></div>
      </div>

      <div v-else-if="updTab === 'repos'">
        <button class="btn btn-primary mb-2" @click="loadRepos">{{ t('vw_system.refresh_btn') }}</button>
        <div class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>File</th><th>URI</th><th>Status</th><th></th></tr></thead><tbody>
          <tr v-for="(r, idx) in aptRepos" :key="idx">
            <td class="mono">{{ r.file }}</td>
            <td class="mono">{{ r.uri || r.raw }}</td>
            <td><StatusPill :label="r.enabled ? 'ENABLED' : 'DISABLED'" :tone="r.enabled ? 'ok' : 'muted'" /></td>
            <td><button class="btn btn-sm btn-sec" @click="toggleRepo(r.file, !r.enabled)">{{ t('vw_system.repo_toggle') }}</button></td>
          </tr>
        </tbody></table></div>
        <div class="grid g-4 mb-2">
          <input v-model="newRepo.uri" placeholder="https://deb.debian.org/debian" class="input mono" />
          <input v-model="newRepo.suite" placeholder="trixie" class="input mono" />
          <input v-model="newRepo.components" placeholder="main" class="input mono" />
          <input v-model="newRepo.signed_by" placeholder="/usr/share/keyrings/..." class="input mono" />
        </div>
        <button class="btn btn-sec" @click="addRepo">{{ t('vw_system.repo_add') }}</button>
      </div>

      <div v-else-if="updTab === 'notes'">
        <div v-if="updNotes && updNotes.version">
          <div class="grid g-4 mb-2">
            <MetricCard :label="t('vw_system.upd_latest_ver')" :value="updNotes.version" icon="award" tone="info" />
            <MetricCard :label="t('vw_system.upd_rn_date')" :value="updNotes.release_date || '-'" icon="calendar" tone="muted" />
            <MetricCard :label="t('vw_system.upd_rn_min_ver')" :value="updNotes.minimum_version || '0.6.0'" icon="check" tone="ok" />
            <MetricCard :label="t('vw_system.upd_rn_arch')" :value="(updNotes.architectures || ['amd64']).join(', ')" icon="cpu" tone="muted" />
          </div>
          <div v-if="updNotes.locales?.[currentLocale] || updNotes.locales?.['en-US']" class="notice info mb-2">
            {{ updNotes.locales?.[currentLocale] || updNotes.locales?.['en-US'] }}
          </div>
          <div v-if="currentLocale !== 'en-US' && !updNotes.categories_by_locale?.[currentLocale]" class="notice warn mb-2">
            {{ t('vw_system.upd_translation_unavail') }}
          </div>
          <div v-for="cat in noteCategories" :key="cat.key">
            <div v-if="((updNotes.categories_by_locale?.[currentLocale] || updNotes.categories)?.[cat.key] || []).length" class="card mb-2" style="padding:10px 14px">
              <strong style="font-size:13px">{{ cat.label }}</strong>
              <ul style="margin:6px 0 0 18px;font-size:12.5px">
                <li v-for="(item, idx) in (updNotes.categories_by_locale?.[currentLocale] || updNotes.categories)[cat.key]" :key="idx">{{ item }}</li>
              </ul>
            </div>
          </div>
        </div>
        <div v-else class="empty">{{ t('vw_system.upd_no_notes') }}</div>
      </div>

      <div v-else-if="updTab === 'plan'">
        <div v-if="updImpact">
          <div class="card-hdr mb-2">
            <h3 class="card-title" style="font-size:14px">{{ t('vw_system.upd_imp_title') }} ({{ updImpact.installed_version }} → {{ updImpact.target_version }})</h3>
            <button class="btn btn-primary" :disabled="updBusy || data?.state !== 'AVAILABLE'" @click="openConfirmModal">{{ t('vw_system.upd_imp_proceed') }}</button>
          </div>
          <div class="tbl-wrap"><table class="tbl"><tbody>
            <tr><td><strong>{{ t('vw_system.upd_imp_comp') }}</strong></td><td class="mono">{{ (updImpact.components_updated || []).join(', ') || '-' }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_new_comp') }}</strong></td><td class="mono">{{ (updImpact.new_components || []).join(', ') || '-' }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_cfg') }}</strong></td><td class="mono">{{ (updImpact.affected_configs || []).join(', ') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_svc') }}</strong></td><td class="mono">{{ (updImpact.restarting_services || []).join(', ') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_conn') }}</strong></td><td>{{ t('vw_system.upd_imp_conn_val') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_mgmt') }}</strong></td><td>{{ t('vw_system.upd_imp_mgmt_val') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_disk') }}</strong></td><td class="mono">{{ fmtBytes(updImpact.required_storage_bytes) }} / {{ fmtBytes(updImpact.available_storage_bytes) }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_backup') }}</strong></td><td>{{ t('vw_system.upd_imp_backup_val') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_rollback') }}</strong></td><td><StatusPill :label="updImpact.rollback_available ? t('vw_system.active') : t('vw_system.optional_off')" :tone="updImpact.rollback_available ? 'ok' : 'warn'" /></td></tr>
            <tr><td><strong>{{ t('vw_system.upd_rn_reboot') }}</strong></td><td>{{ updImpact.reboot_required ? t('vw_system.upd_yes') : t('vw_system.upd_no') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_risks') }}</strong></td><td>{{ (updImpact.compatibility_risks || []).join('; ') || '-' }}</td></tr>
          </tbody></table></div>
        </div>
        <div v-else class="empty">{{ t('vw_system.upd_no_notes') }}</div>
      </div>

      <div v-else-if="updTab === 'channels'">
        <div class="notice info mb-2">{{ t('vw_system.upd_ch_cert_note') }}</div>
        <div class="field mb-2" style="max-width:320px">
          <label for="aegis-release-channel">{{ t('vw_system.channel') }}</label>
          <select id="aegis-release-channel" class="select" :value="activeUpdateChannel" :disabled="channelChangeDisabled" @change="onChannelChange">
            <option v-for="ch in channelOptions" :key="ch" :value="ch">{{ ch }}</option>
          </select>
        </div>
      </div>

      <div v-else-if="updTab === 'settings'">
        <div class="form-grid mb-2">
          <div class="field"><label>{{ t('vw_system.upd_provider') }}</label><select v-model="updSettings.provider" class="select"><option value="github">github</option><option value="onprem">onprem</option><option value="custom">custom</option></select></div>
          <div v-if="updSettings.provider === 'github'" class="field"><label>{{ t('vw_system.upd_github_repo') }}</label><input v-model="updSettings.github_repo" class="input mono" /></div>
          <div v-else class="field"><label>{{ t('vw_system.upd_repo_url') }}</label><input v-model="updSettings.server_url" class="input mono" /></div>
          <div class="field"><label>{{ t('vw_system.channel') }}</label><select v-model="updSettings.channel" class="select"><option v-for="ch in channelOptions" :key="ch" :value="ch">{{ ch }}</option></select></div>
        </div>
        <div class="flex mb-2" style="gap:16px;flex-wrap:wrap">
          <label class="flex" style="gap:6px"><input type="checkbox" class="toggle" v-model="updSettings.automatic_check" /><span>{{ t('vw_system.upd_auto_check') }}</span></label>
          <label class="flex" style="gap:6px"><input type="checkbox" class="toggle" v-model="updSettings.verify_tls" /><span>{{ t('vw_system.upd_verify_tls') }}</span></label>
          <label class="flex" style="gap:6px"><input type="checkbox" class="toggle" v-model="updSettings.rollback_enabled" /><span>{{ t('vw_system.upd_rollback_en') }}</span></label>
        </div>
        <button class="btn btn-primary" @click="saveUpdateSettings">{{ t('vw_system.upd_save_settings') }}</button>
      </div>

      <div v-else-if="updTab === 'history'">
        <div v-if="(data?.history || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_system.col_date') }}</th><th>State</th><th>Version</th><th>Detail</th></tr></thead><tbody>
          <tr v-for="(h, i) in data.history" :key="i"><td class="mono">{{ fmtEpoch(h.timestamp || h.ts) }}</td><td><StatusPill :label="h.state" :tone="h.state === 'COMPLETED' || h.state === 'RESTORED' ? 'ok' : h.state === 'FAILED' ? 'err' : 'info'" /></td><td class="mono">{{ h.version || h.target_version }}</td><td>{{ h.detail }}</td></tr>
        </tbody></table></div>
        <div v-else class="empty">{{ t('vw_system.upd_no_history') }}</div>
      </div>

      <div v-else-if="updTab === 'schedule'">
        <div class="form-grid mb-2">
          <div class="field"><label>{{ t('vw_system.upd_interval_min') }}</label><input v-model.number="updSettings.check_interval_minutes" type="number" min="15" max="10080" class="input mono" /></div>
          <div class="field"><label>{{ t('vw_system.upd_cfm_schedule') }}</label><input v-model="schedTime" type="time" class="input mono" /></div>
        </div>
        <div class="flex" style="gap:8px">
          <button class="btn btn-sec" @click="saveUpdateSettings">{{ t('vw_system.upd_save_settings') }}</button>
          <button class="btn btn-primary" @click="scheduleInstall">{{ t('vw_system.upd_cfm_schedule') }}</button>
        </div>
      </div>

      <div v-else-if="updTab === 'offline'">
        <div class="field mb-2"><label>{{ t('vw_system.upd_offline_lbl') }}</label><input type="file" accept=".agp" class="input" @change="onOfflineAgpFile" /></div>
        <button class="btn btn-primary" :disabled="updBusy" @click="uploadOfflineAgp">{{ t('vw_system.upd_offline_btn') }}</button>
      </div>

      <div v-else-if="updTab === 'recovery'">
        <div class="notice warn mb-2">{{ data?.has_previous_backup ? t('vw_system.upd_recovery_ready') : t('vw_system.upd_no_recovery') }}</div>
        <button class="btn btn-danger" :disabled="!data?.has_previous_backup" @click="rollbackUpdate">{{ t('vw_system.upd_rollback_btn') }}</button>
      </div>

      <div v-else>
        <button class="btn btn-primary mb-2" @click="runUpdateDiag">{{ t('vw_system.upd_diag_btn') }}</button>
        <div v-if="updDiag" class="grid g-4">
          <MetricCard :label="t('vw_system.upd_diag_reach')" :value="updDiag.reachable ? 'OK' : 'FAIL'" icon="activity" :tone="updDiag.reachable ? 'ok' : 'err'" />
          <MetricCard :label="t('vw_system.upd_diag_health')" :value="updDiag.health_http_code" icon="server" :tone="updDiag.health_http_code === '200' ? 'ok' : 'err'" />
          <MetricCard :label="t('vw_system.upd_diag_chan')" :value="updDiag.channel_http_code" icon="layers" :tone="updDiag.channel_http_code === '200' ? 'ok' : 'err'" />
          <MetricCard :label="t('vw_system.upd_diag_root')" :value="updDiag.root_pub_present ? 'Ed25519' : 'MISSING'" icon="lock" :tone="updDiag.root_pub_present ? 'ok' : 'err'" />
        </div>
      </div>

      <!-- UPGRADE CONFIRMATION MODAL -->
      <div v-if="showConfirm" style="position:fixed;inset:0;background:rgba(15,23,42,0.62);display:flex;align-items:center;justify-content:center;z-index:1000;padding:16px">
        <div class="card" style="max-width:620px;width:100%;max-height:90vh;overflow:auto">
          <div class="card-hdr">
            <h3 class="card-title">{{ t('vw_system.upd_cfm_title') }}</h3>
            <button class="btn-icon" @click="showConfirm = false">✕</button>
          </div>
          <div class="tbl-wrap mb-2"><table class="tbl"><tbody>
            <tr><td><strong>{{ t('vw_system.current_version') }}</strong></td><td class="mono">{{ data?.installed_version }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_latest_ver') }}</strong></td><td class="mono">{{ data?.target_version }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_rn_size') }}</strong></td><td class="mono">{{ fmtBytes(updImpact?.download_size_bytes || data?.check_meta?.target_size_bytes || 0) }}</td></tr>
            <tr><td><strong>{{ t('vw_system.signature') }}</strong></td><td>{{ t('vw_system.upd_sig_ed25519_only') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_backup') }}</strong></td><td>{{ t('vw_system.upd_imp_backup_val') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_rn_reboot') }}</strong></td><td>{{ updImpact?.reboot_required ? t('vw_system.upd_yes') : t('vw_system.upd_no') }}</td></tr>
            <tr><td><strong>{{ t('vw_system.upd_imp_rollback') }}</strong></td><td>{{ updImpact?.rollback_available !== false ? t('vw_system.upd_avail_lbl') : t('vw_system.upd_disabled_lbl') }}</td></tr>
          </tbody></table></div>
          <div v-if="updNotes?.locales?.[currentLocale] || updNotes?.locales?.['en-US']" class="notice info mb-2">
            {{ updNotes.locales?.[currentLocale] || updNotes.locales?.['en-US'] }}
          </div>
          <div class="flex" style="gap:8px;justify-content:flex-end;flex-wrap:wrap">
            <button class="btn btn-sec" @click="showConfirm = false">{{ t('vw_system.upd_cfm_cancel') }}</button>
            <button class="btn btn-sec" @click="showConfirm = false; downloadUpdate()">{{ t('vw_system.upd_cfm_dl_only') }}</button>
            <button class="btn btn-sec" @click="scheduleInstall">{{ t('vw_system.upd_cfm_schedule') }}</button>
            <button class="btn btn-primary" :disabled="impactLoading || !updImpact || updBusy || data?.lock_present" @click="installUpdate">{{ t('vw_system.upd_cfm_install') }}</button>
          </div>
        </div>
      </div>
    </div>

    <!-- QUANTUM -->
    <div v-else-if="moduleId === 'quantum'" class="card">
      <div class="card-hdr">
        <h2 class="card-title">{{ t('vw_system.quantum_title') }}</h2>
        <button class="btn btn-primary" @click="runQuantumTest">{{ t('vw_system.quantum_run_test') }}</button>
      </div>
      <div class="grid g-3 mb-2">
        <MetricCard label="X25519MLKEM768" :value="(data?.algorithms?.['X25519MLKEM768 (Hybrid)'] ?? data?.x25519_mlkem768) ? t('vw_system.supported') : t('vw_system.unavailable')" :hint="t('vw_system.fips203_hint')" icon="cpu" :tone="(data?.algorithms?.['X25519MLKEM768 (Hybrid)'] ?? data?.x25519_mlkem768) ? 'ok' : 'warn'" />
        <MetricCard label="ML-DSA-65" :value="(data?.algorithms?.['ML-DSA-65 (FIPS 204)'] ?? data?.ml_dsa_65) ? t('vw_system.supported') : t('vw_system.unavailable')" :hint="t('vw_system.fips204_hint')" icon="award" :tone="(data?.algorithms?.['ML-DSA-65 (FIPS 204)'] ?? data?.ml_dsa_65) ? 'ok' : 'warn'" />
        <MetricCard label="Ed25519" :value="(data?.algorithms?.['Ed25519'] ?? data?.ed25519) ? t('vw_system.supported') : t('vw_system.unavailable')" :hint="t('vw_system.classic_sig_hint')" icon="lock" :tone="(data?.algorithms?.['Ed25519'] ?? data?.ed25519) ? 'ok' : 'warn'" />
      </div>
      <div class="card-sub mono mb-2">OpenSSL: {{ data?.openssl_version || t('vw_system.na') }} | Mode: {{ data?.mode || 'classical' }}</div>
      <pre v-if="quantumTest" class="raw-code">{{ JSON.stringify(quantumTest, null, 2) }}</pre>
    </div>

    <!-- HA CLUSTER -->
    <div v-else-if="moduleId === 'ha'" class="card">
      <div class="card-hdr">
        <h2 class="card-title">{{ t('vw_system.mod_ha_title') }}</h2>
        <div class="flex" style="gap:6px;flex-wrap:wrap">
          <button class="btn btn-sec" @click="clusterAction('init')">{{ t('vw_system.cluster_init_btn') }}</button>
          <button class="btn btn-sec" @click="clusterAction('invite')">{{ t('vw_system.ha_invite_btn') }}</button>
          <button class="btn btn-primary" @click="clusterAction('sync')">{{ t('vw_system.cluster_sync_btn') }}</button>
          <button class="btn btn-danger" @click="clusterAction('failover')">{{ t('vw_system.cluster_failover_btn') }}</button>
        </div>
      </div>
      <div class="card mb-2" style="padding:12px">
        <div class="card-hdr">
          <h3 class="card-title">{{ t('vw_system.ha_mod_pkgs') }}</h3>
          <div class="flex" style="gap:6px;flex-wrap:wrap">
            <button class="btn btn-sm btn-primary" :disabled="haBusy" @click="haDaemonCtl('start')">{{ t('vw_system.ha_start') }}</button>
            <button class="btn btn-sm btn-sec" :disabled="haBusy" @click="haDaemonCtl('restart')">{{ t('vw_system.ha_restart') }}</button>
            <button class="btn btn-sm btn-danger" :disabled="haBusy" @click="haDaemonCtl('stop')">{{ t('vw_system.ha_stop') }}</button>
          </div>
        </div>
        <div v-if="haPkgs.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>Package</th><th>Status</th><th>Version</th><th>Action</th></tr></thead><tbody>
          <tr v-for="p in haPkgs" :key="p.package">
            <td class="mono"><strong>{{ p.package }}</strong></td>
            <td><StatusPill :label="p.installed ? 'INSTALLED' : 'NOT INSTALLED'" :tone="p.installed ? 'ok' : 'muted'" /></td>
            <td class="mono">{{ p.version || '—' }}</td>
            <td>
              <button v-if="!p.installed" class="btn btn-sm btn-primary" :disabled="haBusy" @click="haPkgOp('install', p.package)">{{ t('vw_system.ha_install') }}</button>
              <button v-else class="btn btn-sm btn-danger" :disabled="haBusy" @click="haPkgOp('remove', p.package)">{{ t('vw_system.ha_remove') }}</button>
            </td>
          </tr>
        </tbody></table></div>
      </div>
      <div class="grid g-3 mb-2">
        <MetricCard :label="t('vw_system.cluster_mode')" :value="data?.mode || data?.role || 'standalone'" icon="hard-drive" tone="info" />
        <MetricCard :label="t('vw_system.quorum')" :value="data?.quorum_ok ? 'OK' : t('vw_system.standalone')" icon="activity" :tone="data?.quorum_ok ? 'ok' : 'muted'" />
        <MetricCard :label="t('vw_system.registered_nodes')" :value="(data?.nodes || []).length || 1" icon="server" tone="accent" />
      </div>
      <div v-if="haInviteToken" class="notice ok mb-2 mono">{{ t('vw_system.ha_invite_lbl') }}: {{ haInviteToken }}</div>
      <div class="grid g-2 mb-2">
        <div class="card">
          <div class="card-hdr"><h3 class="card-title">{{ t('vw_system.ha_register_title') }}</h3></div>
          <div class="form-grid">
            <div class="field"><label>{{ t('vw_system.cluster_name_lbl') }}</label><input v-model="clusterName" class="input mono" /></div>
            <div class="field"><label>{{ t('vw_system.ha_node_id') }}</label><input v-model="haJoin.node_id" class="input mono" /></div>
            <div class="field"><label>{{ t('vw_system.ha_sync_addr') }}</label><input v-model="haJoin.address" class="input mono" /></div>
            <div class="field"><label>{{ t('vw_system.ha_invite_lbl') }}</label><input v-model="haJoin.invite_token" class="input mono" /></div>
          </div>
          <div class="flex mt-2" style="gap:8px;align-items:center">
            <label class="flex" style="gap:6px;align-items:center"><input type="checkbox" v-model="haJoin.is_witness" /> {{ t('vw_system.ha_witness') }}</label>
            <button class="btn btn-primary btn-sm" @click="clusterAction('join')">{{ t('vw_system.ha_join_btn') }}</button>
          </div>
        </div>
        <div class="card">
          <div class="card-hdr"><h3 class="card-title">{{ t('vw_system.ha_vip_title') }}</h3></div>
          <div class="form-grid">
            <div class="field"><label>{{ t('vw_system.ha_vip_iface') }}</label><InterfaceSelect v-model="haVip.interface" /></div>
            <div class="field"><label>{{ t('vw_system.ha_vip_addr') }}</label><input v-model="haVip.address" class="input mono" /></div>
            <div class="field"><label>VRID</label><input v-model.number="haVip.vrid" type="number" class="input mono" /></div>
          </div>
          <div class="mt-2"><button class="btn btn-sec btn-sm" @click="clusterAction('vip')">{{ t('vw_system.ha_vip_save') }}</button></div>
        </div>
      </div>
      <div v-if="(data?.nodes || []).length" class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>{{ t('vw_system.ha_node_id') }}</th><th>{{ t('vw_system.ha_role') }}</th><th>{{ t('vw_system.ha_sync_addr') }}</th><th>{{ t('vw_system.ha_state') }}</th><th>{{ t('vw_system.ha_actions') }}</th></tr></thead><tbody>
        <tr v-for="n in data.nodes" :key="n.node_id || n.id">
          <td class="mono"><strong>{{ n.node_id || n.id }}</strong></td>
          <td>{{ n.role }}</td>
          <td class="mono">{{ n.address }}</td>
          <td><StatusPill :label="n.health || n.status || 'online'" :tone="n.role === 'pending' ? 'warn' : 'ok'" /></td>
          <td class="flex" style="gap:4px">
            <button v-if="n.role === 'pending'" class="btn btn-xs btn-primary" @click="clusterAction('approve', n.node_id)">{{ t('vw_system.ha_approve') }}</button>
            <button class="btn btn-xs btn-sec" @click="clusterAction('maint', n.node_id, n.role !== 'maintenance')">{{ t('vw_system.ha_maint') }}</button>
            <button class="btn btn-xs btn-danger" @click="clusterAction('revoke', n.node_id)">{{ t('vw_system.ha_revoke') }}</button>
          </td>
        </tr>
      </tbody></table></div>
      <div class="notice info">{{ t('vw_system.ha_notice') }}</div>
    </div>

    <!-- AGL STUDIO -->
    <div v-else-if="moduleId === 'agl'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_system.agl_editor_title') }}</h2><button class="btn btn-primary" @click="checkAgl">{{ t('vw_system.validate_syntax_btn') }}</button></div>
      <textarea v-model="aglCode" class="textarea" rows="8"></textarea>
      <div v-if="aglOut" class="notice mt-2" :class="aglOut.valid !== false ? 'ok' : 'err'">{{ aglOut.valid !== false ? t('vw_system.agl_valid') : (aglOut.error || t('vw_system.agl_syntax_error')) }}</div>
    </div>

    <!-- SOC -->
    <div v-else-if="moduleId === 'soc'" class="card">
      <div class="grid g-3">
        <MetricCard :label="t('vw_system.security_score')" :value="`${data?.score ?? 0}/100`" icon="shield" tone="ok" />
        <MetricCard :label="t('vw_system.active_alerts')" :value="data?.alerts_count ?? 0" icon="activity" tone="warn" />
        <MetricCard :label="t('vw_system.ti_indicators')" :value="data?.ti_indicators ?? 0" icon="radar" tone="accent" />
      </div>
    </div>

    <!-- THREAT INTEL -->
    <div v-else-if="moduleId === 'threatintel'">
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_system.ti_add_title') }}</h2></div>
        <div class="flex">
          <select v-model="tiForm.kind" class="select" style="max-width:140px"><option value="ip">IP / CIDR</option><option value="domain">{{ t('vw_system.ti_domain') }}</option></select>
          <input v-model="tiForm.value" class="input mono" :placeholder="t('vw_system.ti_placeholder')" />
          <button class="btn btn-primary" @click="addTi">{{ t('vw_system.add_btn') }}</button>
        </div>
      </div>
      <div class="card">
        <div class="card-hdr"><h2 class="card-title">{{ t('vw_system.ti_feeds_title') }}</h2></div>
        <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_system.col_feed') }}</th><th>{{ t('vw_system.col_type') }}</th><th>{{ t('vw_system.col_indicators') }}</th><th>{{ t('vw_system.col_status') }}</th></tr></thead><tbody>
          <tr v-for="f in data?.feeds || []" :key="f.id"><td><strong>{{ f.name }}</strong></td><td>{{ f.feed_type }}</td><td>{{ f.indicator_count }}</td><td><StatusPill :label="f.enabled ? t('vw_system.active') : t('vw_system.optional_off')" :tone="f.enabled ? 'ok' : 'muted'" /></td></tr>
        </tbody></table></div>
      </div>
    </div>

    <!-- LOG EXPLORER -->
    <div v-else-if="moduleId === 'audit'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_system.audit_events_title') }}</h2><input v-model="auditQ" class="input" style="max-width:280px" :placeholder="t('vw_system.audit_filter_placeholder')" /></div>
      <div v-if="filteredAudit.length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_system.col_date') }}</th><th>{{ t('vw_system.col_actor') }}</th><th>{{ t('vw_system.col_role') }}</th><th>{{ t('vw_system.col_action') }}</th><th>{{ t('vw_system.col_target') }}</th><th>{{ t('vw_system.col_result') }}</th></tr></thead><tbody>
        <tr v-for="(e, i) in filteredAudit" :key="i"><td class="mono">{{ fmtEpoch(e.ts) }}</td><td>{{ e.actor }}</td><td>{{ e.role }}</td><td class="mono">{{ e.action }}</td><td class="mono">{{ e.target }}</td><td><StatusPill :label="e.result" :tone="e.result === 'ok' ? 'ok' : 'warn'" /></td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_system.audit_empty') }}</div>
    </div>

    <!-- MIGRATION ANALYZER -->
    <div v-else-if="moduleId === 'migration'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_system.mig_title') }}</h2></div>
      <div class="field mb-2"><label>{{ t('vw_system.mig_source_format') }}</label><select v-model="migFormat" class="select" style="max-width:260px"><option value="opnsense">{{ 'OPNsense (XML)' }}</option><option value="pfsense">{{ 'pfSense (XML)' }}</option><option value="nftables">nftables</option><option value="iptables">iptables</option></select></div>
      <div class="field mb-2"><label>{{ t('vw_system.mig_paste_label') }}</label><textarea v-model="migRaw" class="textarea" rows="6"></textarea></div>
      <button class="btn btn-primary" @click="runMigration">{{ t('vw_system.mig_analyze_btn') }}</button>
      <div v-if="migOut" class="notice info mt-2">
        <strong>{{ t('vw_system.mig_estimate_lbl') }}</strong> {{ t('vw_system.mig_estimate_body', { rules: migOut.estimated_rules, lines: migOut.lines_analyzed }) }}
      </div>
    </div>

    <!-- BACKUP / PROTOCOLS -->
    <div v-else class="card">
      <div class="card-hdr"><h2 class="card-title">{{ meta.title }}</h2></div>
      <div v-if="moduleId === 'backup'" class="grid g-2">
        <div class="card">
          <div class="card-hdr"><h3 class="card-title">{{ t('vw_system.backup_export_title') }}</h3></div>
          <div class="field mb-2">
            <label>{{ t('vw_system.backup_password_lbl') }}</label>
            <input v-model="backupPw" type="password" class="input" :placeholder="t('vw_system.backup_password_ph')" />
          </div>
          <button class="btn btn-primary" @click="downloadEncryptedBackup">{{ t('vw_system.export_backup_btn') }}</button>
        </div>
        <div class="card">
          <div class="card-hdr"><h3 class="card-title">{{ t('vw_system.backup_restore_title') }}</h3></div>
          <div class="field mb-2">
            <label>{{ t('vw_system.restore_file_lbl') }}</label>
            <input type="file" accept=".aegbackup" class="input" @change="onRestoreFile" />
          </div>
          <div class="field mb-2">
            <label>{{ t('vw_system.backup_password_lbl') }}</label>
            <input v-model="restorePw" type="password" class="input" :placeholder="t('vw_system.backup_password_ph')" />
          </div>
          <button class="btn btn-danger" @click="uploadEncryptedRestore">{{ t('vw_system.restore_backup_btn') }}</button>
          <div v-if="restoreOut" class="notice ok mt-2">{{ t('vw_system.restore_ok') }}</div>
        </div>
      </div>
      <div v-else class="tbl-wrap"><table class="tbl"><tbody>
        <tr v-for="(val, key) in (data || {})" :key="String(key)"><td class="mono"><strong>{{ key }}</strong></td><td>{{ typeof val === 'object' ? (Array.isArray(val) ? val.join(', ') : t('vw_system.active')) : val }}</td></tr>
      </tbody></table></div>
    </div>
  </div>
</template>
