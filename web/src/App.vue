<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import {
  api,
  apiPoll,
  applyAuthPayload,
  authUser,
  broadcastLogout,
  clearAuthState,
  listenCrossTabAuth,
  notify,
  sessionMeta,
  setUnauthorizedHandler,
} from './api/client'
import { MENU, findMenuItem } from './router/menu'
import { LOCALES, currentLocale, setLocale, t } from './i18n'
import { applyTheme, initTheme, themePref } from './design/themes'
import AppIcon from './components/AppIcon.vue'
import ToastHost from './components/ToastHost.vue'
import CommandPalette from './components/CommandPalette.vue'
import LoginView from './views/LoginView.vue'
import DashboardView from './views/DashboardView.vue'
import CloudflareView from './views/CloudflareView.vue'
import ActiveDefenseView from './views/ActiveDefenseView.vue'
import AdaptiveDefenseView from './views/AdaptiveDefenseView.vue'
import OmniDefenseView from './views/OmniDefenseView.vue'
import DefenseFabricView from './views/DefenseFabricView.vue'
import DiagnosticsView from './views/DiagnosticsView.vue'
import LabMonitorView from './views/LabMonitorView.vue'
import AsceView from './views/AsceView.vue'
import DevicesView from './views/DevicesView.vue'
import ConnectionsView from './views/ConnectionsView.vue'
import LogsView from './views/LogsView.vue'
import DnsShieldView from './views/DnsShieldView.vue'
import ContentShieldView from './views/ContentShieldView.vue'
import TunnelGuardianView from './views/TunnelGuardianView.vue'
import BrowserShieldView from './views/BrowserShieldView.vue'
import ZabbixView from './views/ZabbixView.vue'
import GrafanaView from './views/GrafanaView.vue'
import PrometheusView from './views/PrometheusView.vue'
import ConnectView from './views/ConnectView.vue'
import AiView from './views/AiView.vue'
import ReportsView from './views/ReportsView.vue'
import TelemetryView from './views/TelemetryView.vue'
import HyperLayerView from './views/HyperLayerView.vue'
import CommandCenterView from './views/CommandCenterView.vue'
import FirewallView from './views/FirewallView.vue'
import ApiExplorerView from './views/ApiExplorerView.vue'
import ProtocolCenterView from './views/ProtocolCenterView.vue'
import OsKernelView from './views/OsKernelView.vue'
import TasksServicesView from './views/TasksServicesView.vue'
import ConnectionTraceView from './views/ConnectionTraceView.vue'
import ServicesCatalogView from './views/ServicesCatalogView.vue'
import LoadBalancerView from './views/LoadBalancerView.vue'
import Dhcpv4View from './views/Dhcpv4View.vue'
import Dhcpv6RaView from './views/Dhcpv6RaView.vue'
import UnboundDnsView from './views/UnboundDnsView.vue'
import NtpView from './views/NtpView.vue'
import WolDdnsView from './views/WolDdnsView.vue'
import NetworkView from './views/NetworkView.vue'
import SystemView from './views/SystemView.vue'
import SessionSecurityView from './views/SessionSecurityView.vue'
import HelpFaqView from './views/HelpFaqView.vue'
import LocalManagerView from './views/LocalManagerView.vue'

const booting = ref(true)
const authed = ref(false)
const needsSetup = ref(false)
const version = ref('')
const updState = ref<any>(null)
const activeId = ref('dashboard')
const initialInterfaceTab = ref('overview')
const collapsed = ref(false)
const navFilter = ref('')
const showPalette = ref(false)
const remainingSecs = ref<number | null>(null)
const favorites = ref<string[]>(JSON.parse(localStorage.getItem('aegis_favs') || '["dashboard","active-defense","dns-shield","tunnel-guardian","firewall"]'))
const recents = ref<string[]>(JSON.parse(localStorage.getItem('aegis_recents') || '["dashboard"]'))
const defaultClosed: Record<string, boolean> = Object.fromEntries(MENU.map(g => [g.group, g.group !== 'Lobby']))
const savedClosed = (() => { try { return JSON.parse(localStorage.getItem('aegis_closed_groups') || 'null') } catch { return null } })()
const closedGroups = ref<Record<string, boolean>>(savedClosed && typeof savedClosed === 'object' ? { ...defaultClosed, ...savedClosed } : defaultClosed)
function toggleGroup(g: string) {
  closedGroups.value[g] = !closedGroups.value[g]
  try { localStorage.setItem('aegis_closed_groups', JSON.stringify(closedGroups.value)) } catch {}
}

let sessionTickTimer: number | null = null
let statusPollTimer: number | null = null
let stopCrossTab: (() => void) | null = null

const GROUP_KEY_MAP: Record<string, string> = {
  Lobby: 'groups.lobby',
  Security: 'groups.security',
  Connectivity: 'groups.connectivity',
  'Defense Fabric': 'groups.defense_fabric',
  Firewall: 'groups.firewall',
  Interfaces: 'groups.interfaces',
  Routing: 'groups.routing',
  Services: 'groups.services',
  Observability: 'groups.observability',
  'AEGIS Intelligence': 'groups.intelligence',
  Integrations: 'groups.integrations',
  Diagnostics: 'groups.diagnostics',
  System: 'groups.system',
  Help: 'groups.help',
}

function groupLabel(g: string) {
  return t(GROUP_KEY_MAP[g] || g)
}

function itemLabel(id: string, fallback: string) {
  const key = `nav.${id}`
  const res = t(key)
  return res === key ? fallback : res
}

function safeHashRoute(): string {
  const raw = window.location.hash.replace(/^#/, '').trim()
  if (!raw || raw.includes('://') || raw.startsWith('//') || !/^[a-z0-9-]+$/i.test(raw)) {
    return 'dashboard'
  }
  return raw
}

function toggleFav(id: string) {
  favorites.value = favorites.value.includes(id)
    ? favorites.value.filter(x => x !== id)
    : [...favorites.value, id].slice(-6)
  localStorage.setItem('aegis_favs', JSON.stringify(favorites.value))
}

function navigate(id: string, interfaceTab = 'overview') {
  initialInterfaceTab.value = id === 'interfaces' ? interfaceTab : 'overview'
  activeId.value = id
  window.location.hash = '#' + id
  recents.value = [id, ...recents.value.filter(x => x !== id)].slice(0, 6)
  localStorage.setItem('aegis_recents', JSON.stringify(recents.value))
}

function forceToLogin(expired = true) {
  if (!authed.value && !booting.value) return
  authed.value = false
  remainingSecs.value = null
  clearAuthState(expired)
}

// Compare the document actually executing with the bundle served after an AGP upgrade.
const loadedFrontend = document.querySelector<HTMLMetaElement>('meta[name="aegis-build-version"]')?.content || ''
let frontendRefreshInFlight = false
async function refreshUpdatedFrontend(auth: any, status?: any) {
  const running = String(auth?.running_version || '')
  if (frontendRefreshInFlight || !loadedFrontend || !running || running === loadedFrontend) return
  if (auth?.authenticated && (!status || status.progress?.active || status.lock_present)) return
  frontendRefreshInFlight = true
  try {
    const res = await fetch('/index.html', { method: 'HEAD', cache: 'no-store', credentials: 'same-origin' })
    const served = res.headers.get('X-Aegis-Frontend') || ''
    if (!res.ok || !served || served === loadedFrontend || served !== running) return
    const url = new URL(window.location.href)
    // A versioned navigation also avoids a cache/reload loop on a stale intermediary.
    if (url.searchParams.get('ui') === served) return
    url.searchParams.set('ui', served)
    window.location.replace(url.href)
  } catch {
    // Backend may still be restarting; the next normal poll retries.
  } finally { frontendRefreshInFlight = false }
}

async function checkAuth(silent = false) {
  if (!silent) booting.value = true
  try {
    const r = await apiPoll('/api/v1/auth/status')
    needsSetup.value = !!r.needs_setup
    version.value = r.version || version.value
    if (r.authenticated) { apiPoll('/api/v1/updates/status').then(u => { updState.value = u; void refreshUpdatedFrontend(r, u) }).catch(() => {}) }
    else { void refreshUpdatedFrontend(r) }
    if (r.authenticated) {
      authed.value = true
      applyAuthPayload(r)
    } else {
      const expired = r.code === 'session_expired' || authed.value
      authed.value = false
      remainingSecs.value = null
      clearAuthState(expired)
    }
  } catch (e: any) {
    // Distinguish temporary network/backend restart from real 401!
    if (e?.status === 401) {
      forceToLogin(true)
    } else if (!silent) {
      authed.value = false
    }
  } finally {
    if (!silent) booting.value = false
  }
}

async function renewSession() {
  try {
    const r = await api('/api/v1/auth/renew', 'POST', {})
    applyAuthPayload(r)
    notify(t('session.renewed'), 'ok')
  } catch (e: any) {
    if (e?.status === 401) forceToLogin(true)
    else notify(e.message, 'err')
  }
}

async function logout() {
  try { await api('/api/v1/auth/logout', 'POST', {}) } catch {}
  authed.value = false
  remainingSecs.value = null
  clearAuthState(false)
  broadcastLogout('auth.signed_out')
  notify(t('auth.signed_out'), 'info')
}

const showExpiryWarning = computed(() => {
  if (!authed.value || !sessionMeta.value || remainingSecs.value === null) return false
  return remainingSecs.value > 0 && remainingSecs.value <= sessionMeta.value.warning_secs
})

const currentMeta = computed(() => findMenuItem(activeId.value))
const filteredMenu = computed(() => {
  const q = navFilter.value.trim().toLowerCase()
  return MENU.map(g => ({
    ...g,
    items: g.items.filter(i => {
      if (i.adminOnly && authUser.value?.role !== 'Administrator') return false
      const lbl = itemLabel(i.id, i.label).toLowerCase()
      return !q || lbl.includes(q) || groupLabel(g.group).toLowerCase().includes(q) || i.desc.toLowerCase().includes(q)
    }),
  })).filter(g => g.items.length > 0)
})

const networkIds = new Set(['interfaces', 'zones', 'ipam', 'nat', 'qos', 'dhcp', 'dns', 'ids', 'nac', 'vpn', 'routing', 'sdwan'])

function onKey(e: KeyboardEvent) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    showPalette.value = !showPalette.value
  }
}

function onHashChange() {
  activeId.value = safeHashRoute()
}

function onVisibility() {
  if (document.visibilityState === 'visible' && authed.value) {
    checkAuth(true)
  }
}

onMounted(() => {
  initTheme()
  activeId.value = safeHashRoute()
  setUnauthorizedHandler(() => forceToLogin(true))
  stopCrossTab = listenCrossTabAuth(() => {
    authed.value = false
    remainingSecs.value = null
    clearAuthState(true)
  })
  window.addEventListener('keydown', onKey)
  window.addEventListener('hashchange', onHashChange)
  document.addEventListener('visibilitychange', onVisibility)
  window.addEventListener('focus', onVisibility)

  sessionTickTimer = window.setInterval(() => {
    if (!authed.value || !sessionMeta.value) {
      remainingSecs.value = null
      return
    }
    const nowServer = Math.floor(Date.now() / 1000) + sessionMeta.value.server_offset_secs
    const eff = Math.min(sessionMeta.value.idle_expires_at, sessionMeta.value.expires_at)
    const left = eff - nowServer
    remainingSecs.value = Math.max(0, left)
    if (left <= 0) {
      checkAuth(true)
    }
  }, 1000)

  // Bounded non-touch session validity check (does NOT extend idle timeout!)
  statusPollTimer = window.setInterval(() => {
    if (authed.value) checkAuth(true)
  }, 30000)

  checkAuth()
})

onUnmounted(() => {
  window.removeEventListener('keydown', onKey)
  window.removeEventListener('hashchange', onHashChange)
  document.removeEventListener('visibilitychange', onVisibility)
  window.removeEventListener('focus', onVisibility)
  if (sessionTickTimer !== null) clearInterval(sessionTickTimer)
  if (statusPollTimer !== null) clearInterval(statusPollTimer)
  stopCrossTab?.()
})
</script>
<template>
  <div v-if="booting" class="login-bg">
    <div style="color:var(--im-ink-heading);font-weight:600">{{ t('common.loading') }}</div>
  </div>
  <LoginView v-else-if="!authed" :needs-setup="needsSetup" :version="version" @authenticated="checkAuth()" />
  <div v-else class="shell">
    <aside class="sidebar" :class="{ collapsed }">
      <div class="sb-brand">
        <div class="sb-logo">
          <svg width="20" height="20" viewBox="0 0 32 32" fill="none" aria-hidden="true">
            <path d="M16 4l10 4v7c0 6-4.2 11.4-10 13-5.8-1.6-10-7-10-13V8l10-4z" stroke="#06b6d4" stroke-width="2.4"/>
            <path d="M12 20l4-9 4 9M13.3 17.3h5.4" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <div v-if="!collapsed" class="sb-brand-txt">
          <strong>AEGIS Firewall</strong>
          <span>{{ t('common.company') }} · v{{ version }}</span>
        </div>
      </div>
      <div v-if="!collapsed" class="sb-search">
        <input v-model="navFilter" :placeholder="t('common.filter_menu')" />
      </div>
      <nav class="sb-nav" :aria-label="t('common.brand')">
        <div v-for="g in filteredMenu" :key="g.group" class="nav-grp">
          <button v-if="!collapsed" class="nav-grp-btn" :aria-expanded="!closedGroups[g.group]" @click="toggleGroup(g.group)">
            <span>{{ groupLabel(g.group) }}</span>
            <span>{{ closedGroups[g.group] ? '▸' : '▾' }}</span>
          </button>
          <div v-show="collapsed || !closedGroups[g.group]">
            <button
              v-for="it in g.items"
              :key="it.id"
              class="nav-item"
              :class="{ active: activeId === it.id }"
              :title="itemLabel(it.id, it.label)"
              @click="navigate(it.id)"
            >
              <AppIcon :name="it.icon" :size="15" />
              <span v-if="!collapsed" class="nav-item-label">{{ itemLabel(it.id, it.label) }}</span>
              <span v-if="!collapsed && it.id === 'updates' && (updState?.state === 'AVAILABLE' || updState?.progress?.active)" class="pill info" style="padding:1px 6px;font-size:10px;margin-right:4px">{{ updState?.progress?.active ? "..." : "1" }}</span>
              <span v-if="!collapsed" class="nav-star" :class="{ fav: favorites.includes(it.id) }" @click.stop="toggleFav(it.id)">★</span>
            </button>
          </div>
        </div>
      </nav>
      <div class="sb-foot">
        <span v-if="!collapsed">{{ t('common.on_prem') }}</span>
        <button class="btn-icon" style="width:26px;height:26px" @click="collapsed = !collapsed" :title="collapsed ? t('common.expand') : t('common.collapse')">
          {{ collapsed ? '»' : '«' }}
        </button>
      </div>
    </aside>

    <div class="main-col">
      <header class="topbar">
        <div class="tb-crumbs">
          <span>{{ groupLabel(currentMeta.group) }}</span>
          <span>/</span>
          <strong>{{ itemLabel(currentMeta.id, currentMeta.label) }}</strong>
        </div>
        <div class="tb-spacer"></div>
        <button v-if="updState?.state === 'AVAILABLE' || updState?.progress?.active" class="pill info" style="cursor:pointer;border:none" @click="navigate('updates')">{{ updState?.progress?.active ? `${updState.progress.progress_pct || 0}%` : `v${updState.target_version}` }}</button>
        <button class="tb-cmd-btn" @click="showPalette = true">
          <AppIcon name="search" :size="13" /> {{ t('common.search_placeholder') }} <span class="kbd">⌘K</span>
        </button>
        <select
          class="select"
          style="width:auto;padding:4px 7px;font-size:11.5px"
          :value="currentLocale"
          @change="setLocale(($event.target as HTMLSelectElement).value as any)"
          :aria-label="t('common.language')"
        >
          <option v-for="l in LOCALES" :key="l.code" :value="l.code">{{ l.short }}</option>
        </select>
        <select
          class="select"
          style="width:auto;padding:4px 7px;font-size:11.5px"
          :value="themePref"
          @change="applyTheme(($event.target as HTMLSelectElement).value as any)"
          :aria-label="t('common.theme')"
        >
          <option value="light">{{ t('theme.light') }}</option>
          <option value="dark">{{ t('theme.dark') }}</option>
          <option value="system">{{ t('theme.system') }}</option>
        </select>
        <span class="pill accent">{{ authUser?.username }} · {{ authUser?.role }}</span>
        <button class="btn-icon" @click="logout" :title="t('auth.sign_out')"><AppIcon name="logout" :size="15" /></button>
      </header>

      <div v-if="showExpiryWarning" class="session-banner" role="alert">
        <span>
          <strong>{{ t('session.warning_title') }}:</strong>
          {{ t('session.warning_body', { seconds: remainingSecs ?? 0 }) }}
        </span>
        <div class="flex">
          <button class="btn btn-sm btn-primary" @click="renewSession">{{ t('session.continue') }}</button>
          <button class="btn btn-sm" @click="logout">{{ t('auth.sign_out') }}</button>
        </div>
      </div>

      <div class="subbar">
        <span class="subbar-lbl">{{ t('common.favorites') }}:</span>
        <button v-for="id in favorites" :key="id" class="chip" :class="{ active: activeId === id }" @click="navigate(id)">{{ itemLabel(id, findMenuItem(id).label) }}</button>
        <span style="flex:1"></span>
        <span class="subbar-lbl">{{ t('common.recent') }}:</span>
        <button v-for="id in recents.slice(0, 3)" :key="'r-' + id" class="chip" @click="navigate(id)">{{ itemLabel(id, findMenuItem(id).label) }}</button>
      </div>

      <main class="content">
        <DashboardView v-if="activeId === 'dashboard'" @navigate="navigate" />
        <CloudflareView v-else-if="activeId === 'cloudflare'" />
        <ActiveDefenseView v-else-if="activeId === 'active-defense'" />
        <AdaptiveDefenseView v-else-if="activeId === 'adaptive-defense'" />
        <OmniDefenseView v-else-if="activeId === 'omnidefense'" />
        <DefenseFabricView v-else-if="activeId === 'defense-fabric'" />
        <DiagnosticsView v-else-if="activeId === 'diagnostics'" />
        <LabMonitorView v-else-if="activeId === 'lab-monitor'" />
        <AsceView v-else-if="activeId === 'asce'" />
        <DevicesView v-else-if="activeId === 'devices'" />
        <ConnectionsView v-else-if="activeId === 'connections'" />
        <LogsView v-else-if="activeId === 'audit'" />
        <DnsShieldView v-else-if="activeId === 'dns-shield'" />
        <ContentShieldView v-else-if="activeId === 'content-shield'" />
        <TunnelGuardianView v-else-if="activeId === 'tunnel-guardian'" />
        <BrowserShieldView v-else-if="activeId === 'browser-shield'" />
        <ZabbixView v-else-if="activeId === 'zabbix'" />
        <GrafanaView v-else-if="activeId === 'grafana'" />
        <PrometheusView v-else-if="activeId === 'prometheus'" />
        <ConnectView v-else-if="activeId === 'connect'" @navigate="navigate" />
        <AiView v-else-if="activeId === 'ai'" />
        <ReportsView v-else-if="activeId === 'reports'" />
        <TelemetryView v-else-if="activeId === 'telemetry'" />
        <HyperLayerView v-else-if="activeId === 'hyperlayer'" @navigate="navigate" />
        <CommandCenterView v-else-if="activeId === 'command-center'" />
        <FirewallView v-else-if="activeId === 'firewall'" />
        <ApiExplorerView v-else-if="activeId === 'api-explorer'" />
        <ProtocolCenterView v-else-if="activeId === 'protocol-center'" />
        <OsKernelView v-else-if="activeId === 'os-kernel'" />
        <TasksServicesView v-else-if="activeId === 'tasks-services'" />
        <ConnectionTraceView v-else-if="activeId === 'connection-trace'" />
        <ServicesCatalogView v-else-if="activeId === 'services-catalog'" @navigate="navigate" />
        <LoadBalancerView v-else-if="activeId === 'haproxy-lb'" />
        <Dhcpv4View v-else-if="activeId === 'dhcpv4'" />
        <Dhcpv6RaView v-else-if="activeId === 'dhcpv6'" />
        <UnboundDnsView v-else-if="activeId === 'unbound'" />
        <NtpView v-else-if="activeId === 'ntp'" />
        <WolDdnsView v-else-if="activeId === 'wol-ddns'" />
        <SessionSecurityView v-else-if="activeId === 'session-security'" />
        <HelpFaqView v-else-if="activeId === 'help-faq'" @navigate="activeId = $event" />
        <LocalManagerView v-else-if="activeId === 'local-manager'" />
        <NetworkView v-else-if="networkIds.has(activeId)" :key="activeId" :module-id="activeId" :initial-interface-tab="initialInterfaceTab" />
        <SystemView v-else :key="activeId" :module-id="activeId" />
      </main>
    </div>
  </div>
  <CommandPalette :open="showPalette" @close="showPalette = false" @select="navigate" />
  <ToastHost />
</template>
