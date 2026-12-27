<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, notify } from '../api/client'
import { t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import DrawerPanel from '../components/DrawerPanel.vue'

const emit = defineEmits<{ (e: 'navigate', id: string): void }>()
const loading = ref(false)
const items = ref<any[]>([])
const q = ref('')
const cat = ref('all')
const selected = ref<any>(null)

const dedicatedMap: Record<string, string> = {
  cloudflare_dns: 'cloudflare', cloudflare_tunnel: 'cloudflare', cloudflare_zero_trust: 'cloudflare',
  cloudflare_gateway: 'cloudflare', cloudflare_waf: 'cloudflare', cloudflare_warp: 'cloudflare',
  zabbix: 'zabbix', grafana: 'grafana', prometheus: 'prometheus',
  wireguard: 'vpn', ipsec: 'vpn', openvpn: 'vpn',
}

async function load() {
  loading.value = true
  try {
    const r = await api('/api/v1/connectors')
    items.value = r.connectors || []
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

const cats = computed(() => ['all', ...Array.from(new Set(items.value.map(i => i.category || 'outros')))])
const filtered = computed(() => items.value.filter(i => {
  const mCat = cat.value === 'all' || (i.category || 'outros') === cat.value
  const s = q.value.trim().toLowerCase()
  const mQ = !s || (i.name || '').toLowerCase().includes(s) || (i.id || '').toLowerCase().includes(s)
  return mCat && mQ
}))

function openItem(c: any) {
  const route = dedicatedMap[c.id]
  if (route) emit('navigate', route)
  else selected.value = c
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_connect.title')" :subtitle="t('vw_connect.subtitle')" :status-label="tp('vw_connect.connectors_count', items.length)" status-tone="info" :loading="loading" @refresh="load" />
    <div class="card mb-2">
      <div class="flex flex-wrap between">
        <div class="flex flex-wrap">
          <button v-for="c in cats" :key="c" class="chip" :class="{ active: cat === c }" @click="cat = c">{{ c === 'all' ? t('vw_connect.all') : c }}</button>
        </div>
        <input v-model="q" class="input" style="max-width:260px" :placeholder="t('vw_connect.search_placeholder')" />
      </div>
    </div>
    <div class="grid g-3">
      <div v-for="c in filtered" :key="c.id" class="card" style="display:flex;flex-direction:column;justify-content:space-between;gap:10px;margin:0">
        <div>
          <div class="flex between">
            <strong>{{ c.name }}</strong>
            <StatusPill :label="c.status === 'active' ? t('vw_connect.status_active') : (c.status === 'configured' ? t('vw_connect.status_configured') : t('vw_connect.status_available'))" :tone="c.status === 'active' ? 'ok' : (c.status === 'configured' ? 'info' : 'muted')" />
          </div>
          <div class="card-sub mt-1">{{ c.description || c.category }}</div>
        </div>
        <div class="flex between">
          <span class="pill muted">{{ c.category }}</span>
          <button class="btn btn-sm" :class="dedicatedMap[c.id] ? 'btn-primary' : 'btn-sec'" @click="openItem(c)">
            {{ dedicatedMap[c.id] ? t('vw_connect.open_module') : t('vw_connect.configure') }}
          </button>
        </div>
      </div>
    </div>
    <DrawerPanel :open="!!selected" :title="selected?.name || ''" :subtitle="selected?.category" @close="selected = null">
      <div v-if="selected">
        <div class="notice info mb-2">{{ t('vw_connect.drawer_notice') }}</div>
        <div class="tbl-wrap"><table class="tbl"><tbody>
          <tr><td>{{ t('vw_connect.col_identifier') }}</td><td class="mono">{{ selected.id }}</td></tr>
          <tr><td>{{ t('vw_connect.col_category') }}</td><td>{{ selected.category }}</td></tr>
          <tr><td>{{ t('vw_connect.col_real_state') }}</td><td><StatusPill :label="selected.status || 'unconfigured'" tone="muted" /></td></tr>
          <tr><td>{{ t('vw_connect.col_cloud_required') }}</td><td>{{ t('vw_connect.cloud_no') }}</td></tr>
        </tbody></table></div>
      </div>
    </DrawerPanel>
  </div>
</template>
