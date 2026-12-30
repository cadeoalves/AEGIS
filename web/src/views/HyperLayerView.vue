<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, notify, authUser } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import BarChart from '../charts/BarChart.vue'
import DrawerPanel from '../components/DrawerPanel.vue'
import { findMenuItem } from '../router/menu'

const emit=defineEmits<{(e:'navigate',id:string):void}>()
const controls: Record<string,string[]> = {
  L1:['interfaces','os-kernel','diagnostics'],
  L2:['interfaces','zones','nac','devices'],
  L3:['firewall','nat','routing','sdwan'],
  L4:['firewall','connections','qos','adaptive-defense'],
  L5:['session-security','vpn','users'],
  L6:['certificates','quantum','protocol-center'],
  L7:['dns-shield','content-shield','ids','haproxy-lb'],
  L8:['devices','threatintel','active-defense','adaptive-defense'],
  L9:['users','nac','certificates','ha'],
  L10:['ai','audit','updates','backup','protocol-center'],
}
const state=(l:any)=>l?.state||l?.status||'unknown'
const stateLabel=(l:any)=>t(`vw_hyperlayer.state_`+(['active','healthy','partial','degraded','observed','limited','unknown'].includes(state(l)) ? state(l) : 'unknown'))
const tone=(l:any): 'ok'|'warn'|'muted' => ['active','healthy'].includes(state(l))?'ok':['partial','degraded','limited'].includes(state(l))?'warn':'muted'
function modules(l:any){return (controls[l?.id]||[]).map(id=>findMenuItem(id)).filter(m=>m && (!m.adminOnly || authUser.value?.role==='Administrator'))}
function moduleLabel(id:string, fallback:string){const key=`nav.${id}`;const label=t(key);return label===key?fallback:label}
function navigate(id:string){selected.value=null;emit('navigate',id)}
const loading = ref(false)
const data = ref<any>(null)
const selected = ref<any>(null)

async function load() {
  loading.value = true
  try { data.value = await api('/api/v1/security/layers') }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

const bars = computed(() => (data.value?.layers || []).map((l: any) => ({
  label: `${l.id} ${l.name}`,
  value: l.coverage_score ?? l.score ?? 0,
  color: tone(l)==='ok'?'var(--ok)':tone(l)==='warn'?'var(--warn)':'var(--text-muted)',
})))

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_hyperlayer.title')" :subtitle="t('vw_hyperlayer.subtitle')" :status-label="t('vw_hyperlayer.score_badge', { score: data?.deterministic_score ?? data?.score ?? 0 })" :status-tone="(data?.deterministic_score || data?.score || 0) >= 70 ? 'ok' : 'warn'" :loading="loading" @refresh="load" />
    <div class="card mb-2"><div class="card-hdr"><h2 class="card-title">{{ t('vw_hyperlayer.chart_title') }}</h2></div><BarChart :data="bars" :max-override="100" unit="%" /></div>
    <div class="grid g-2">
      <div v-for="l in data?.layers || []" :key="l.id" class="card" style="cursor:pointer;margin:0" @click="selected = l">
        <div class="flex between">
          <strong>{{ l.id }} — {{ l.name }}</strong>
          <StatusPill :label="`${l.coverage_score == null ? '—' : l.coverage_score + '%'} · ${stateLabel(l)}`" :tone="tone(l)" />
        </div>
        <div class="card-sub mt-1">{{ l.evidence || l.summary || l.description || t('vw_hyperlayer.click_details') }}</div>
        <div class="card-sub mt-1">{{ l.limitations }}</div>
        <div class="flex flex-wrap mt-2" style="gap:6px"><button class="btn btn-sec btn-sm" @click.stop="selected = l">{{ t('vw_hyperlayer.configure') }}</button></div>
      </div>
    </div>
    <DrawerPanel :open="!!selected" :title="selected ? `${selected.id} — ${selected.name}` : ''" @close="selected = null">
      <div v-if="selected">
        <div class="tbl-wrap"><table class="tbl"><tbody>
          <tr><td>{{ t('vw_hyperlayer.drawer_layer') }}</td><td class="mono">{{ selected.id }}</td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_status') }}</td><td><StatusPill :label="stateLabel(selected)" :tone="tone(selected)" /></td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_score') }}</td><td><strong>{{ selected.coverage_score == null ? '—' : selected.coverage_score + '/100' }}</strong></td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_summary') }}</td><td>{{ selected.evidence || selected.summary || selected.description || '-' }}</td></tr>
          <tr><td>{{ t('vw_hyperlayer.limitations') }}</td><td>{{ selected.limitations || '—' }}</td></tr>
        </tbody></table></div>
        <div class="card mt-2"><h2 class="card-title">{{ t('vw_hyperlayer.configure') }}</h2><p class="card-sub">{{ t('vw_hyperlayer.configure_hint') }}</p>
          <div class="flex flex-wrap" style="gap:8px"><button v-for="m in modules(selected)" :key="m!.id" class="btn btn-sec" @click="navigate(m!.id)">{{ moduleLabel(m!.id,m!.label) }}</button></div>
        </div>
      </div>
    </DrawerPanel>
  </div>
</template>
