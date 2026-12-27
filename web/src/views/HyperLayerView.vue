<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import BarChart from '../charts/BarChart.vue'
import DrawerPanel from '../components/DrawerPanel.vue'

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
  color: l.status === 'active' || l.status === 'healthy' ? 'var(--ok)' : (l.status === 'partial' ? 'var(--warn)' : 'var(--text-muted)'),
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
          <StatusPill :label="`${l.coverage_score ?? l.score ?? 0}% · ${l.status}`" :tone="l.status === 'active' || l.status === 'healthy' ? 'ok' : (l.status === 'partial' ? 'warn' : 'muted')" />
        </div>
        <div class="card-sub mt-1">{{ l.summary || l.description || t('vw_hyperlayer.click_details') }}</div>
      </div>
    </div>
    <DrawerPanel :open="!!selected" :title="selected ? `${selected.id} — ${selected.name}` : ''" @close="selected = null">
      <div v-if="selected">
        <div class="tbl-wrap"><table class="tbl"><tbody>
          <tr><td>{{ t('vw_hyperlayer.drawer_layer') }}</td><td class="mono">{{ selected.id }}</td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_status') }}</td><td><StatusPill :label="selected.status" :tone="selected.status === 'active' || selected.status === 'healthy' ? 'ok' : 'warn'" /></td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_score') }}</td><td><strong>{{ selected.coverage_score ?? selected.score ?? 0 }}/100</strong></td></tr>
          <tr><td>{{ t('vw_hyperlayer.drawer_summary') }}</td><td>{{ selected.summary || selected.description || '-' }}</td></tr>
        </tbody></table></div>
      </div>
    </DrawerPanel>
  </div>
</template>
