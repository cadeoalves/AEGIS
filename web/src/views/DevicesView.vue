<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, fmtDuration, fmtEpoch, notify } from '../api/client'
import { t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const loading = ref(false)
const data = ref<any>(null)
const q = ref('')

const filtered = computed(() => {
  const list = data.value?.devices || []
  const term = q.value.trim().toLowerCase()
  if (!term) return list
  return list.filter((d: any) => JSON.stringify(d).toLowerCase().includes(term))
})

const fmtLease = (secs: number) => (secs > 0 ? fmtDuration(secs) : '—')

async function load() {
  loading.value = true
  try {
    data.value = await api('/api/v1/asce/devices')
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      :title="t('vw_devices.title')"
      :subtitle="t('vw_devices.subtitle')"
      :status-label="tp('vw_devices.online_status', data?.online_observed ?? 0)"
      status-tone="ok"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <input class="input" v-model="q" :placeholder="t('vw_devices.filter_placeholder')" style="width:230px" />
      </template>
    </PageHeader>

    <div class="grid g-3 mb-2">
      <MetricCard :label="t('vw_devices.discovered_devices')" :value="data?.total ?? 0" :hint="data?.timestamp_epoch ? t('vw_devices.updated_at', { time: fmtEpoch(data.timestamp_epoch) }) : ''" icon="network" />
      <MetricCard :label="t('vw_devices.online_observed')" :value="data?.online_observed ?? 0" tone="ok" :hint="t('vw_devices.online_hint')" icon="activity" />
      <MetricCard :label="t('vw_devices.source')" value="DHCP + ARP/NDP" :hint="t('vw_devices.source_hint')" icon="server" />
    </div>

    <div class="card">
      <div class="card-head"><strong>{{ t('vw_devices.unified_inventory') }}</strong></div>
      <div class="tbl-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>IP</th>
              <th>MAC</th>
              <th>{{ t('vw_devices.col_hostname') }}</th>
              <th>{{ t('vw_devices.col_interface') }}</th>
              <th>{{ t('vw_devices.col_source') }}</th>
              <th>{{ t('vw_devices.col_neighbor') }}</th>
              <th>{{ t('vw_devices.col_activity') }}</th>
              <th>{{ t('vw_devices.col_lease_remaining') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="d in filtered" :key="d.ip">
              <td class="mono" style="font-weight:600">{{ d.ip }}</td>
              <td class="mono">{{ d.mac || '—' }}</td>
              <td>{{ d.hostname || '—' }}</td>
              <td class="mono">{{ d.interface }}</td>
              <td>{{ d.source }}</td>
              <td><StatusPill :label="d.neighbor_state" :tone="d.neighbor_state === 'REACHABLE' ? 'ok' : 'warn'" /></td>
              <td><StatusPill :label="d.activity" :tone="d.activity === 'online_observed' ? 'ok' : 'muted'" /></td>
              <td>{{ fmtLease(d.lease_remaining_secs) }}</td>
            </tr>
            <tr v-if="!filtered.length">
              <td colspan="8" class="muted" style="text-align:center;padding:18px">{{ t('vw_devices.empty') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
