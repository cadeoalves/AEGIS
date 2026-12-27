<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, fmtBytes, notify } from '../api/client'
import { fmtLocaleDate, fmtLocaleNumber, t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const loading = ref(false)
const data = ref<any>(null)
const q = ref('')

async function load() {
  loading.value = true
  try {
    const qs = q.value.trim() ? `?q=${encodeURIComponent(q.value.trim())}&limit=100` : '?limit=100'
    data.value = await api(`/api/v1/asce/connections${qs}`)
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      title="Connection States (Conntrack)"
      :subtitle="t('vw_conns.subtitle')"
      :status-label="t('vw_conns.count_label', { count: fmtLocaleNumber(data?.total_matching ?? 0) })"
      status-tone="ok"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <input class="input" v-model="q" :placeholder="t('vw_conns.filter_ph')" style="width:220px" @keyup.enter="load" />
        <button class="btn btn-primary" @click="load">{{ t('vw_conns.filter_btn') }}</button>
      </template>
    </PageHeader>

    <div class="grid g-3 mb-2">
      <MetricCard :label="t('vw_conns.matching')" :value="fmtLocaleNumber(data?.total_matching ?? 0)" :hint="data?.timestamp_epoch ? t('vw_conns.updated_hint', { time: fmtLocaleDate(data.timestamp_epoch) }) : ''" icon="activity" />
      <MetricCard :label="t('vw_conns.shown')" :value="fmtLocaleNumber(data?.returned ?? 0)" :hint="t('vw_conns.safe_paging')" icon="list" />
      <MetricCard :label="t('vw_conns.source')" value="Netfilter /proc" :hint="t('vw_conns.no_shell')" icon="shield" />
    </div>

    <div class="card">
      <div class="card-head"><strong>{{ t('vw_conns.active_title') }}</strong></div>
      <div class="tbl-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>{{ t('vw_conns.col_proto') }}</th>
              <th>{{ t('vw_conns.col_state') }}</th>
              <th>{{ t('vw_conns.col_src') }}</th>
              <th>{{ t('vw_conns.col_dst') }}</th>
              <th>{{ t('vw_conns.col_pkts') }}</th>
              <th>{{ t('vw_conns.col_bytes') }}</th>
              <th>{{ t('vw_conns.col_timeout') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(c, i) in (data?.connections || [])" :key="i">
              <td class="mono">{{ c.proto }}</td>
              <td><StatusPill :label="c.state || 'OPEN'" :tone="c.state === 'ESTABLISHED' ? 'ok' : 'muted'" /></td>
              <td class="mono">{{ c.src }}{{ c.sport ? ':' + c.sport : '' }}</td>
              <td class="mono">{{ c.dst }}{{ c.dport ? ':' + c.dport : '' }}</td>
              <td>{{ fmtLocaleNumber(c.packets) }}</td>
              <td>{{ fmtBytes(c.bytes) }}</td>
              <td>{{ c.timeout_secs }}s</td>
            </tr>
            <tr v-if="!(data?.connections || []).length">
              <td colspan="7" class="muted" style="text-align:center;padding:18px">{{ t('vw_conns.empty') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
