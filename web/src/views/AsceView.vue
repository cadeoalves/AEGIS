<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, notify } from '../api/client'
import { fmtLocaleDate, fmtLocaleNumber, t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const loading = ref(false)
const rec = ref<any>(null)
const preview = ref<any>(null)

function tone(st: string) {
  if (st === 'IN_SYNC') return 'ok'
  if (st === 'UNMANAGED' || st === 'PENDING_CHANGES') return 'warn'
  if (st === 'DRIFT_DETECTED' || st === 'FAILED') return 'err'
  return 'muted'
}

async function load() {
  loading.value = true
  try {
    rec.value = await api('/api/v1/asce/reconcile')
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function runPreview() {
  try {
    preview.value = await api('/api/v1/asce/import/preview', 'POST', {})
    notify(t('vw_asce.preview_done'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function runImport() {
  try {
    const r = await api('/api/v1/asce/import/apply', 'POST', {})
    rec.value = r.reconciliation
    preview.value = null
    notify(t('vw_asce.import_done'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>

<template>
  <div>
    <PageHeader
      title="ASCE — State & Reconciliation"
      :subtitle="t('vw_asce.subtitle')"
      :status-label="rec?.overall_status || 'UNKNOWN'"
      :status-tone="tone(rec?.overall_status || 'UNKNOWN')"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-sec" @click="runPreview">{{ t('vw_asce.preview_btn') }}</button>
        <button class="btn btn-primary" @click="runImport">{{ t('vw_asce.import_btn') }}</button>
      </template>
    </PageHeader>

    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_asce.overall')" :value="rec?.overall_status || 'UNKNOWN'" :tone="tone(rec?.overall_status || 'UNKNOWN')" :hint="rec?.timestamp_epoch ? t('vw_asce.collected', { time: fmtLocaleDate(rec.timestamp_epoch) }) : ''" icon="layers" />
      <MetricCard label="IN_SYNC" :value="fmtLocaleNumber(rec?.in_sync ?? 0)" tone="ok" :hint="t('vw_asce.sync_hint')" icon="shield" />
      <MetricCard label="DRIFT_DETECTED" :value="fmtLocaleNumber(rec?.drift_detected ?? 0)" :tone="(rec?.drift_detected ?? 0) > 0 ? 'err' : 'ok'" :hint="t('vw_asce.drift_hint')" icon="activity" />
      <MetricCard label="UNMANAGED" :value="fmtLocaleNumber(rec?.unmanaged ?? 0)" :tone="(rec?.unmanaged ?? 0) > 0 ? 'warn' : 'ok'" :hint="t('vw_asce.unmanaged_hint')" icon="server" />
    </div>

    <div class="card">
      <div class="card-head"><strong>{{ t('vw_asce.subsystems') }}</strong></div>
      <div class="tbl-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>{{ t('vw_asce.col_sub') }}</th>
              <th>{{ t('vw_asce.col_svc') }}</th>
              <th>{{ t('vw_asce.col_file') }}</th>
              <th>{{ t('vw_asce.col_state') }}</th>
              <th>{{ t('vw_asce.col_sha') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in (rec?.subsystems || [])" :key="s.id">
              <td style="font-weight:600">{{ s.label }}</td>
              <td class="mono">{{ s.service }}</td>
              <td class="mono" style="font-size:12px">{{ s.path }}</td>
              <td><StatusPill :label="s.status" :tone="tone(s.status)" /></td>
              <td class="mono" style="font-size:11px">{{ s.observed_sha256 ? s.observed_sha256.slice(0, 16) + '…' : '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-if="preview" class="card" style="margin-top:14px">
      <div class="card-head"><strong>{{ t('vw_asce.preview_hdr') }}</strong></div>
      <div style="padding:12px 14px;font-size:13px">
        <p style="margin:0 0 6px"><strong>{{ t('vw_asce.dhcp_detected') }}</strong> {{ preview.dhcpv4_discovered?.service_unit }} ({{ preview.dhcpv4_discovered?.service_state }}) — <code>{{ preview.dhcpv4_discovered?.interface }}</code>, <code>{{ preview.dhcpv4_discovered?.pool_start }}–{{ preview.dhcpv4_discovered?.pool_end }}</code>, gateway <code>{{ preview.dhcpv4_discovered?.gateway }}</code>, MTU <code>{{ preview.dhcpv4_discovered?.mtu }}</code>, {{ t('vw_asce.active_leases') }}: <strong>{{ (preview.dhcpv4_discovered?.leases || []).length }}</strong>.</p>
        <p style="margin:0"><strong>{{ t('vw_asce.ifaces_detected') }}</strong> {{ (preview.interfaces_discovered || []).map((i:any) => `${i.ifname} (${i.role})`).join(', ') }}</p>
      </div>
    </div>
  </div>
</template>
