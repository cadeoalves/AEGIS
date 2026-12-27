<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, fmtEpoch, notify } from '../api/client'
import { t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('overview')
const loading = ref(false)
const data = ref<any>(null)
const egressTarget = ref('')
const quarForm = reactive({ ip: '', reason: t('vw_omnidefense.default_quar_reason'), ttl_secs: 1800 })
const challenge = ref<any>(null)
const challengeAnswer = ref('')
const challengeResult = ref<any>(null)
const lastSync = ref<any>(null)

const tabs = computed(() => [
  { id: 'overview', label: t('vw_omnidefense.tab_overview') },
  { id: 'egress', label: t('vw_omnidefense.tab_egress') },
  { id: 'lateral', label: t('vw_omnidefense.tab_lateral') },
  { id: 'containment', label: t('vw_omnidefense.tab_containment') },
  { id: 'challenge', label: t('vw_omnidefense.tab_challenge') },
  { id: 'entropy', label: t('vw_omnidefense.tab_entropy') },
  { id: 'integrity', label: t('vw_omnidefense.tab_integrity') },
  { id: 'guardians', label: t('vw_omnidefense.tab_guardians') },
])

async function load() {
  loading.value = true
  try {
    data.value = await api('/api/v1/omnidefense')
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function syncNft() {
  try {
    lastSync.value = await api('/api/v1/omnidefense/sync', 'POST', {})
    notify(lastSync.value.synced ? t('vw_omnidefense.sync_ok') : t('vw_omnidefense.sync_mode', { mode: lastSync.value.mode || 'dry-run' }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function addEgress() {
  if (!egressTarget.value.trim()) return
  try {
    const r = await api('/api/v1/omnidefense/egress', 'POST', { target: egressTarget.value.trim() })
    notify(t('vw_omnidefense.egress_added', { blocked: r.blocked }), 'ok')
    egressTarget.value = ''
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function removeEgress(target: string) {
  try {
    await api('/api/v1/omnidefense/egress/delete', 'POST', { target })
    notify(t('vw_omnidefense.egress_removed', { target }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function quarantine() {
  if (!quarForm.ip.trim()) return
  try {
    const r = await api('/api/v1/omnidefense/quarantine', 'POST', { ...quarForm })
    notify(t('vw_omnidefense.quarantined_ok', { ip: r.quarantined }), 'ok')
    quarForm.ip = ''
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function release(ip: string) {
  try {
    await api('/api/v1/omnidefense/quarantine/release', 'POST', { ip })
    notify(t('vw_omnidefense.released_ok', { ip }), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function issueChallenge() {
  try {
    challenge.value = await api('/api/v1/omnidefense/challenge/issue', 'POST', {})
    challengeAnswer.value = ''
    challengeResult.value = null
    notify(t('vw_omnidefense.challenge_issued'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function verifyChallenge() {
  if (!challenge.value?.challenge_id) return
  try {
    const r = await api('/api/v1/omnidefense/challenge/verify', 'POST', {
      challenge_id: challenge.value.challenge_id,
      answer: challengeAnswer.value,
    })
    challengeResult.value = { ok: true, ...r }
    notify(t('vw_omnidefense.challenge_verified'), 'ok')
    await load()
  } catch (e: any) {
    challengeResult.value = { ok: false, error: e.message }
    notify(e.message, 'err')
    await load()
  }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader
      :title="t('vw_omnidefense.title')"
      :subtitle="t('vw_omnidefense.subtitle')"
      :status-label="data?.egress_table || 'inet aegis_egress'"
      :status-tone="data?.entropy?.primary_healthy ? 'ok' : 'warn'"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-primary" @click="syncNft">{{ t('vw_omnidefense.sync_btn') }}</button>
      </template>
    </PageHeader>

    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_omnidefense.mc_egress')" :value="(data?.egress_blocks || []).length" hint="inet aegis_egress" icon="shield" tone="accent" />
      <MetricCard :label="t('vw_omnidefense.mc_quarantined')" :value="(data?.quarantined_devices || []).length" :hint="t('vw_omnidefense.mc_ttl_bounded')" icon="lock" :tone="(data?.quarantined_devices || []).length > 0 ? 'warn' : 'ok'" />
      <MetricCard :label="t('vw_omnidefense.mc_csprng')" :value="data?.entropy?.primary_healthy ? t('vw_omnidefense.healthy') : t('vw_omnidefense.unavailable')" hint="/dev/urandom" icon="cpu" :tone="data?.entropy?.primary_healthy ? 'ok' : 'err'" />
      <MetricCard :label="t('vw_omnidefense.mc_integrity')" :value="`${data?.integrity?.files_present ?? 0}/${data?.integrity?.files_checked ?? 0}`" :hint="t('vw_omnidefense.software_reported')" icon="check" tone="info" />
    </div>

    <div v-if="lastSync" class="notice mb-2" :class="lastSync.synced ? 'ok' : 'warn'">
      <strong>{{ t('vw_omnidefense.ipc_egress_sync') }}</strong>
      {{ t('vw_omnidefense.table_label') }} <code>{{ lastSync.table }}</code> — {{ lastSync.synced ? t('vw_omnidefense.synced_kernel') : t('vw_omnidefense.mode_label', { mode: lastSync.mode || 'dry-run' }) }}
      ({{ t('vw_omnidefense.sync_counts', { egress: lastSync.egress_blocks, quarantined: lastSync.quarantined }) }})
    </div>

    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'overview'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_omnidefense.overview_title') }}</h2><StatusPill :label="data?.containment_mode || 'assisted'" tone="info" /></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_omnidefense.col_subsystem') }}</th><th>{{ t('vw_omnidefense.col_protocol_table') }}</th><th>{{ t('vw_omnidefense.col_state') }}</th><th>{{ t('vw_omnidefense.col_scope') }}</th></tr></thead><tbody>
        <tr><td><strong>Egress Shield</strong></td><td class="mono">inet aegis_egress</td><td><StatusPill :label="data?.egress_enabled ? t('vw_omnidefense.status_active') : t('vw_omnidefense.status_disabled')" :tone="data?.egress_enabled ? 'ok' : 'muted'" /></td><td>{{ t('vw_omnidefense.egress_desc') }}</td></tr>
        <tr><td><strong>Lateral Shield</strong></td><td class="mono">VLAN / ACL</td><td><StatusPill :label="t('vw_omnidefense.topology_notice')" tone="warn" /></td><td>{{ data?.lateral_disclaimer }}</td></tr>
        <tr><td><strong>Autonomous Containment</strong></td><td class="mono">ACNP/1.0</td><td><StatusPill :label="data?.containment_mode || 'assisted'" tone="info" /></td><td>{{ t('vw_omnidefense.containment_desc') }}</td></tr>
        <tr><td><strong>Entropy Shield</strong></td><td class="mono">ACP/1.0</td><td><StatusPill :label="t('vw_omnidefense.challenge_stats', { passed: data?.challenge_stats?.passed ?? 0, rejected: data?.challenge_stats?.rejected ?? 0 })" tone="ok" /></td><td>{{ t('vw_omnidefense.challenge_desc') }}</td></tr>
        <tr><td><strong>Entropy Engine</strong></td><td class="mono">AEP/1.0</td><td><StatusPill :label="data?.entropy?.primary_healthy ? t('vw_omnidefense.csprng_ok') : t('vw_omnidefense.failure')" :tone="data?.entropy?.primary_healthy ? 'ok' : 'err'" /></td><td><code>/dev/urandom</code> {{ t('vw_omnidefense.urandom_desc') }}</td></tr>
        <tr><td><strong>Integrity Guard</strong></td><td class="mono">AIGP/1.0</td><td><StatusPill :label="t('vw_omnidefense.software_reported')" tone="info" /></td><td>{{ data?.integrity?.disclaimer }}</td></tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'egress'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_omnidefense.egress_title') }}</h2></div>
      <div class="notice warn mb-2">{{ t('vw_omnidefense.egress_notice_pre') }} <code>10.120.1.104</code>{{ t('vw_omnidefense.egress_notice_post') }}</div>
      <div class="flex mb-2" style="gap: 8px; max-width: 520px;">
        <input v-model="egressTarget" class="input mono" :placeholder="t('vw_omnidefense.egress_placeholder')" @keyup.enter="addEgress" />
        <button class="btn btn-primary" @click="addEgress">{{ t('vw_omnidefense.block_egress_btn') }}</button>
      </div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_omnidefense.col_destination') }}</th><th>{{ t('vw_omnidefense.col_action') }}</th></tr></thead><tbody>
        <tr v-if="!(data?.egress_blocks || []).length"><td colspan="2" class="card-sub">{{ t('vw_omnidefense.egress_empty') }}</td></tr>
        <tr v-for="ip in (data?.egress_blocks || [])" :key="ip">
          <td class="mono">{{ ip }}</td>
          <td><button class="btn btn-sm btn-sec" @click="removeEgress(ip)">{{ t('vw_omnidefense.remove') }}</button></td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'lateral'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_omnidefense.lateral_title') }}</h2><StatusPill :label="t('vw_omnidefense.lateral_req')" tone="warn" /></div>
      <div class="notice warn mb-2"><strong>{{ t('vw_omnidefense.lateral_limit_label') }}</strong> {{ data?.lateral_disclaimer }}</div>
      <p class="card-sub">{{ t('vw_omnidefense.lateral_desc') }}</p>
    </div>

    <div v-else-if="tab === 'containment'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_omnidefense.containment_title') }}</h2></div>
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_omnidefense.device_ip') }}</label><input v-model="quarForm.ip" class="input mono" placeholder="10.120.1.55" /></div>
        <div class="field"><label>{{ t('vw_omnidefense.reason') }}</label><input v-model="quarForm.reason" class="input" /></div>
        <div class="field"><label>{{ t('vw_omnidefense.ttl_secs') }}</label><input v-model.number="quarForm.ttl_secs" type="number" min="60" max="604800" class="input mono" /></div>
      </div>
      <button class="btn btn-primary mb-2" @click="quarantine">{{ t('vw_omnidefense.quarantine_btn') }}</button>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_omnidefense.col_ip') }}</th><th>{{ t('vw_omnidefense.col_reason') }}</th><th>{{ t('vw_omnidefense.col_actor') }}</th><th>{{ t('vw_omnidefense.col_expires') }}</th><th>{{ t('vw_omnidefense.col_action') }}</th></tr></thead><tbody>
        <tr v-if="!(data?.quarantined_devices || []).length"><td colspan="5" class="card-sub">{{ t('vw_omnidefense.quarantine_empty') }}</td></tr>
        <tr v-for="d in (data?.quarantined_devices || [])" :key="d.ip">
          <td class="mono">{{ d.ip }}</td>
          <td>{{ d.reason }}</td>
          <td class="mono">{{ d.actor }}</td>
          <td class="mono">{{ fmtEpoch(d.expires_at) }}</td>
          <td><button class="btn btn-sm btn-sec" @click="release(d.ip)">{{ t('vw_omnidefense.release_btn') }}</button></td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'challenge'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_omnidefense.challenge_title') }}</h2><StatusPill :label="tp('vw_omnidefense.active_count', data?.challenge_stats?.active ?? 0)" tone="info" /></div>
      <p class="card-sub mb-2">{{ t('vw_omnidefense.challenge_sub') }}</p>
      <button class="btn btn-primary mb-2" @click="issueChallenge">{{ t('vw_omnidefense.issue_challenge_btn') }}</button>
      <div v-if="challenge" class="card mb-2" style="background: var(--bg-soft);">
        <div><strong>{{ t('vw_omnidefense.challenge_id_label') }}</strong> <span class="mono">{{ challenge.challenge_id }}</span></div>
        <div class="mt-1"><strong>{{ t('vw_omnidefense.challenge_prompt_label') }}</strong> {{ challenge.prompt }}</div>
        <div class="flex mt-2" style="gap: 8px; max-width: 360px;">
          <input v-model="challengeAnswer" class="input mono" :placeholder="t('vw_omnidefense.answer_placeholder')" @keyup.enter="verifyChallenge" />
          <button class="btn btn-sec" @click="verifyChallenge">{{ t('vw_omnidefense.verify_btn') }}</button>
        </div>
      </div>
      <div v-if="challengeResult" class="notice" :class="challengeResult.ok ? 'ok' : 'err'">
        <strong v-if="challengeResult.ok">{{ t('vw_omnidefense.approved_label') }}</strong>
        <strong v-else>{{ t('vw_omnidefense.rejected_label') }}</strong>
        {{ challengeResult.ok ? t('vw_omnidefense.token_granted', { secs: challengeResult.expires_in_secs }) : challengeResult.error }}
      </div>
    </div>

    <div v-else-if="tab === 'entropy'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_omnidefense.entropy_title') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_omnidefense.col_source') }}</th><th>{{ t('vw_omnidefense.col_state') }}</th><th>{{ t('vw_omnidefense.col_role') }}</th></tr></thead><tbody>
        <tr><td class="mono">{{ data?.entropy?.primary_source }}</td><td><StatusPill :label="data?.entropy?.primary_healthy ? t('vw_omnidefense.healthy') : t('vw_omnidefense.error')" :tone="data?.entropy?.primary_healthy ? 'ok' : 'err'" /></td><td>{{ t('vw_omnidefense.entropy_primary_role') }}</td></tr>
        <tr><td class="mono">{{ 'TPM 2.0 (/dev/tpmrm0)' }}</td><td><StatusPill :label="data?.entropy?.tpm_2_0 ? t('vw_omnidefense.detected') : t('vw_omnidefense.absent')" :tone="data?.entropy?.tpm_2_0 ? 'ok' : 'muted'" /></td><td>{{ t('vw_omnidefense.entropy_tpm_role') }}</td></tr>
        <tr><td class="mono">{{ 'HWRNG (/dev/hwrng)' }}</td><td><StatusPill :label="data?.entropy?.hwrng ? t('vw_omnidefense.detected') : t('vw_omnidefense.absent')" :tone="data?.entropy?.hwrng ? 'ok' : 'muted'" /></td><td>{{ t('vw_omnidefense.entropy_hwrng_role') }}</td></tr>
        <tr><td class="mono">CPU RDRAND / RDSEED</td><td><StatusPill :label="`${data?.entropy?.cpu_rdrand ? 'RDRAND' : '-'} / ${data?.entropy?.cpu_rdseed ? 'RDSEED' : '-'}`" :tone="data?.entropy?.cpu_rdrand ? 'info' : 'muted'" /></td><td>{{ t('vw_omnidefense.entropy_cpu_role') }}</td></tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'integrity'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_omnidefense.integrity_title') }}</h2><StatusPill :label="data?.integrity?.mode || 'software_reported'" tone="info" /></div>
      <div class="notice warn mb-2">{{ data?.integrity?.disclaimer }} {{ t('vw_omnidefense.integrity_hw', { tpm: data?.integrity?.tpm_present ? t('vw_omnidefense.yes') : t('vw_omnidefense.no'), uefi: data?.integrity?.uefi_present ? t('vw_omnidefense.yes') : t('vw_omnidefense.no') }) }}</div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_omnidefense.col_file') }}</th><th>{{ t('vw_omnidefense.col_status') }}</th><th>SHA-256</th></tr></thead><tbody>
        <tr v-for="f in (data?.integrity?.files || [])" :key="f.path">
          <td class="mono">{{ f.path }}</td>
          <td><StatusPill :label="f.present ? t('vw_omnidefense.present') : t('vw_omnidefense.missing')" :tone="f.present ? 'ok' : 'warn'" /></td>
          <td class="mono" style="font-size: 11px;">{{ f.sha256 || '-' }}</td>
        </tr>
      </tbody></table></div>
    </div>

    <div v-else-if="tab === 'guardians'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_omnidefense.guardians_title') }}</h2></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_omnidefense.col_module') }}</th><th>{{ t('vw_omnidefense.col_state') }}</th><th>{{ t('vw_omnidefense.col_detail') }}</th></tr></thead><tbody>
        <tr><td><strong>{{ 'File Guardian (ClamAV)' }}</strong></td><td><StatusPill :label="data?.file_guardian?.clamav_installed ? t('vw_omnidefense.installed') : t('vw_omnidefense.not_installed')" :tone="data?.file_guardian?.clamav_installed ? 'ok' : 'muted'" /></td><td>{{ t('vw_omnidefense.clamav_detail') }}</td></tr>
        <tr><td><strong>{{ 'File Guardian (YARA)' }}</strong></td><td><StatusPill :label="data?.file_guardian?.yara_installed ? t('vw_omnidefense.installed') : t('vw_omnidefense.not_installed')" :tone="data?.file_guardian?.yara_installed ? 'ok' : 'muted'" /></td><td>{{ t('vw_omnidefense.yara_detail') }}</td></tr>
        <tr><td><strong>Data Guardian</strong></td><td><StatusPill :label="t('vw_omnidefense.no_tls_interception')" tone="info" /></td><td>{{ data?.data_guardian?.note }}</td></tr>
      </tbody></table></div>
    </div>
  </div>
</template>
