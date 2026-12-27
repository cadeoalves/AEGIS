<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import StatusPill from '../components/StatusPill.vue'
import ModalDialog from '../components/ModalDialog.vue'
import DrawerPanel from '../components/DrawerPanel.vue'

const loading = ref(false)
const fw = ref<any>(null)
const liveNft = ref<any>(null)
const showAdd = ref(false)
const previewText = ref('')
const showPreview = ref(false)
const form = reactive({ id: '', action: 'allow', direction: 'in', protocol: 'tcp', src: 'any', dst: 'any', dst_port: '443', comment: '' })

async function load() {
  loading.value = true
  try { const [f, n] = await Promise.all([api('/api/v1/firewall'), api('/api/v1/asce/nftables').catch(()=>null)]); fw.value = f; liveNft.value = n }
  catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function addRule() {
  try {
    await api('/api/v1/firewall/rules', 'POST', { ...form })
    notify(t('vw_firewall.rule_added'), 'ok')
    showAdd.value = false
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function delRule(id: string) {
  if (!confirm(t('vw_firewall.confirm_delete', { id }))) return
  try {
    await api('/api/v1/firewall/rules/delete', 'POST', { id })
    notify(t('vw_firewall.rule_deleted'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function preview() {
  try {
    const r = await api('/api/v1/firewall/preview', 'POST', {})
    previewText.value = r.nftables || r.ruleset || r.preview || ''
    showPreview.value = true
  } catch (e: any) { notify(e.message, 'err') }
}

async function applyPolicy() {
  try {
    const r = await api('/api/v1/firewall/apply', 'POST', { confirm_secs: 60 })
    notify(r.message || t('vw_firewall.policy_applied'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function rollback() {
  try {
    await api('/api/v1/firewall/rollback', 'POST', {})
    notify(t('vw_firewall.rollback_done'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader :title="t('vw_firewall.title')" :subtitle="t('vw_firewall.subtitle')" :status-label="fw?.table || 'inet aegis'" status-tone="info" :loading="loading" @refresh="load">
      <template #actions>
        <button class="btn btn-sec" @click="preview">{{ t('vw_firewall.btn_preview') }}</button>
        <button class="btn btn-danger" @click="rollback">{{ t('vw_firewall.btn_rollback') }}</button>
        <button class="btn btn-ok" @click="applyPolicy">{{ t('vw_firewall.btn_apply') }}</button>
        <button class="btn btn-primary" @click="showAdd = true">{{ t('vw_firewall.btn_new_rule') }}</button>
      </template>
    </PageHeader>
    <div class="card">
      <div class="tbl-wrap" v-if="(fw?.policy?.rules || fw?.rules || []).length">
        <table class="tbl"><thead><tr><th>ID</th><th>{{ t('vw_firewall.col_action') }}</th><th>{{ t('vw_firewall.col_dir') }}</th><th>{{ t('vw_firewall.col_proto') }}</th><th>{{ t('vw_firewall.col_src') }}</th><th>{{ t('vw_firewall.col_dst') }}</th><th>{{ t('vw_firewall.col_port') }}</th><th>{{ t('vw_firewall.col_comment') }}</th><th></th></tr></thead><tbody>
          <tr v-for="r in (fw?.policy?.rules || fw?.rules || [])" :key="r.id">
            <td class="mono">{{ r.id }}</td>
            <td><StatusPill :label="r.action" :tone="r.action === 'allow' || r.action === 'accept' ? 'ok' : 'err'" /></td>
            <td>{{ r.direction || 'in' }}</td>
            <td class="mono">{{ r.protocol || 'any' }}</td>
            <td class="mono">{{ r.src || 'any' }}</td>
            <td class="mono">{{ r.dst || 'any' }}</td>
            <td class="mono">{{ r.dst_port || '*' }}</td>
            <td>{{ r.comment || '-' }}</td>
            <td><button class="btn btn-sm btn-danger" @click="delRule(r.id)">{{ t('vw_firewall.btn_delete') }}</button></td>
          </tr>
        </tbody></table>
      </div>
      <div v-else class="empty"><strong>{{ t('vw_firewall.empty_rules_title') }}</strong>{{ t('vw_firewall.empty_rules_hint_pre') }} <em>{{ t('vw_firewall.btn_new_rule') }}</em> {{ t('vw_firewall.empty_rules_hint_post') }}</div>
    </div>
    <div class="card" style="margin-top:14px">
      <div class="flex" style="justify-content:space-between;margin-bottom:8px">
        <strong>{{ t('vw_firewall.live_title', { count: liveNft?.rule_count ?? 0 }) }}</strong>
        <span class="mono" style="font-size:11.5px;color:#64748b">{{ t('vw_firewall.live_counters', { wan: liveNft?.wan_drop_packets ?? 0, lan: liveNft?.lab_forwarded_packets ?? 0, snat: liveNft?.nat_snat_packets ?? 0 }) }}</span>
      </div>
      <div v-if="(liveNft?.rules || []).length" class="tbl-wrap">
        <table class="tbl">
          <thead><tr><th>{{ t('vw_firewall.col_table') }}</th><th>Chain</th><th>{{ t('vw_firewall.col_action') }}</th><th>Handle</th><th>{{ t('vw_firewall.col_comment') }}</th><th>{{ t('vw_firewall.col_packets') }}</th><th>Bytes</th></tr></thead>
          <tbody>
            <tr v-for="r in liveNft.rules" :key="`${r.table}-${r.chain}-${r.handle}`">
              <td class="mono">{{ r.family }} {{ r.table }}</td>
              <td class="mono">{{ r.chain }}</td>
              <td><StatusPill :label="r.action" :tone="r.action === 'drop' || r.action === 'reject' ? 'err' : (r.action === 'accept' ? 'ok' : 'warn')" /></td>
              <td class="mono">#{{ r.handle }}</td>
              <td>{{ r.comment || '—' }}</td>
              <td>{{ r.packets }}</td>
              <td>{{ r.bytes }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="empty">{{ t('vw_firewall.empty_live_prefix') }} <code>aegis-fw-agent</code>.</div>
    </div>
    <ModalDialog :open="showAdd" :title="t('vw_firewall.modal_title')" @close="showAdd = false">
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_firewall.field_id') }}</label><input v-model="form.id" class="input mono" placeholder="allow-https-lan" /></div>
        <div class="field"><label>{{ t('vw_firewall.col_action') }}</label><select v-model="form.action" class="select"><option value="allow">Allow</option><option value="drop">Drop</option><option value="reject">Reject</option></select></div>
        <div class="field"><label>{{ t('vw_firewall.field_proto') }}</label><select v-model="form.protocol" class="select"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option><option value="any">{{ t('vw_firewall.proto_any') }}</option></select></div>
        <div class="field"><label>{{ t('vw_firewall.field_dst_port') }}</label><input v-model="form.dst_port" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_firewall.col_src') }}</label><input v-model="form.src" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_firewall.col_dst') }}</label><input v-model="form.dst" class="input mono" /></div>
        <div class="field full"><label>{{ t('vw_firewall.col_comment') }}</label><input v-model="form.comment" class="input" /></div>
      </div>
      <template #footer><button class="btn btn-sec" @click="showAdd = false">{{ t('vw_firewall.btn_cancel') }}</button><button class="btn btn-primary" @click="addRule">{{ t('vw_firewall.btn_save_rule') }}</button></template>
    </ModalDialog>
    <DrawerPanel :open="showPreview" :title="t('vw_firewall.drawer_title')" :subtitle="t('vw_firewall.drawer_subtitle')" @close="showPreview = false">
      <pre class="raw-code">{{ previewText }}</pre>
    </DrawerPanel>
  </div>
</template>
