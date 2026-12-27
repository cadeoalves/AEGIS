<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { api, notify } from '../api/client'
import { t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import MetricCard from '../components/MetricCard.vue'
import StatusPill from '../components/StatusPill.vue'

const tab = ref('ping')
const loading = ref(false)
const ov = ref<any>(null)
const vals = ref<any[]>([])

const pingForm = reactive({ target: '10.120.1.1', count: 3, ipv6: false })
const pingOut = ref<any>(null)
const digForm = reactive({ domain: 'localhost', type: 'A', server: '', dnssec: false })
const digOut = ref<any>(null)
const routeTarget = ref('10.120.1.1')
const routeOut = ref<any>(null)
const tcpForm = reactive({ target: '127.0.0.1', port: 443 })
const tcpOut = ref<any>(null)
const capForm = reactive({ interface: 'lo', count: 10, proto: '', port: 0 })
const capOut = ref<any>(null)
const pcaps = ref<any[]>([])

const tabs = computed(() => [
  { id: 'ping', label: t('vw_diagnostics.tab_ping') },
  { id: 'dig', label: t('vw_diagnostics.tab_dig') },
  { id: 'tcp', label: t('vw_diagnostics.tab_tcp') },
  { id: 'neighbors', label: t('vw_diagnostics.tab_neighbors') },
  { id: 'routing', label: t('vw_diagnostics.tab_routing') },
  { id: 'links', label: t('vw_diagnostics.tab_links') },
  { id: 'capture', label: t('vw_diagnostics.tab_capture') },
  { id: 'validators', label: t('vw_diagnostics.tab_validators') },
])

async function load() {
  loading.value = true
  try {
    ov.value = await api('/api/v1/diagnostics/overview')
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function runPing() {
  try {
    pingOut.value = await api('/api/v1/diagnostics/ping', 'POST', { ...pingForm })
    notify(pingOut.value.ok ? t('vw_diagnostics.ping_ok') : t('vw_diagnostics.ping_no_reply'), pingOut.value.ok ? 'ok' : 'err')
  } catch (e: any) { notify(e.message, 'err') }
}

async function runDig() {
  try {
    digOut.value = await api('/api/v1/diagnostics/dig', 'POST', { ...digForm })
    notify(t('vw_diagnostics.dig_ok'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function runRouteGet() {
  try { routeOut.value = await api('/api/v1/diagnostics/route-get', 'POST', { target: routeTarget.value }) }
  catch (e: any) { notify(e.message, 'err') }
}

async function runTcpCheck() {
  try {
    tcpOut.value = await api('/api/v1/diagnostics/tcp-check', 'POST', { ...tcpForm })
    notify(tcpOut.value.ok ? t('vw_diagnostics.tcp_ok') : t('vw_diagnostics.tcp_fail'), tcpOut.value.ok ? 'ok' : 'err')
  } catch (e: any) { notify(e.message, 'err') }
}

async function loadPcaps() { try { const r = await api('/api/v1/diagnostics/captures'); pcaps.value = r.captures || [] } catch {} }
async function genPcap() {
  try {
    const r = await api('/api/v1/diagnostics/pcap', 'POST', { ...capForm, port: capForm.port || undefined, proto: capForm.proto || undefined })
    notify(t('vw_diagnostics.pcap_saved', { file: r.file, size: r.size_bytes }), 'ok')
    await loadPcaps()
  } catch (e: any) { notify(e.message, 'err') }
}
async function runCapture() {
  try {
    capOut.value = await api('/api/v1/diagnostics/capture', 'POST', { ...capForm, port: capForm.port || undefined, proto: capForm.proto || undefined })
    notify(t('vw_diagnostics.capture_ok'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function loadValidators() {
  try {
    const r = await api('/api/v1/diagnostics/validators')
    vals.value = r.validators || []
    notify(t('vw_diagnostics.validators_ok'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

onMounted(() => { load(); loadPcaps() })
</script>
<template>
  <div>
    <PageHeader :title="t('vw_diagnostics.title')" :subtitle="t('vw_diagnostics.subtitle')" :status-label="tp('vw_diagnostics.interfaces_count', (ov?.interfaces || []).length)" status-tone="info" :loading="loading" @refresh="load" />

    <div class="grid g-4 mb-2">
      <MetricCard :label="t('vw_diagnostics.mc_interfaces')" :value="(ov?.interfaces || []).length" icon="network" tone="accent" />
      <MetricCard :label="t('vw_diagnostics.mc_tools')" :value="(ov?.tools || []).filter((x:any) => x.installed).length" :hint="t('vw_diagnostics.mc_tools_hint', { total: (ov?.tools || []).length })" icon="terminal" tone="ok" />
      <MetricCard :label="t('vw_diagnostics.mc_conntrack')" :value="ov?.conntrack_count ?? t('common.na')" icon="activity" tone="info" />
      <MetricCard :label="t('vw_diagnostics.mc_validators')" :value="vals.length ? `${vals.filter((v:any)=>v.valid).length}/${vals.length}` : t('vw_diagnostics.ready')" :hint="t('vw_diagnostics.real_exec')" icon="check" tone="ok" />
    </div>

    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'ping'" class="card">
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_diagnostics.host_or_ip') }}</label><input v-model="pingForm.target" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_diagnostics.packets_1_4') }}</label><input v-model.number="pingForm.count" type="number" min="1" max="4" class="input mono" /></div>
      </div>
      <div class="switch-row mb-2"><div><strong>{{ t('vw_diagnostics.use_ipv6') }}</strong><span>{{ t('vw_diagnostics.direct_no_shell') }}</span></div><input type="checkbox" class="toggle" v-model="pingForm.ipv6" /></div>
      <button class="btn btn-primary mb-2" @click="runPing">{{ t('vw_diagnostics.run_ping') }}</button>
      <pre v-if="pingOut" class="raw-code">{{ pingOut.output }}</pre>
    </div>

    <div v-else-if="tab === 'dig'" class="card">
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_diagnostics.domain') }}</label><input v-model="digForm.domain" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_diagnostics.record_type') }}</label><select v-model="digForm.type" class="select mono"><option>A</option><option>AAAA</option><option>MX</option><option>TXT</option><option>PTR</option><option>NS</option><option>CNAME</option><option>SOA</option></select></div>
        <div class="field"><label>{{ t('vw_diagnostics.resolver_opt') }}</label><input v-model="digForm.server" class="input mono" placeholder="127.0.0.1" /></div>
      </div>
      <div class="switch-row mb-2"><div><strong>{{ t('vw_diagnostics.request_dnssec') }}</strong><span>{{ t('vw_diagnostics.verify_rrsig') }}</span></div><input type="checkbox" class="toggle" v-model="digForm.dnssec" /></div>
      <button class="btn btn-primary mb-2" @click="runDig">{{ t('vw_diagnostics.run_dig') }}</button>
      <pre v-if="digOut" class="raw-code">{{ digOut.output }}</pre>
    </div>

    <div v-else-if="tab === 'tcp'" class="card">
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_diagnostics.host_or_ip') }}</label><input v-model="tcpForm.target" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_diagnostics.tcp_port') }}</label><input v-model.number="tcpForm.port" type="number" min="1" max="65535" class="input mono" /></div>
      </div>
      <button class="btn btn-primary mb-2" @click="runTcpCheck">{{ t('vw_diagnostics.run_tcp') }}</button>
      <pre v-if="tcpOut" class="raw-code">{{ tcpOut.output }}</pre>
    </div>

    <div v-else-if="tab === 'neighbors'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_diagnostics.arp_ndp_title') }}</h2></div>
      <pre class="raw-code">{{ ov?.neighbors || t('vw_diagnostics.no_entries') }}</pre>
    </div>

    <div v-else-if="tab === 'routing'" class="card">
      <div class="flex mb-2" style="gap: 8px; max-width: 440px;">
        <input v-model="routeTarget" class="input mono" :placeholder="t('vw_diagnostics.dest_ip')" />
        <button class="btn btn-primary" @click="runRouteGet">ip route get</button>
      </div>
      <pre v-if="routeOut" class="raw-code mb-2">{{ routeOut.output }}</pre>
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_diagnostics.routes_v4') }}</h2></div>
      <pre class="raw-code mb-2">{{ ov?.routes_v4 || '-' }}</pre>
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_diagnostics.routes_v6') }}</h2></div>
      <pre class="raw-code">{{ ov?.routes_v6 || '-' }}</pre>
    </div>

    <div v-else-if="tab === 'links'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_diagnostics.link_stats') }}</h2></div>
      <pre class="raw-code mb-2">{{ ov?.links || '-' }}</pre>
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_diagnostics.listening_sockets') }}</h2></div>
      <pre class="raw-code">{{ ov?.sockets || '-' }}</pre>
    </div>

    <div v-else-if="tab === 'capture'" class="card">
      <div class="notice warn mb-2">{{ t('vw_diagnostics.capture_notice_pre') }}<code>aegis-fw-agent</code>{{ t('vw_diagnostics.capture_notice_post') }}</div>
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_diagnostics.iface') }}</label><select v-model="capForm.interface" class="select mono"><option v-for="i in (ov?.interfaces || ['lo'])" :key="i" :value="i">{{ i }}</option></select></div>
        <div class="field"><label>{{ t('vw_diagnostics.packets_1_50') }}</label><input v-model.number="capForm.count" type="number" min="1" max="50" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_diagnostics.protocol') }}</label><select v-model="capForm.proto" class="select mono"><option value="">{{ t('vw_diagnostics.proto_all') }}</option><option value="tcp">tcp</option><option value="udp">udp</option><option value="icmp">icmp</option><option value="icmp6">icmp6</option><option value="arp">arp</option></select></div>
        <div class="field"><label>{{ t('vw_diagnostics.port_opt') }}</label><input v-model.number="capForm.port" type="number" min="0" max="65535" class="input mono" /></div>
      </div>
      <div class="flex mb-2" style="gap:8px"><button class="btn btn-primary" @click="runCapture">{{ t('vw_diagnostics.capture_text') }}</button><button class="btn btn-sec" @click="genPcap">{{ t('vw_diagnostics.generate_pcap') }}</button></div><div v-if="pcaps.length" class="tbl-wrap mb-2"><table class="tbl"><thead><tr><th>{{ t('vw_diagnostics.col_pcap_file') }}</th><th>{{ t('vw_diagnostics.col_size') }}</th><th>{{ t('vw_diagnostics.col_download') }}</th></tr></thead><tbody><tr v-for="c in pcaps" :key="c.name"><td class="mono">{{ c.name }}</td><td class="mono">{{ c.size_bytes }} B</td><td><a class="btn btn-sm btn-sec" :href="`/api/v1/diagnostics/captures/${c.name}/download`" target="_blank">{{ t('vw_diagnostics.download_pcap') }}</a></td></tr></tbody></table></div>
      <pre v-if="capOut" class="raw-code">{{ capOut.output }}</pre>
    </div>

    <div v-else-if="tab === 'validators'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_diagnostics.validators_title') }}</h2><button class="btn btn-primary" @click="loadValidators">{{ t('vw_diagnostics.run_all_now') }}</button></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_diagnostics.col_service') }}</th><th>{{ t('vw_diagnostics.col_installed') }}</th><th>{{ t('vw_diagnostics.col_syntax') }}</th><th>{{ t('vw_diagnostics.col_output') }}</th></tr></thead><tbody>
        <tr v-if="!vals.length"><td colspan="4" class="card-sub">{{ t('vw_diagnostics.validators_empty') }}</td></tr>
        <tr v-for="v in vals" :key="v.service">
          <td class="mono"><strong>{{ v.service }}</strong></td>
          <td><StatusPill :label="v.installed ? t('vw_diagnostics.yes') : t('vw_diagnostics.no')" :tone="v.installed ? 'ok' : 'muted'" /></td>
          <td><StatusPill :label="v.valid === true ? t('vw_diagnostics.valid') : v.valid === false ? t('vw_diagnostics.warn_err') : '-'" :tone="v.valid === true ? 'ok' : v.valid === false ? 'warn' : 'muted'" /></td>
          <td class="mono" style="font-size:11px;white-space:pre-wrap">{{ v.output }}</td>
        </tr>
      </tbody></table></div>
    </div>
  </div>
</template>
