<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { api, notify, streamAiChat } from '../api/client'
import { fmtLocaleNumber, t, tp } from '../i18n'
import PageHeader from '../components/PageHeader.vue'
import TabBar from '../components/TabBar.vue'
import StatusPill from '../components/StatusPill.vue'
import MetricCard from '../components/MetricCard.vue'

const tab = ref('assistant')
const loading = ref(false)
const data = ref<any>(null)
const models = ref<any[]>([])
const discovering = ref(false)
const saving = ref(false)
const discoveryError = ref('')
let discoveryId = 0
const catalog = computed<any[]>(() => data.value?.config?.provider_catalog || [])
const preset = computed(() => catalog.value.find(p => p.id === form.provider))
const savedKey = computed(() => !!data.value?.config?.has_api_key && data.value.config.provider === form.provider && data.value.config.endpoint === form.endpoint)
const canDiscover = computed(() => form.provider !== 'disabled' && !!form.endpoint && (!preset.value?.needs_key || !!form.api_key.trim() || savedKey.value))
const canSave = computed(() => form.provider === 'disabled' || (!!form.model && canDiscover.value))
function invalidateModels() {
  discoveryId++
  discovering.value = false
  models.value = []
  discoveryError.value = ''
}
function selectProvider() {
  invalidateModels()
  form.endpoint = preset.value?.endpoint || ''
  form.model = ''
  form.api_key = ''
  lastKeyAttempt = ''
  form.allow_private_endpoint = false
  if (canDiscover.value) void loadModels()
}
function endpointChanged() {
  invalidateModels()
  form.model = ''
  form.api_key = ''
  if (canDiscover.value) void loadModels()
}
let lastKeyAttempt = ''
function keyInput() {
  invalidateModels()
  form.model = ''
  lastKeyAttempt = ''
}
function keyChanged() {
  // Paste triggers input followed by change on blur; avoid requesting twice.
  if (lastKeyAttempt === form.api_key) return
  lastKeyAttempt = form.api_key
  if (canDiscover.value) void loadModels()
}
function onKeyPaste() { window.setTimeout(keyChanged, 0) }

const prompt = ref('')
const streaming = ref(false)
const messages = ref<{ role: 'user' | 'ai'; text: string; meta?: string }[]>([
  { role: 'ai', text: t('vw_ai.welcome_msg'), meta: t('vw_ai.meta_local') },
])
const form = reactive({
  provider: 'disabled',
  mode: 'advisory',
  endpoint: '',
  model: '',
  timeout_secs: 15,
  max_tokens: 1024,
  temperature: 0.2,
  token_budget_daily: 100000,
  fallback_local: true,
  allow_private_endpoint: false,
  api_key: '',
})

const tabs = computed(() => [
  { id: 'assistant', label: t('vw_ai.tab_assistant') },
  { id: 'providers', label: t('vw_ai.tab_providers') },
  { id: 'models', label: t('vw_ai.tab_models') },
  { id: 'local', label: t('vw_ai.tab_local') },
  { id: 'policies', label: t('vw_ai.tab_policies') },
  { id: 'history', label: t('vw_ai.tab_history') },
  { id: 'privacy', label: t('vw_ai.tab_privacy') },
])
const activeTabLabel = computed(() => tabs.value.find(tb => tb.id === tab.value)?.label || '')

async function load() {
  loading.value = true
  try {
    const r = await api('/api/v1/ai')
    data.value = r
    const c = r.config || {}
    if (form.provider !== c.provider || form.endpoint !== c.endpoint) invalidateModels()
    Object.assign(form, {
      provider: c.provider || 'disabled',
      mode: c.mode || 'advisory',
      endpoint: c.endpoint || '',
      model: c.model || '',
      timeout_secs: c.timeout_secs || 15,
      max_tokens: c.max_tokens || 1024,
      temperature: c.temperature ?? 0.2,
      token_budget_daily: c.token_budget_daily || 100000,
      fallback_local: c.fallback_local ?? true,
      allow_private_endpoint: !!c.allow_private_endpoint,
      api_key: '',
    })
  } catch (e: any) { notify(e.message, 'err') }
  finally { loading.value = false }
}

async function saveProvider() {
  try {
    saving.value = true
    const saved = await api('/api/v1/ai/config', 'POST', { ...form })
    if (saved.mode !== form.mode) {
      await load()
      notify(t('vw_ai.mode_save_failed'), 'err')
      return
    }
    notify(t('vw_ai.provider_saved'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
  finally { saving.value = false }
}

const containForm = reactive({ ip: '', reason: '', ttl_secs: 300 })

async function runContain() {
  try {
    await api('/api/v1/ai/contain', 'POST', { ...containForm })
    notify(t('vw_ai.contain_ok'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function rollbackContain() {
  try {
    await api('/api/v1/ai/contain/rollback', 'POST', { ip: containForm.ip })
    notify(t('vw_ai.contain_rollback_ok'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function emergencyStopAi() {
  try {
    await api('/api/v1/ai/config', 'POST', { mode: 'disabled' })
    form.mode = 'disabled'
    notify(t('vw_ai.emergency_stop_ok'), 'ok')
    await load()
  } catch (e: any) { notify(e.message, 'err') }
}

async function testProvider() {
  if (tab.value === 'providers' || tab.value === 'models') {
    await loadModels(true)
    return
  }
  try {
    const r = await api('/api/v1/ai/test', 'POST', {})
    notify(r.ok ? t('vw_ai.test_ok') : t('vw_ai.test_warn'), r.ok ? 'ok' : 'info')
  } catch (e: any) { notify(e.message, 'err') }
}

async function loadModels(test = false) {
  if (!canDiscover.value || discovering.value) return
  const id = ++discoveryId
  discovering.value = true
  discoveryError.value = ''
  try {
    const r = await api(test ? '/api/v1/ai/test' : '/api/v1/ai/models', 'POST', { ...form })
    if (id !== discoveryId) return
    models.value = (r.models || []).filter((m: any) => m && m.id && m.supports_text_generation !== false)
    if (!models.value.some(m => m.id === form.model)) form.model = ''
    if (models.value.length === 1) form.model = models.value[0].id
    notify(tp('vw_ai.models_listed', models.value.length, { provider: r.provider }), 'ok')
  } catch (e: any) {
    if (id === discoveryId) { discoveryError.value = e.message; models.value = []; form.model = ''; notify(e.message, 'err') }
  } finally { if (id === discoveryId) discovering.value = false }
}

watch(tab, value => {
  if (['providers', 'models'].includes(value) && !models.value.length && canDiscover.value) void loadModels()
})

async function sendMsg() {
  const q = prompt.value.trim()
  if (!q || streaming.value) return
  messages.value.push({ role: 'user', text: q })
  prompt.value = ''
  const idx = messages.value.push({ role: 'ai', text: '', meta: t('vw_ai.streaming_meta') }) - 1
  streaming.value = true
  try {
    await streamAiChat(
      q,
      (m) => {
        messages.value[idx].meta = m.provider_error
          ? t('vw_ai.source_meta_fallback', { source: m.source })
          : t('vw_ai.source_meta', { source: m.source })
      },
      (d) => { messages.value[idx].text += d },
      () => { streaming.value = false },
    )
  } catch (e: any) {
    messages.value[idx].text = t('vw_ai.error_prefix', { msg: e.message })
    messages.value[idx].meta = t('vw_ai.meta_error')
    streaming.value = false
  }
}

onMounted(load)
</script>
<template>
  <div>
    <PageHeader
      :title="t('vw_ai.title')"
      :subtitle="t('vw_ai.subtitle')"
      :status-label="`${form.provider} · ${form.mode}`"
      :status-tone="form.provider === 'disabled' ? 'info' : 'ok'"
      :loading="loading"
      @refresh="load"
    >
      <template #actions>
        <button class="btn btn-sec" @click="testProvider">{{ t('vw_ai.test_provider') }}</button>
      </template>
    </PageHeader>
    <TabBar v-model="tab" :tabs="tabs" />

    <div v-if="tab === 'assistant'" class="card">
      <div class="chat-box">
        <div class="chat-msgs">
          <div v-for="(m, i) in messages" :key="i" class="msg" :class="m.role">
            <div>{{ m.text }}</div>
            <div v-if="m.meta" class="msg-meta" :style="m.role === 'user' ? 'color:rgba(255,255,255,0.75)' : ''">{{ m.meta }}</div>
          </div>
        </div>
        <form class="chat-bar" @submit.prevent="sendMsg">
          <input v-model="prompt" class="input" :placeholder="t('vw_ai.chat_placeholder')" :disabled="streaming" />
          <button class="btn btn-primary" type="submit" :disabled="streaming || !prompt.trim()">{{ streaming ? t('vw_ai.generating') : t('vw_ai.send') }}</button>
        </form>
      </div>
      <div class="flex flex-wrap mt-2">
        <button class="chip" @click="prompt = t('vw_ai.chip_summary_prompt')">{{ t('vw_ai.chip_summary') }}</button>
        <button class="chip" @click="prompt = t('vw_ai.chip_pdf_prompt')">{{ t('vw_ai.chip_pdf') }}</button>
        <button class="chip" @click="prompt = t('vw_ai.chip_bruteforce_prompt')">{{ t('vw_ai.chip_bruteforce') }}</button>
      </div>
    </div>

    <div v-else-if="tab === 'providers'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_ai.provider_config_title') }}</h2><StatusPill :label="savedKey ? t('vw_ai.key_stored') : t('vw_ai.no_external_key')" :tone="savedKey ? 'ok' : 'muted'" /></div>
      <div class="form-grid">
        <div class="field"><label>{{ t('vw_ai.provider_label') }}</label>
          <select v-model="form.provider" class="select" @change="selectProvider">
            <option value="disabled">{{ t('vw_ai.provider_disabled') }}</option>
            <option value="ollama">{{ t('vw_ai.provider_ollama') }}</option>
            <option value="openai">OpenAI</option>
            <option value="anthropic">Anthropic</option>
            <option value="gemini">Google Gemini</option>
            <option value="openai_compatible">OpenAI-Compatible</option>
          </select>
        </div>
        <div class="field"><label>{{ t('vw_ai.mode_label') }}</label>
          <select v-model="form.mode" class="select">
            <option value="disabled">{{ t('vw_ai.mode_disabled') }}</option>
            <option value="monitoring">{{ t('vw_ai.mode_monitoring') }}</option>
            <option value="advisory">{{ t('vw_ai.mode_advisory') }}</option>
            <option value="assisted">{{ t('vw_ai.mode_assisted') }}</option>
            <option value="explicit_autonomous">{{ t('vw_ai.mode_autonomous') }}</option>
            <option value="high_security">{{ t('vw_ai.mode_high_security') }}</option>
          </select>
        </div>
        <div v-if="form.provider !== 'disabled'" class="field"><label>{{ t('vw_ai.endpoint_label') }}</label><input v-model="form.endpoint" class="input mono" :readonly="preset?.fixed_endpoint" :placeholder="t('vw_ai.endpoint_placeholder')" @input="invalidateModels" @change="endpointChanged" /></div>
        <div v-if="preset?.needs_key" class="field"><label>{{ t('vw_ai.apikey_label') }}</label><input v-model="form.api_key" type="password" class="input" autocomplete="new-password" :placeholder="savedKey ? t('vw_ai.apikey_kept') : t('vw_ai.apikey_optional')" @input="keyInput" @change="keyChanged" @paste="onKeyPaste" /></div>
        <div v-if="form.provider !== 'disabled'" class="field"><label>{{ t('vw_ai.model_label') }}</label>
          <select v-model="form.model" class="select" :disabled="discovering || !models.length">
            <option value="">{{ discovering ? t('vw_ai.discovering') : t('vw_ai.choose_model') }}</option>
            <option v-if="form.model && !models.some(m => m.id === form.model)" :value="form.model">{{ form.model }}</option>
            <option v-for="m in models" :key="m.id" :value="m.id">{{ m.display_name || m.id }}{{ m.display_name && m.display_name !== m.id ? ' (' + m.id + ')' : '' }}</option>
          </select>
          <span v-if="discoveryError" class="notice warn">{{ discoveryError }}</span>
        </div>
        <div class="field"><label>{{ t('vw_ai.timeout_label') }}</label><input v-model.number="form.timeout_secs" type="number" min="2" max="60" class="input" /></div>
        <div class="field"><label>{{ t('vw_ai.max_tokens_label') }}</label><input v-model.number="form.max_tokens" type="number" min="64" max="4096" class="input" /></div>
        <div class="field"><label>{{ t('vw_ai.temperature_label') }}</label><input v-model.number="form.temperature" type="number" step="0.1" min="0" max="2" class="input" /></div>
      </div>
      <div class="switch-row mt-2"><div><strong>{{ t('vw_ai.fallback_title') }}</strong><span>{{ t('vw_ai.fallback_desc') }}</span></div><input type="checkbox" class="toggle" v-model="form.fallback_local" /></div>
      <div v-if="form.provider !== 'disabled' && !preset?.fixed_endpoint" class="switch-row mt-1"><div><strong>{{ t('vw_ai.private_ep_title') }}</strong><span>{{ t('vw_ai.private_ep_desc') }}</span></div><input type="checkbox" class="toggle" v-model="form.allow_private_endpoint" @change="invalidateModels" /></div>
      <div class="mt-2 flex"><button class="btn btn-primary" @click="saveProvider" :disabled="saving || discovering || !canSave">{{ t('vw_ai.save_provider') }}</button><button class="btn btn-sec" @click="testProvider" :disabled="discovering || !canDiscover">{{ t('vw_ai.test_connection') }}</button><button class="btn btn-sec" @click="loadModels()" :disabled="discovering || !canDiscover">{{ t('vw_ai.list_models') }}</button></div>
    </div>

    <div v-else-if="tab === 'models'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_ai.available_models') }}</h2><button class="btn btn-sm btn-primary" @click="loadModels()" :disabled="discovering || !canDiscover">{{ t('vw_ai.refresh_list') }}</button></div>
      <div v-if="models.length" class="grid g-3">
        <div v-for="m in models" :key="m.id || m" class="switch-row"><div><strong class="mono">{{ m.id || m }}</strong><div v-if="m.capabilities?.length" class="muted" style="font-size:11px">{{ m.capabilities.join(', ') }}</div></div><button class="btn btn-sm btn-sec" @click="form.model = m.id || m; tab = 'providers'">{{ t('vw_ai.use_model') }}</button></div>
      </div>
      <div v-else class="empty">{{ t('vw_ai.models_empty', { provider: form.provider }) }}</div>
    </div>

    <div v-else-if="tab === 'local'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_ai.local_title') }}</h2><StatusPill :label="t('vw_ai.always_available')" tone="ok" /></div>
      <p style="color:var(--text-secondary)">{{ t('vw_ai.local_desc') }}</p>
    </div>

    <div v-else-if="tab === 'history'" class="card">
      <div class="card-hdr"><h2 class="card-title">{{ t('vw_ai.history_title') }}</h2></div>
      <div class="grid g-3 mb-2">
        <MetricCard :label="t('vw_ai.total_calls')" :value="(data?.config?.history || []).length" icon="activity" tone="accent" />
        <MetricCard :label="t('vw_ai.daily_budget')" :value="fmtLocaleNumber(form.token_budget_daily)" :hint="t('vw_ai.tokens_hint')" icon="gauge" tone="accent" />
        <MetricCard :label="t('vw_ai.active_provider')" :value="form.provider" :hint="form.model || t('vw_ai.default_model')" icon="sparkles" tone="ok" />
      </div>
      <div v-if="(data?.config?.history || []).length" class="tbl-wrap"><table class="tbl"><thead><tr><th>{{ t('vw_ai.col_provider') }}</th><th>{{ t('vw_ai.col_model') }}</th><th>{{ t('vw_ai.col_latency') }}</th><th>{{ t('vw_ai.col_tokens') }}</th><th>{{ t('vw_ai.col_status') }}</th><th>{{ t('vw_ai.col_note') }}</th></tr></thead><tbody>
        <tr v-for="(h, i) in data.config.history" :key="i"><td>{{ h.provider }}</td><td class="mono">{{ h.model }}</td><td>{{ h.latency_ms }} ms</td><td>{{ h.tokens_est ?? 0 }}</td><td><StatusPill :label="h.ok ? t('vw_ai.status_ok') : t('vw_ai.status_err')" :tone="h.ok ? 'ok' : 'err'" /></td><td>{{ h.note }}</td></tr>
      </tbody></table></div>
      <div v-else class="empty">{{ t('vw_ai.history_empty') }}</div>
    </div>

    <div v-else-if="tab === 'policies'" class="card">
      <div class="card-hdr">
        <h2 class="card-title">{{ t('vw_ai.tab_policies') }}</h2>
        <button class="btn btn-sm btn-danger" @click="emergencyStopAi">{{ t('vw_ai.emergency_stop_btn') }}</button>
      </div>
      <div class="notice ok mb-2"><strong>{{ t('vw_ai.safety_title') }}</strong> {{ t('vw_ai.safety_desc') }}</div>
      <div class="form-grid mb-2">
        <div class="field"><label>{{ t('vw_ai.contain_ip') }}</label><input v-model="containForm.ip" class="input mono" placeholder="203.0.113.50" /></div>
        <div class="field"><label>{{ t('vw_ai.contain_ttl') }}</label><input v-model.number="containForm.ttl_secs" type="number" class="input mono" /></div>
        <div class="field"><label>{{ t('vw_ai.contain_reason') }}</label><input v-model="containForm.reason" class="input" /></div>
      </div>
      <div class="flex" style="gap:8px">
        <button class="btn btn-primary" @click="runContain">{{ t('vw_ai.contain_btn') }}</button>
        <button class="btn btn-sec" @click="rollbackContain">{{ t('vw_ai.contain_rollback_btn') }}</button>
      </div>
    </div>

    <div v-else class="card">
      <div class="card-hdr"><h2 class="card-title">{{ activeTabLabel }}</h2></div>
      <div class="notice ok"><strong>{{ t('vw_ai.safety_title') }}</strong> {{ t('vw_ai.safety_desc') }}</div>
    </div>
  </div>
</template>
