<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, fmtEpoch, notify } from '../api/client'
import { t } from '../i18n'

const loading = ref(false)
const saving = ref(false)
const sessions = ref<any[]>([])
const policy = ref({
  idle_timeout_secs: 1800,
  absolute_lifetime_secs: 28800,
  warning_secs: 120,
  max_concurrent_sessions: 5,
})
const err = ref('')

const mfaSecret = ref('')
const mfaUri = ref('')
const mfaCode = ref('')
const mfaVerified = ref(false)
const mfaEnabled = ref(false)
const mfaRecoveryCodes = ref<string[]>([])

async function enrollMfa() {
  try {
    const r = await api('/api/v1/auth/mfa/enroll', 'POST', {})
    mfaSecret.value = r.secret || ''
    mfaUri.value = r.otpauth_uri || ''
    mfaVerified.value = false
    mfaRecoveryCodes.value = []
  } catch (e: any) { notify(e.message, 'err') }
}

async function verifyMfa() {
  try {
    const r = await api('/api/v1/auth/mfa/verify', 'POST', { secret: mfaSecret.value, code: mfaCode.value })
    mfaVerified.value = true
    mfaEnabled.value = !!r.mfa_enabled
    mfaRecoveryCodes.value = r.recovery_codes || []
    notify(t('session.mfa_verified_ok'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function disableMfa() {
  try {
    await api('/api/v1/auth/mfa/disable', 'POST', {})
    mfaEnabled.value = false
    mfaVerified.value = false
    mfaSecret.value = ''
    mfaRecoveryCodes.value = []
    notify(t('session.mfa_disabled_ok'), 'ok')
  } catch (e: any) { notify(e.message, 'err') }
}

async function load() {
  loading.value = true
  err.value = ''
  try {
    const [r, ms] = await Promise.all([
      api('/api/v1/system/sessions'),
      api('/api/v1/auth/mfa/status').catch(() => ({ mfa_enabled: false })),
    ])
    sessions.value = r.sessions || []
    if (r.policy) policy.value = { ...policy.value, ...r.policy }
    mfaEnabled.value = !!ms?.mfa_enabled
  } catch (e: any) {
    err.value = e.message || t('errors.generic', { status: 0 })
  } finally {
    loading.value = false
  }
}

async function savePolicy() {
  saving.value = true
  err.value = ''
  try {
    const saved = await api('/api/v1/system/sessions/policy', 'POST', {
      idle_timeout_secs: Number(policy.value.idle_timeout_secs),
      absolute_lifetime_secs: Number(policy.value.absolute_lifetime_secs),
      warning_secs: Number(policy.value.warning_secs),
      max_concurrent_sessions: Number(policy.value.max_concurrent_sessions),
    })
    policy.value = saved
    notify(t('session.policy_saved'), 'ok')
    await load()
  } catch (e: any) {
    err.value = e.message || t('errors.generic', { status: 0 })
    notify(err.value, 'err')
  } finally {
    saving.value = false
  }
}

async function revokeOne(sid: string) {
  try {
    await api('/api/v1/system/sessions/revoke', 'POST', { session_id: sid })
    notify(t('session.revoked'), 'ok')
    await load()
  } catch (e: any) {
    notify(e.message, 'err')
  }
}

async function revokeOthers() {
  try {
    const r = await api('/api/v1/system/sessions/revoke', 'POST', { revoke_all_others: true })
    notify(t('session.revoked_count', { count: r.revoked_count || 0 }), 'ok')
    await load()
  } catch (e: any) {
    notify(e.message, 'err')
  }
}

onMounted(load)
</script>
<template>
  <div>
    <div class="flex between flex-wrap mb-2">
      <div>
        <h2 style="margin:0;font-size:18px">{{ t('session.security_title') }}</h2>
        <p style="margin:2px 0 0;color:var(--im-ink-muted);font-size:12.5px">{{ t('session.security_desc') }}</p>
      </div>
      <div class="flex">
        <button class="btn btn-sm" @click="load" :disabled="loading">{{ t('common.refresh') }}</button>
        <button class="btn btn-sm btn-danger" @click="revokeOthers">{{ t('session.revoke_others') }}</button>
      </div>
    </div>

    <div v-if="err" class="notice err mb-2">{{ err }}</div>

    <div class="card mb-2">
      <div class="card-title">{{ t('session.policy_title') }}</div>
      <div class="form-grid">
        <div class="field">
          <label>{{ t('session.idle_timeout') }}</label>
          <input v-model.number="policy.idle_timeout_secs" type="number" min="60" max="86400" class="input" />
        </div>
        <div class="field">
          <label>{{ t('session.absolute_lifetime') }}</label>
          <input v-model.number="policy.absolute_lifetime_secs" type="number" min="300" max="604800" class="input" />
        </div>
        <div class="field">
          <label>{{ t('session.warning_secs') }}</label>
          <input v-model.number="policy.warning_secs" type="number" min="15" max="600" class="input" />
        </div>
        <div class="field">
          <label>{{ t('session.max_concurrent') }}</label>
          <input v-model.number="policy.max_concurrent_sessions" type="number" min="1" max="50" class="input" />
        </div>
      </div>
      <div class="mt-2">
        <button class="btn btn-primary" @click="savePolicy" :disabled="saving">{{ t('common.save') }}</button>
      </div>
    </div>

    <div class="card">
      <div class="card-title">{{ t('session.active_title') }} ({{ sessions.length }})</div>
      <div class="table-wrap">
        <table class="tbl">
          <thead>
            <tr>
              <th>{{ t('session.col_id') }}</th>
              <th>{{ t('session.col_user') }}</th>
              <th>{{ t('session.col_role') }}</th>
              <th>{{ t('session.col_ip') }}</th>
              <th>{{ t('session.col_created') }}</th>
              <th>{{ t('session.col_activity') }}</th>
              <th>{{ t('session.col_idle_exp') }}</th>
              <th>{{ t('session.col_abs_exp') }}</th>
              <th>{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="!sessions.length">
              <td colspan="9" style="text-align:center;color:var(--im-ink-muted)">{{ t('common.no_data') }}</td>
            </tr>
            <tr v-for="s in sessions" :key="s.session_id">
              <td class="mono">
                {{ s.session_id }}
                <span v-if="s.current" class="pill ok" style="margin-left:4px">{{ t('session.current_badge') }}</span>
              </td>
              <td>{{ s.username }}</td>
              <td><span class="pill accent">{{ s.role }}</span></td>
              <td class="mono">{{ s.client_ip }}</td>
              <td>{{ fmtEpoch(s.created_at) }}</td>
              <td>{{ fmtEpoch(s.last_activity_at) }}</td>
              <td>{{ fmtEpoch(s.idle_expires_at) }}</td>
              <td>{{ fmtEpoch(s.expires_at) }}</td>
              <td>
                <button class="btn btn-sm btn-danger" :disabled="s.current" @click="revokeOne(s.session_id)">
                  {{ t('common.revoke') }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    <div class="card mt-2">
      <div class="card-hdr">
        <div class="flex" style="gap:8px;align-items:center">
          <h2 class="card-title">{{ t('session.mfa_title') }}</h2>
          <span v-if="mfaEnabled" class="pill ok">{{ t('session.mfa_verified_ok') }}</span>
        </div>
        <div class="flex" style="gap:8px">
          <button v-if="mfaEnabled" class="btn btn-sm btn-danger" @click="disableMfa">{{ t('session.mfa_disable_btn') }}</button>
          <button class="btn btn-sm btn-primary" @click="enrollMfa">{{ t('session.mfa_enroll_btn') }}</button>
        </div>
      </div>
      <div v-if="mfaSecret" class="form-grid">
        <div class="field"><label>{{ t('session.mfa_secret_lbl') }}</label><input :value="mfaSecret" readonly class="input mono" /></div>
        <div class="field"><label>{{ t('session.mfa_code_lbl') }}</label><input v-model="mfaCode" class="input mono" placeholder="123456" /></div>
      </div>
      <div v-if="mfaSecret" class="mt-2 flex" style="gap:8px;align-items:center">
        <button class="btn btn-sec btn-sm" @click="verifyMfa">{{ t('session.mfa_verify_btn') }}</button>
        <span v-if="mfaVerified" class="pill ok">{{ t('session.mfa_verified_ok') }}</span>
      </div>
      <div v-if="mfaRecoveryCodes.length" class="mt-2">
        <div class="notice warn mb-1">{{ t('session.mfa_recovery_hint') }}</div>
        <pre class="raw-code">{{ mfaRecoveryCodes.join('  ') }}</pre>
      </div>
    </div>
  </div>
</template>
