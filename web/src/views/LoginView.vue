<script setup lang="ts">
import { ref } from 'vue'
import { api, applyAuthPayload, notify, sessionExpiredNotice } from '../api/client'
import { LOCALES, currentLocale, setLocale, t } from '../i18n'
import { themePref, applyTheme } from '../design/themes'

const props = defineProps<{ needsSetup: boolean; version: string }>()
const emit = defineEmits<{ (e: 'authenticated'): void }>()
const username = ref('')
const password = ref('')
const mfaChallenge = ref('')
const mfaCode = ref('')
const busy = ref(false)
const err = ref('')

async function submit() {
  err.value = ''
  busy.value = true
  try {
    if (mfaChallenge.value) {
      const res = await api('/api/v1/auth/mfa/login', 'POST', { challenge_token: mfaChallenge.value, code: mfaCode.value.trim() })
      applyAuthPayload(res)
      notify(t('auth.login_ok'), 'ok')
      emit('authenticated')
      return
    }
    const endpoint = props.needsSetup ? '/api/v1/auth/setup' : '/api/v1/auth/login'
    const res = await api(endpoint, 'POST', { username: username.value.trim(), password: password.value })
    if (res?.mfa_required && res?.challenge_token) {
      mfaChallenge.value = res.challenge_token
      mfaCode.value = ''
      password.value = ''
      return
    }
    applyAuthPayload(res)
    notify(props.needsSetup ? t('auth.setup_ok') : t('auth.login_ok'), 'ok')
    emit('authenticated')
  } catch (e: any) {
    err.value = e.message || t('auth.login_failed')
  } finally {
    busy.value = false
  }
}
</script>
<template>
  <div class="login-bg">
    <form class="login-card" @submit.prevent="submit">
      <div class="login-topbar">
        <select
          class="select"
          style="width:auto;padding:3px 6px;font-size:11.5px"
          :value="currentLocale"
          @change="setLocale(($event.target as HTMLSelectElement).value as any)"
          :aria-label="t('common.language')"
        >
          <option v-for="l in LOCALES" :key="l.code" :value="l.code">{{ l.label }}</option>
        </select>
        <select
          class="select"
          style="width:auto;padding:3px 6px;font-size:11.5px"
          :value="themePref"
          @change="applyTheme(($event.target as HTMLSelectElement).value as any)"
          :aria-label="t('common.theme')"
        >
          <option value="light">{{ t('theme.light') }}</option>
          <option value="dark">{{ t('theme.dark') }}</option>
          <option value="system">{{ t('theme.system') }}</option>
        </select>
      </div>

      <div class="login-head">
        <div class="sb-logo" style="width:40px;height:40px">
          <svg width="22" height="22" viewBox="0 0 32 32" fill="none" aria-hidden="true">
            <path d="M16 4l10 4v7c0 6-4.2 11.4-10 13-5.8-1.6-10-7-10-13V8l10-4z" stroke="#06b6d4" stroke-width="2.4"/>
            <path d="M12 20l4-9 4 9M13.3 17.3h5.4" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <div>
          <h1>{{ t('auth.login_title') }}</h1>
          <small>{{ t('auth.login_subtitle', { version }) }} · {{ t('common.company') }}</small>
        </div>
      </div>

      <div v-if="sessionExpiredNotice" class="notice warn mb-2" role="alert" data-testid="session-expired-banner">
        {{ t('session.expired') }}
      </div>

      <p style="margin:0 0 14px;color:var(--im-ink-muted);font-size:12.5px">
        {{ needsSetup ? t('auth.setup_intro') : t('auth.login_intro') }}
      </p>

      <div v-if="err" class="notice err mb-2" role="alert">{{ err }}</div>

      <div v-if="!mfaChallenge">
        <div class="field mb-2">
          <label for="login-user">{{ t('auth.username') }}</label>
          <input id="login-user" v-model="username" class="input" autocomplete="off" autocapitalize="off" spellcheck="false" required />
        </div>
        <div class="field mb-2">
          <label for="login-pass">{{ t('auth.password') }}</label>
          <input id="login-pass" v-model="password" type="password" class="input" autocomplete="current-password" required />
        </div>
      </div>
      <div v-else class="field mb-2">
        <label for="login-mfa">{{ t('session.mfa_code_lbl') }}</label>
        <input id="login-mfa" v-model="mfaCode" class="input mono" autocomplete="one-time-code" placeholder="123456 / XXXX-XXXX" required />
      </div>
      <button v-if="mfaChallenge" class="btn btn-sec mb-2" type="button" style="width:100%" :disabled="busy" @click="mfaChallenge = ''; mfaCode = ''; username = ''; password = ''; err = ''">{{ t('common.cancel') }}</button>
      <button class="btn btn-primary" type="submit" style="width:100%;padding:8px" :disabled="busy">
        {{ busy ? t('auth.signing_in') : (needsSetup ? t('auth.create_admin') : t('auth.sign_in')) }}
      </button>
      <div class="login-foot">{{ t('auth.footer') }}</div>
    </form>
  </div>
</template>
